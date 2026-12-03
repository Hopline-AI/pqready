package main

import (
	"bufio"
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"time"
)

// pqGroups are the post-quantum TLS key exchanges Go can offer.
var pqGroups = []tls.CurveID{tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024, tls.MLKEM1024}

var classicalGroups = []tls.CurveID{tls.X25519, tls.CurveP256, tls.CurveP384, tls.CurveP521}

type Result struct {
	Target, Addr, Protocol string // Protocol: tls, ssh or file
	IP                     string // the address every probe of this endpoint went to
	StartTLS               string // smtp, imap, pop3, ldap, ftp or postgres when TLS starts mid-stream
	Err                    string // set when the endpoint could not be scanned at all

	// TLS
	Version, Cipher, Group string   // what a modern client negotiated
	PQGroups               []string // post-quantum groups the server accepted when offered alone
	Unknown                []string // probes that ended without a clear yes or no; for files, parts not inspected
	PQHelloDropped         bool     // a client offering ML-KEM failed where a classical one connected
	Certs                  []Cert
	PublicChain            bool // the chain verifies against the system's public roots

	// TLS, from raw ClientHellos that do not look like a modern client
	Versions        []string // protocol versions the server accepts
	RSAKeyTransport bool     // accepts TLS_RSA_* key transport
	WeakCiphers     []string // RC4, 3DES, NULL, EXPORT and similar suites accepted

	// SSH
	Banner                 string
	Kex, HostKeys, Ciphers []string

	// Files (pqready local)
	Keys     []Key
	Settings []Setting

	Findings []Finding
}

// Key describes key material found on disk. Never the key itself.
type Key struct {
	Kind      string // private, public, ssh-private, ssh-public
	Alg       string // RSA-2048, ECDSA-P-256, Ed25519, ML-DSA-65, ...
	Bits      int
	Encrypted bool
}

// Setting is one cryptographic configuration directive found in a config file.
type Setting struct {
	Line        int
	Name, Value string
}

type Cert struct {
	Subject, Issuer, Key, Sig, Fingerprint string
	Bits                                   int
	NotBefore, NotAfter                    time.Time
}

type target struct {
	raw, host, port, proto, starttls string
	ranged                           bool // expanded from a CIDR range
}

// connectTimeout bounds the TCP connect alone (-connect-timeout), so silent addresses in a range fail fast.
var connectTimeout = 2 * time.Second

func scan(t target, timeout time.Duration) *Result {
	r := &Result{Target: t.raw, Addr: net.JoinHostPort(t.host, t.port), Protocol: t.proto, StartTLS: t.starttls}
	if t.proto == "ssh" {
		scanSSH(r, timeout)
	} else {
		scanTLS(r, t.host, timeout)
	}
	return r
}

func scanTLS(r *Result, host string, timeout time.Duration) {
	st, err := handshake(r, host, timeout, &tls.Config{})
	var op *net.OpError
	if errors.As(err, &op) && op.Op == "dial" {
		r.Err = "unreachable: " + op.Err.Error()
		return
	}
	if err != nil {
		// A modern ClientHello carries a ~1.2 KB ML-KEM key share. Some middleboxes and
		// servers choke on it; if a classical-only hello gets through, that is the finding.
		if st, _ = handshake(r, host, timeout, &tls.Config{CurvePreferences: classicalGroups}); st != nil {
			r.PQHelloDropped = true
		}
	}
	if st == nil {
		// Go's client no longer offers TLS 1.0/1.1 or RSA key transport, so the worst
		// servers fail here. The raw probes still reach them.
		legacyTLS(r, host, timeout)
		if len(r.Versions) == 0 {
			r.Err = "no TLS handshake: " + err.Error()
			return
		}
		r.Version = r.Versions[len(r.Versions)-1]
		return
	}

	r.Version, r.Cipher = tls.VersionName(st.Version), tls.CipherSuiteName(st.CipherSuite)
	if st.CurveID != 0 {
		r.Group = st.CurveID.String()
	}
	if pc := st.PeerCertificates; len(pc) > 0 {
		inter := x509.NewCertPool()
		for _, c := range pc[1:] {
			inter.AddCert(c)
		}
		_, verr := pc[0].Verify(x509.VerifyOptions{DNSName: host, Intermediates: inter})
		r.PublicChain = verr == nil
		for _, c := range pc {
			r.Certs = append(r.Certs, describe(c))
		}
	}

	for _, g := range pqGroups {
		_, err := handshake(r, host, timeout, &tls.Config{MinVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{g}})
		switch {
		case err == nil:
			r.PQGroups = append(r.PQGroups, g.String())
		case !refused(err):
			r.Unknown = append(r.Unknown, fmt.Sprintf("%s probe: %v", g, err))
		}
	}
	legacyTLS(r, host, timeout)
}

// pace, when set by -rate, releases one new connection per tick across all targets.
var pace <-chan time.Time

// paced waits for the next connection slot. Probes call it before starting their
// timeout, so waiting for a slot never turns into a timeout.
func paced() {
	if pace != nil {
		<-pace
	}
}

func handshake(r *Result, sni string, timeout time.Duration, cfg *tls.Config) (*tls.ConnectionState, error) {
	paced()
	cfg.ServerName = sni
	cfg.InsecureSkipVerify = true // an inventory records whatever the server presents; it does not trust it
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	c, err := dial(ctx, r)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	tc := tls.Client(c, cfg)
	if err := tc.HandshakeContext(ctx); err != nil {
		return nil, err
	}
	st := tc.ConnectionState()
	return &st, nil
}

// pin records the address the first connection reached. Later probes go to the same
// address, so a load-balanced name cannot mix answers from different servers and DNS
// is asked once per endpoint.
func pin(r *Result, c net.Conn) {
	if ta, ok := c.RemoteAddr().(*net.TCPAddr); ok && r.IP == "" {
		r.IP = ta.IP.String()
	}
}

func pinned(r *Result) string {
	if r.IP == "" {
		return r.Addr
	}
	_, port, _ := net.SplitHostPort(r.Addr)
	return net.JoinHostPort(r.IP, port)
}

// dial connects to the endpoint and, for STARTTLS services, runs the plaintext
// exchange up to the point where the TLS handshake begins. Every TLS probe uses it.
func dial(ctx context.Context, r *Result) (net.Conn, error) {
	d := net.Dialer{Timeout: connectTimeout}
	c, err := d.DialContext(ctx, "tcp", pinned(r))
	if err != nil {
		return nil, err
	}
	pin(r, c)
	if dl, ok := ctx.Deadline(); ok {
		c.SetDeadline(dl)
	}
	if r.StartTLS != "" {
		if err := startTLS(c, r.StartTLS); err != nil {
			c.Close()
			return nil, fmt.Errorf("STARTTLS %s: %w", r.StartTLS, err)
		}
	}
	return c, nil
}

// refused reports whether the server answered with a TLS alert: a clear "no".
// A timeout or reset is not an answer.
func refused(err error) bool {
	var op *net.OpError
	return errors.As(err, &op) && op.Op == "remote error"
}

func describe(c *x509.Certificate) Cert {
	sum := sha256.Sum256(c.Raw)
	out := Cert{
		Subject: c.Subject.String(), Issuer: c.Issuer.String(), Sig: c.SignatureAlgorithm.String(),
		Fingerprint: hex.EncodeToString(sum[:]), NotBefore: c.NotBefore, NotAfter: c.NotAfter,
	}
	if out.Key, out.Bits = keyAlg(c.PublicKey); out.Key == "" {
		out.Key = c.PublicKeyAlgorithm.String()
	}
	return out
}

// keyAlg names a public key's algorithm and size: RSA-2048, ECDSA-P-256, Ed25519, ML-DSA-65.
func keyAlg(pub any) (string, int) {
	switch k := pub.(type) {
	case *rsa.PublicKey:
		return fmt.Sprintf("RSA-%d", k.N.BitLen()), k.N.BitLen()
	case *ecdsa.PublicKey:
		return "ECDSA-" + k.Curve.Params().Name, k.Curve.Params().BitSize
	case ed25519.PublicKey:
		return "Ed25519", 256
	case *mldsa.PublicKey:
		return k.Parameters().String(), 0
	case *ecdh.PublicKey:
		return fmt.Sprint(k.Curve()), 0
	}
	return "", 0
}

func scanSSH(r *Result, timeout time.Duration) {
	paced()
	c, err := net.DialTimeout("tcp", r.Addr, min(timeout, connectTimeout))
	if err != nil {
		r.Err = "unreachable: " + err.Error()
		return
	}
	defer c.Close()
	pin(r, c)
	c.SetDeadline(time.Now().Add(timeout))

	// Send our identification first: some servers wait for the client's.
	if _, err := io.WriteString(c, "SSH-2.0-pqready_"+version+"\r\n"); err != nil {
		r.Err = err.Error()
		return
	}
	br := bufio.NewReader(c)
	for i := 0; r.Banner == ""; i++ { // RFC 4253 4.2: other lines may precede the banner
		line, err := br.ReadString('\n')
		if err != nil || i > 50 {
			r.Err = "no SSH banner"
			return
		}
		if strings.HasPrefix(line, "SSH-") {
			r.Banner = strings.TrimSpace(line)
		}
	}
	if strings.HasPrefix(r.Banner, "SSH-1.") && !strings.HasPrefix(r.Banner, "SSH-1.99") {
		return // SSH-1 only: there is no KEXINIT to read
	}
	lists, err := readKexInit(br)
	if err != nil {
		r.Err = "reading KEXINIT: " + err.Error()
		return
	}
	r.Kex, r.HostKeys, r.Ciphers = lists[0], lists[1], lists[2]
}

// readKexInit parses the server's first binary packet (RFC 4253 7.1), which is
// sent in the clear, and returns the kex, host key and client-to-server cipher lists.
func readKexInit(r io.Reader) ([][]string, error) {
	var hdr [5]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	n, pad := binary.BigEndian.Uint32(hdr[:4]), uint32(hdr[4])
	if n > 35000 || n < pad+1+17 {
		return nil, fmt.Errorf("bad packet length %d", n)
	}
	p := make([]byte, n-1)
	if _, err := io.ReadFull(r, p); err != nil {
		return nil, err
	}
	p = p[:len(p)-int(pad)]
	if p[0] != 20 {
		return nil, fmt.Errorf("got message %d, want KEXINIT (20)", p[0])
	}
	p = p[17:] // message number and 16-byte cookie
	var lists [][]string
	for range 3 {
		if len(p) < 4 || uint32(len(p)-4) < binary.BigEndian.Uint32(p) {
			return nil, errors.New("truncated KEXINIT")
		}
		l := binary.BigEndian.Uint32(p)
		var names []string
		for _, s := range strings.Split(string(p[4:4+l]), ",") {
			// ext-info and strict-kex markers are protocol flags, not algorithms.
			if s != "" && !strings.HasPrefix(s, "ext-info-") && !strings.HasPrefix(s, "kex-strict-") {
				names = append(names, s)
			}
		}
		lists = append(lists, names)
		p = p[4+l:]
	}
	return lists, nil
}
