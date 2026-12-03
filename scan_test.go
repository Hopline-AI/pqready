package main

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/json"
	"io"
	"math/big"
	"net"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

func TestParseTarget(t *testing.T) {
	for in, want := range map[string]target{
		"example.com":            {host: "example.com", port: "443", proto: "tls"},
		"example.com:8443":       {host: "example.com", port: "8443", proto: "tls"},
		"example.com:22":         {host: "example.com", port: "22", proto: "ssh"},
		"ssh://example.com":      {host: "example.com", port: "22", proto: "ssh"},
		"ssh://example.com:2222": {host: "example.com", port: "2222", proto: "ssh"},
		"tls://example.com:22":   {host: "example.com", port: "22", proto: "tls"},
		"https://example.com/a":  {host: "example.com", port: "443", proto: "tls"},
		"[2001:db8::1]:443":      {host: "2001:db8::1", port: "443", proto: "tls"},
	} {
		got, err := parseTarget(in)
		want.raw = in
		if err != nil || got != want {
			t.Errorf("parseTarget(%q) = %+v, %v; want %+v", in, got, err, want)
		}
	}
	for _, bad := range []string{"ftp://example.com", "example.com:http", "://"} {
		if _, err := parseTarget(bad); err == nil {
			t.Errorf("parseTarget(%q) succeeded, want error", bad)
		}
	}
}

func TestTLS(t *testing.T) {
	ec, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	rsa1024, _ := rsa.GenerateKey(rand.Reader, 1024)
	soon := time.Now().Add(24 * time.Hour)
	nist := policies["nist"]

	hybrid := serveTLS(t, &tls.Config{Certificates: []tls.Certificate{selfSigned(t, ec, soon)},
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519}})

	tests := []struct {
		name string
		addr string
		want []string // finding IDs, in order
		pq   []string
	}{
		{"hybrid", hybrid, []string{"classical-auth"}, []string{"X25519MLKEM768"}},
		{"classical only", serveTLS(t, &tls.Config{Certificates: []tls.Certificate{selfSigned(t, ec, soon)},
			CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256}}),
			[]string{"kex-not-pq", "classical-auth"}, nil},
		{"TLS 1.2 only", serveTLS(t, &tls.Config{Certificates: []tls.Certificate{selfSigned(t, ec, soon)},
			MaxVersion: tls.VersionTLS12}),
			[]string{"kex-not-pq", "classical-auth"}, nil},
		{"middlebox drops large hellos", dropLargeHellos(t, hybrid),
			[]string{"kex-not-pq", "pq-hello-dropped", "probe-inconclusive", "classical-auth"}, nil},
		{"weak and long-lived certificate", serveTLS(t, &tls.Config{
			Certificates: []tls.Certificate{selfSigned(t, rsa1024, time.Date(2040, 1, 1, 0, 0, 0, 0, time.UTC))}}),
			[]string{"weak-certificate", "long-lived-classical-cert", "classical-auth"}, []string{"X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024"}}, // Go's server defaults
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := scanAddr(t, tt.addr, "tls", nist)
			if r.Err != "" {
				t.Fatalf("scan error: %s", r.Err)
			}
			if got := ids(r); !slices.Equal(got, tt.want) {
				t.Errorf("findings = %v, want %v\n%+v", got, tt.want, r.Findings)
			}
			if !slices.Equal(r.PQGroups, tt.pq) {
				t.Errorf("PQGroups = %v, want %v", r.PQGroups, tt.pq)
			}
		})
	}

	t.Run("unreachable", func(t *testing.T) {
		ln, _ := net.Listen("tcp", "127.0.0.1:0")
		addr := ln.Addr().String()
		ln.Close()
		if r := scanAddr(t, addr, "tls", nist); !strings.HasPrefix(r.Err, "unreachable") || len(r.Findings) > 0 {
			t.Errorf("Err = %q, findings %v; want unreachable and none", r.Err, ids(r))
		}
	})
}

func TestLegacyTLS(t *testing.T) {
	ec, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	rk, _ := rsa.GenerateKey(rand.Reader, 2048)
	soon := time.Now().Add(24 * time.Hour)
	ecCert := []tls.Certificate{selfSigned(t, ec, soon)}
	rsaCert := []tls.Certificate{selfSigned(t, rk, soon)}
	tls10 := serveTLS(t, &tls.Config{Certificates: ecCert, MinVersion: tls.VersionTLS10})

	for _, tt := range []struct {
		name     string
		addr     string
		versions []string
		rsa      bool
		weak     []string
		want     []string // finding IDs
	}{
		{"TLS 1.0", tls10, []string{"TLS 1.0", "TLS 1.1", "TLS 1.2", "TLS 1.3"}, false, nil,
			[]string{"legacy-tls", "classical-auth"}},
		{"TLS 1.0 behind a warning alert", warnFirst(t, tls10), []string{"TLS 1.0", "TLS 1.1", "TLS 1.2", "TLS 1.3"}, false, nil,
			[]string{"legacy-tls", "classical-auth"}},
		{"RSA key transport", serveTLS(t, &tls.Config{Certificates: rsaCert,
			CipherSuites: []uint16{tls.TLS_RSA_WITH_AES_128_GCM_SHA256}}), []string{"TLS 1.2", "TLS 1.3"}, true, nil,
			[]string{"rsa-key-transport", "classical-auth"}},
		{"3DES", serveTLS(t, &tls.Config{Certificates: rsaCert,
			CipherSuites: []uint16{tls.TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA}}), []string{"TLS 1.2", "TLS 1.3"}, false,
			[]string{"3DES: TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA"}, []string{"weak-cipher", "classical-auth"}},
		{"TLS 1.3 only", serveTLS(t, &tls.Config{Certificates: ecCert, MinVersion: tls.VersionTLS13}),
			[]string{"TLS 1.3"}, false, nil, []string{"classical-auth"}},
		// Go's own client cannot reach these two; the raw probes must still report them.
		{"TLS 1.1 at most", serveTLS(t, &tls.Config{Certificates: ecCert, MinVersion: tls.VersionTLS10, MaxVersion: tls.VersionTLS11}),
			[]string{"TLS 1.0", "TLS 1.1"}, false, nil, []string{"kex-not-pq", "legacy-tls"}},
		{"TLS 1.2 with only RSA key transport", serveTLS(t, &tls.Config{Certificates: rsaCert, MaxVersion: tls.VersionTLS12,
			CipherSuites: []uint16{tls.TLS_RSA_WITH_AES_128_GCM_SHA256}}),
			[]string{"TLS 1.2"}, true, nil, []string{"kex-not-pq", "rsa-key-transport"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			r := scanAddr(t, tt.addr, "tls", policies["nist"])
			if r.Err != "" || len(r.Unknown) > 0 {
				t.Fatalf("Err %q, Unknown %v", r.Err, r.Unknown)
			}
			if !slices.Equal(r.Versions, tt.versions) || r.RSAKeyTransport != tt.rsa || !slices.Equal(r.WeakCiphers, tt.weak) {
				t.Errorf("Versions %v, RSAKeyTransport %v, WeakCiphers %v; want %v, %v, %v",
					r.Versions, r.RSAKeyTransport, r.WeakCiphers, tt.versions, tt.rsa, tt.weak)
			}
			if got := ids(r); !slices.Equal(got, tt.want) {
				t.Errorf("findings = %v, want %v", got, tt.want)
			}
		})
	}

	// Go's own handshake cannot reach a TLS 1.0-only server, so probe it directly.
	t.Run("ServerHello for a lower version is a no", func(t *testing.T) {
		r := &Result{Addr: serveTLS(t, &tls.Config{Certificates: ecCert, MinVersion: tls.VersionTLS10, MaxVersion: tls.VersionTLS10})}
		legacyTLS(r, "127.0.0.1", 2*time.Second)
		if !slices.Equal(r.Versions, []string{"TLS 1.0"}) || len(r.Unknown) > 0 {
			t.Errorf("Versions %v, Unknown %v; want [TLS 1.0] and none", r.Versions, r.Unknown)
		}
	})

	t.Run("garbage reply is inconclusive", func(t *testing.T) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { ln.Close() })
		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				go func() { io.WriteString(c, "HTTP/1.1 400 Bad Request\r\n\r\n"); io.Copy(io.Discard, c); c.Close() }()
			}
		}()
		r := &Result{Addr: ln.Addr().String()}
		legacyTLS(r, "127.0.0.1", 2*time.Second)
		if len(r.Versions) > 0 || r.RSAKeyTransport || len(r.WeakCiphers) > 0 || len(r.Unknown) != 9 {
			t.Fatalf("Versions %v, RSAKeyTransport %v, WeakCiphers %v, Unknown %v; want only 9 unknowns",
				r.Versions, r.RSAKeyTransport, r.WeakCiphers, r.Unknown)
		}
		for _, u := range r.Unknown {
			if !strings.Contains(u, "not a TLS handshake reply") {
				t.Errorf("Unknown %q, want a not-TLS note", u)
			}
		}
	})
}

// warnFirst fronts backend with a proxy that sends a warning-level unrecognized_name
// alert before the backend's reply, as some Apache servers do.
func warnFirst(t *testing.T, backend string) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				b, err := net.Dial("tcp", backend)
				if err != nil {
					return
				}
				defer b.Close()
				c.Write([]byte{21, 3, 1, 0, 2, 1, 112})
				go io.Copy(b, c)
				io.Copy(c, b)
			}()
		}
	}()
	return ln.Addr().String()
}

func TestSSH(t *testing.T) {
	nist := policies["nist"]
	for _, tt := range []struct {
		name string
		kex  []string
		want []string
	}{
		{"ml-kem", []string{"mlkem768x25519-sha256", "curve25519-sha256"}, []string{"classical-auth"}},
		{"classical with sha1", []string{"curve25519-sha256", "diffie-hellman-group14-sha1"}, []string{"kex-not-pq", "legacy-ssh", "classical-auth"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			r := scanAddr(t, serveSSH(t, tt.kex), "ssh", nist)
			if r.Err != "" {
				t.Fatalf("scan error: %s", r.Err)
			}
			for _, k := range tt.kex {
				if !slices.Contains(r.Kex, k) {
					t.Errorf("Kex = %v, missing %s", r.Kex, k)
				}
			}
			if !slices.Equal(r.HostKeys, []string{"ssh-ed25519"}) {
				t.Errorf("HostKeys = %v, want [ssh-ed25519]", r.HostKeys)
			}
			if got := ids(r); !slices.Equal(got, tt.want) {
				t.Errorf("findings = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestCNSA2(t *testing.T) {
	r := func() *Result {
		return &Result{Protocol: "tls", Version: "TLS 1.3", Group: "X25519MLKEM768", PQGroups: []string{"X25519MLKEM768"},
			Cipher: "TLS_AES_128_GCM_SHA256"}
	}
	nist, cnsa := r(), r()
	assess(nist, policies["nist"])
	assess(cnsa, policies["cnsa2"])
	if got := ids(nist); len(got) != 0 {
		t.Errorf("nist findings = %v, want none", got)
	}
	if got, want := ids(cnsa), []string{"kex-below-policy", "symmetric-below-policy"}; !slices.Equal(got, want) {
		t.Errorf("cnsa2 findings = %v, want %v", got, want)
	}
}

func TestReports(t *testing.T) {
	ec, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	addr := serveTLS(t, &tls.Config{Certificates: []tls.Certificate{selfSigned(t, ec, time.Now().Add(time.Hour))}})
	results := []*Result{
		scanAddr(t, addr, "tls", policies["nist"]),
		scanAddr(t, serveSSH(t, []string{"mlkem768x25519-sha256"}), "ssh", policies["nist"]),
		{Target: "down", Addr: "down:443", Protocol: "tls", Err: "unreachable: refused"},
	}
	at := time.Now()

	var cbom bytes.Buffer
	if err := writeCBOM(&cbom, results, policies["nist"], at); err != nil {
		t.Fatal(err)
	}
	var doc struct {
		SpecVersion string `json:"specVersion"`
		Components  []struct {
			Type             string `json:"type"`
			Name             string `json:"name"`
			CryptoProperties struct {
				AssetType           string `json:"assetType"`
				AlgorithmProperties struct {
					Level *int `json:"nistQuantumSecurityLevel"`
				} `json:"algorithmProperties"`
			} `json:"cryptoProperties"`
		} `json:"components"`
	}
	if err := json.Unmarshal(cbom.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	levels := map[string]int{}
	types := map[string]int{}
	for _, c := range doc.Components {
		types[c.CryptoProperties.AssetType]++
		if c.Type != "cryptographic-asset" {
			t.Errorf("component %s has type %q, want cryptographic-asset", c.Name, c.Type)
		}
		if l := c.CryptoProperties.AlgorithmProperties.Level; l != nil {
			levels[c.Name] = *l
		}
	}
	if doc.SpecVersion != "1.6" || levels["X25519MLKEM768"] != 3 || levels["SecP384r1MLKEM1024"] != 5 || levels["ECDSA-P-256"] != 0 {
		t.Errorf("spec %s, levels %v", doc.SpecVersion, levels)
	}
	if types["protocol"] != 2 || types["certificate"] != 1 || types["related-crypto-material"] != 1 {
		t.Errorf("asset types %v, want 2 protocols, 1 certificate, 1 public key", types)
	}

	var html, text bytes.Buffer
	if err := writeHTML(&html, results, policies["nist"], at); err != nil {
		t.Fatal(err)
	}
	printText(&text, results, policies["nist"], at)
	for _, want := range []string{"mlkem768x25519-sha256", "unreachable: refused", "does not cover"} {
		if !strings.Contains(html.String(), want) {
			t.Errorf("HTML report lacks %q", want)
		}
	}
	if !strings.Contains(text.String(), "3 endpoints · 2 scanned · 2 meet the nist key-exchange policy") {
		t.Errorf("text summary wrong:\n%s", text.String())
	}
}

func scanAddr(t *testing.T, addr, proto string, p Policy) *Result {
	t.Helper()
	host, port, _ := net.SplitHostPort(addr)
	r := scan(target{raw: addr, host: host, port: port, proto: proto}, 2*time.Second)
	assess(r, p)
	return r
}

func ids(r *Result) []string {
	var out []string
	for _, f := range r.Findings {
		out = append(out, f.ID)
	}
	return out
}

func selfSigned(t *testing.T, key crypto.Signer, notAfter time.Time) tls.Certificate {
	t.Helper()
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "pqready-test"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: notAfter, IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

func serveTLS(t *testing.T, cfg *tls.Config) string {
	t.Helper()
	ln, err := tls.Listen("tcp", "127.0.0.1:0", cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { c.(*tls.Conn).Handshake(); c.Close() }()
		}
	}()
	return ln.Addr().String()
}

// dropLargeHellos fronts backend with a proxy that silently closes any connection
// whose first TLS record exceeds 1000 bytes, as some middleboxes do with ML-KEM hellos.
func dropLargeHellos(t *testing.T, backend string) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				hdr := make([]byte, 5)
				if _, err := io.ReadFull(c, hdr); err != nil {
					return
				}
				body := make([]byte, binary.BigEndian.Uint16(hdr[3:]))
				if _, err := io.ReadFull(c, body); err != nil || len(body) > 1000 {
					return
				}
				b, err := net.Dial("tcp", backend)
				if err != nil {
					return
				}
				defer b.Close()
				b.Write(append(hdr, body...))
				go io.Copy(b, c)
				io.Copy(c, b)
			}()
		}
	}()
	return ln.Addr().String()
}

func serveSSH(t *testing.T, kex []string) string {
	t.Helper()
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &ssh.ServerConfig{NoClientAuth: true, Config: ssh.Config{KeyExchanges: kex}}
	cfg.AddHostKey(signer)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { ssh.NewServerConn(c, cfg); c.Close() }()
		}
	}()
	return ln.Addr().String()
}
