package main

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"slices"
	"time"
)

// Some servers offer legacy versions and suites only to clients that look old, so
// Go's ClientHello would miss them. These probes send a minimal OpenSSL-like
// ClientHello, read the ServerHello and hang up without finishing the handshake.

// legacySuites is broad so that a version probe fails only on the version.
var legacySuites = []uint16{
	0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, // ECDHE AES-GCM, ChaCha20
	0xc009, 0xc013, 0xc00a, 0xc014, 0xc023, 0xc027, // ECDHE AES-CBC
	0x009e, 0x009f, 0x0033, 0x0039, // DHE
	0x009c, 0x009d, 0x002f, 0x0035, 0x003c, 0x003d, // RSA key transport
	0xc012, 0x0016, 0x000a, 0xc011, 0x0005, // 3DES, RC4
}

var rsaSuites = []uint16{0x009c, 0x009d, 0x002f, 0x0035, 0x003c, 0x003d, 0x000a}

type suite struct {
	id   uint16
	name string
}

var weakSuites = []struct {
	category string
	suites   []suite
}{
	{"RC4", []suite{{0x0005, "TLS_RSA_WITH_RC4_128_SHA"}, {0x0004, "TLS_RSA_WITH_RC4_128_MD5"},
		{0xc011, "TLS_ECDHE_RSA_WITH_RC4_128_SHA"}, {0xc007, "TLS_ECDHE_ECDSA_WITH_RC4_128_SHA"}}},
	{"3DES", []suite{{0x000a, "TLS_RSA_WITH_3DES_EDE_CBC_SHA"}, {0xc012, "TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA"},
		{0xc008, "TLS_ECDHE_ECDSA_WITH_3DES_EDE_CBC_SHA"}, {0x0016, "TLS_DHE_RSA_WITH_3DES_EDE_CBC_SHA"}}},
	{"NULL", []suite{{0x0001, "TLS_RSA_WITH_NULL_MD5"}, {0x0002, "TLS_RSA_WITH_NULL_SHA"}, {0x003b, "TLS_RSA_WITH_NULL_SHA256"},
		{0xc010, "TLS_ECDHE_RSA_WITH_NULL_SHA"}, {0xc006, "TLS_ECDHE_ECDSA_WITH_NULL_SHA"}}},
	{"EXPORT", []suite{{0x0003, "TLS_RSA_EXPORT_WITH_RC4_40_MD5"}, {0x0006, "TLS_RSA_EXPORT_WITH_RC2_CBC_40_MD5"},
		{0x0008, "TLS_RSA_EXPORT_WITH_DES40_CBC_SHA"}, {0x0014, "TLS_DHE_RSA_EXPORT_WITH_DES40_CBC_SHA"}}},
	{"anonymous", []suite{{0x0018, "TLS_DH_anon_WITH_RC4_128_MD5"}, {0x001b, "TLS_DH_anon_WITH_3DES_EDE_CBC_SHA"},
		{0x0034, "TLS_DH_anon_WITH_AES_128_CBC_SHA"}, {0x003a, "TLS_DH_anon_WITH_AES_256_CBC_SHA"},
		{0x00a6, "TLS_DH_anon_WITH_AES_128_GCM_SHA256"}, {0xc018, "TLS_ECDH_anon_WITH_AES_128_CBC_SHA"},
		{0xc019, "TLS_ECDH_anon_WITH_AES_256_CBC_SHA"}}},
}

// sigAlgs is OpenSSL 3.0's signature_algorithms list at security level 0.
var sigAlgs = []byte{
	4, 3, 5, 3, 6, 3, 8, 7, 8, 8, 8, 9, 8, 10, 8, 11, 8, 4, 8, 5, 8, 6, 4, 1, 5, 1, 6, 1,
	3, 3, 2, 3, 3, 1, 2, 1, 3, 2, 2, 2, 4, 2, 5, 2, 6, 2,
}

// legacyTLS fills in Versions, RSAKeyTransport and WeakCiphers.
func legacyTLS(r *Result, host string, timeout time.Duration) {
	probe := func(name string, vers uint16, suites []uint16) (uint16, uint16) {
		v, s, err := clientHello(r, host, timeout, vers, suites)
		if err != nil {
			var op *net.OpError
			if errors.As(err, &op) {
				err = op.Err // drop the addresses
			}
			r.Unknown = append(r.Unknown, fmt.Sprintf("%s probe: %v", name, err))
		}
		return v, s
	}
	noBase := r.Cipher == "" // Go's handshake failed: record what the legacy probes negotiate
	for _, v := range []uint16{tls.VersionTLS10, tls.VersionTLS11, tls.VersionTLS12, tls.VersionTLS13} {
		name := tls.VersionName(v)
		ok := name == r.Version // TLS 1.3 is known only from Go's handshake
		if !ok && v < tls.VersionTLS13 {
			got, s := probe(name, v, legacySuites)
			ok = got == v // a ServerHello for another version means no
			if ok && noBase {
				r.Cipher = tls.CipherSuiteName(s)
			}
		}
		if ok {
			r.Versions = append(r.Versions, name)
		}
	}
	_, s := probe("RSA key transport", tls.VersionTLS12, rsaSuites)
	r.RSAKeyTransport = s != 0
	for _, w := range weakSuites {
		ids := make([]uint16, len(w.suites))
		for i, ws := range w.suites {
			ids[i] = ws.id
		}
		if _, s := probe(w.category, tls.VersionTLS12, ids); s != 0 {
			i := slices.IndexFunc(w.suites, func(ws suite) bool { return ws.id == s })
			r.WeakCiphers = append(r.WeakCiphers, w.category+": "+w.suites[i].name)
		}
	}
}

// clientHello offers vers and suites and returns the version and suite the
// ServerHello chose, zeros if the server answered with an alert, or an error for
// anything else (timeout, reset, a reply that is not TLS).
func clientHello(r *Result, host string, timeout time.Duration, vers uint16, suites []uint16) (uint16, uint16, error) {
	paced()
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	c, err := dial(ctx, r)
	if err != nil {
		return 0, 0, err
	}
	defer c.Close()
	if _, err := c.Write(helloRecord(host, vers, suites)); err != nil {
		return 0, 0, err
	}
	for {
		var hdr [5]byte
		if _, err := io.ReadFull(c, hdr[:]); err != nil {
			return 0, 0, err
		}
		n := binary.BigEndian.Uint16(hdr[3:])
		if (hdr[0] != 21 && hdr[0] != 22) || hdr[1] != 3 || n < 2 || n > 1<<14 {
			return 0, 0, fmt.Errorf("not a TLS handshake reply: % x", hdr)
		}
		b := make([]byte, n)
		if _, err := io.ReadFull(c, b); err != nil {
			return 0, 0, err
		}
		if hdr[0] == 21 {
			if b[0] == 1 && b[1] == 112 {
				continue // warning unrecognized_name: OpenSSL carries on, and so do servers
			}
			return 0, 0, nil
		}
		// ServerHello: type, length(3), version(2), random(32), session id(1+n), cipher suite(2)
		if b[0] != 2 {
			return 0, 0, fmt.Errorf("got handshake message %d, want ServerHello", b[0])
		}
		if len(b) < 39 || len(b) < 41+int(b[38]) {
			return 0, 0, errors.New("short ServerHello")
		}
		v, s := binary.BigEndian.Uint16(b[4:]), binary.BigEndian.Uint16(b[39+int(b[38]):])
		if !slices.Contains(suites, s) {
			return 0, 0, fmt.Errorf("server chose suite %#04x, which was not offered", s)
		}
		return v, s, nil
	}
}

// helloRecord builds a ClientHello shaped like OpenSSL's: SNI, extended master
// secret, signature algorithms from TLS 1.2, and EC extensions only with EC suites.
func helloRecord(host string, vers uint16, suites []uint16) []byte {
	var cs []byte
	for _, s := range suites {
		cs = binary.BigEndian.AppendUint16(cs, s)
	}
	cs = binary.BigEndian.AppendUint16(cs, 0x00ff) // renegotiation SCSV

	var exts []byte
	if net.ParseIP(host) == nil {
		exts = ext(exts, 0x0000, vec(append([]byte{0}, vec([]byte(host))...)))
	}
	if slices.ContainsFunc(suites, func(s uint16) bool { return s >= 0xc000 }) {
		exts = ext(exts, 0x000b, []byte{1, 0})                           // ec_point_formats: uncompressed
		exts = ext(exts, 0x000a, vec([]byte{0, 0x1d, 0, 0x17, 0, 0x18})) // x25519, secp256r1, secp384r1
	}
	exts = ext(exts, 0x0017, nil) // extended_master_secret
	if vers >= tls.VersionTLS12 {
		exts = ext(exts, 0x000d, vec(sigAlgs))
	}

	body := binary.BigEndian.AppendUint16(nil, vers)
	body = append(body, make([]byte, 32)...)
	rand.Read(body[2:])
	body = append(body, 0) // empty session id
	body = append(body, vec(cs)...)
	body = append(body, 1, 0) // null compression
	body = append(body, vec(exts)...)

	msg := append([]byte{1, 0}, vec(body)...) // ClientHello, 24-bit length
	return append([]byte{22, 3, 1}, vec(msg)...)
}

// vec prefixes b with its 16-bit length.
func vec(b []byte) []byte {
	return append(binary.BigEndian.AppendUint16(nil, uint16(len(b))), b...)
}

func ext(exts []byte, typ uint16, data []byte) []byte {
	return append(binary.BigEndian.AppendUint16(exts, typ), vec(data)...)
}
