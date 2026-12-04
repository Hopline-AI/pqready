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
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

func TestParseTarget(t *testing.T) {
	for _, tt := range []struct {
		in    string
		ports []string
		want  string // endpoints as addr/proto[+starttls], * marking range addresses
	}{
		{"example.com", nil, "example.com:443/tls"},
		{"example.com:8443", nil, "example.com:8443/tls"},
		{"example.com:22", nil, "example.com:22/ssh"},
		{"ssh://example.com", nil, "example.com:22/ssh"},
		{"ssh://example.com:2222", nil, "example.com:2222/ssh"},
		{"tls://example.com:22", nil, "example.com:22/tls"},
		{"https://example.com/a", nil, "example.com:443/tls"},
		{"[2001:db8::1]:443", nil, "[2001:db8::1]:443/tls"},

		{"SMTP://m.example.com", nil, "m.example.com:25/tls+smtp"},
		{"smtp://m.example.com:587", nil, "m.example.com:587/tls+smtp"},
		{"imap://m.example.com", nil, "m.example.com:143/tls+imap"},
		{"pop3://m.example.com", nil, "m.example.com:110/tls+pop3"},
		{"ftp://m.example.com", nil, "m.example.com:21/tls+ftp"},
		{"ldap://m.example.com", nil, "m.example.com:389/tls+ldap"},
		{"postgres://u@db.example.com/app", nil, "db.example.com:5432/tls+postgres"},
		{"smtps://m.example.com", nil, "m.example.com:465/tls"},
		{"imaps://m.example.com", nil, "m.example.com:993/tls"},
		{"pop3s://m.example.com", nil, "m.example.com:995/tls"},
		{"ftps://m.example.com", nil, "m.example.com:990/tls"},
		{"ldaps://m.example.com", nil, "m.example.com:636/tls"},
		{"m.example.com:25", nil, "m.example.com:25/tls+smtp"},
		{"m.example.com:587", nil, "m.example.com:587/tls+smtp"},
		{"m.example.com:143", nil, "m.example.com:143/tls+imap"},
		{"m.example.com:110", nil, "m.example.com:110/tls+pop3"},
		{"m.example.com:21", nil, "m.example.com:21/tls+ftp"},
		{"m.example.com:389", nil, "m.example.com:389/tls+ldap"},
		{"m.example.com:5432", nil, "m.example.com:5432/tls+postgres"},
		{"m.example.com:465", nil, "m.example.com:465/tls"},

		// -p applies where the target names no port; an explicit scheme beats the port's usual service.
		{"example.com", []string{"443", "22", "587"}, "example.com:443/tls example.com:22/ssh example.com:587/tls+smtp"},
		{"example.com:8443", []string{"22"}, "example.com:8443/tls"},
		{"ssh://example.com", []string{"22", "2222"}, "example.com:22/ssh example.com:2222/ssh"},
		{"imaps://example.com", []string{"143"}, "example.com:143/tls"},

		{"192.0.2.9/30", nil, "192.0.2.8:443/tls* 192.0.2.9:443/tls* 192.0.2.10:443/tls* 192.0.2.11:443/tls*"},
		{"192.0.2.0/31", []string{"22", "25"}, "192.0.2.0:22/ssh* 192.0.2.0:25/tls+smtp* 192.0.2.1:22/ssh* 192.0.2.1:25/tls+smtp*"},
		{"smtp://192.0.2.7/32", nil, "192.0.2.7:25/tls+smtp*"},
		{"2001:db8::/127", []string{"443"}, "[2001:db8::]:443/tls* [2001:db8::1]:443/tls*"},
		{"ssh://2001:db8::ff/127", nil, "[2001:db8::fe]:22/ssh* [2001:db8::ff]:22/ssh*"},
	} {
		got, err := parseTarget(tt.in, tt.ports)
		var s []string
		for _, e := range got {
			x := net.JoinHostPort(e.host, e.port) + "/" + e.proto
			if e.starttls != "" {
				x += "+" + e.starttls
			}
			if e.ranged {
				x += "*"
			}
			if e.raw != tt.in {
				t.Errorf("parseTarget(%q): raw = %q", tt.in, e.raw)
			}
			s = append(s, x)
		}
		if err != nil || strings.Join(s, " ") != tt.want {
			t.Errorf("parseTarget(%q, %q) = %s, %v; want %s", tt.in, tt.ports, strings.Join(s, " "), err, tt.want)
		}
	}
	for _, in := range []string{"10.1.0.0/16", "2001:db8::/112"} {
		if got, err := parseTarget(in, nil); err != nil || len(got) != 65536 {
			t.Errorf("parseTarget(%q) = %d endpoints, %v; want 65536", in, len(got), err)
		}
	}
	for _, bad := range []string{"gopher://example.com", "example.com:http", "://", "10.0.0.0/15", "2001:db8::/111"} {
		if _, err := parseTarget(bad, nil); err == nil {
			t.Errorf("parseTarget(%q) succeeded, want error", bad)
		}
	}

	if got, err := parsePorts("443, 8443,0022"); err != nil || !slices.Equal(got, []string{"443", "8443", "22"}) {
		t.Errorf("parsePorts = %q, %v", got, err)
	}
	for _, bad := range []string{"0", "65536", "https", "443,"} {
		if _, err := parsePorts(bad); err == nil {
			t.Errorf("parsePorts(%q) succeeded, want error", bad)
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
			if r.IP != "127.0.0.1" {
				t.Errorf("IP = %q, want the pinned 127.0.0.1", r.IP)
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
		{"RC4", serveTLS(t, &tls.Config{Certificates: rsaCert,
			CipherSuites: []uint16{tls.TLS_ECDHE_RSA_WITH_RC4_128_SHA}}), []string{"TLS 1.2", "TLS 1.3"}, false,
			[]string{"RC4: TLS_ECDHE_RSA_WITH_RC4_128_SHA"}, []string{"weak-cipher", "classical-auth"}},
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

func TestStartTLS(t *testing.T) {
	nist := policies["nist"]
	for proto, script := range map[string][]string{
		"smtp": {"220-mx.test ESMTP\r\n220 ready\r\n", "EHLO pqready.invalid\r\n", "250-mx.test\r\n250 STARTTLS\r\n", "STARTTLS\r\n", "220 go ahead\r\n"},
		"imap": {"* OK ready\r\n", "a1 STARTTLS\r\n", "* CAPABILITY IMAP4rev1\r\na1 OK begin TLS\r\n"},
		"pop3": {"+OK ready\r\n", "STLS\r\n", "+OK begin TLS\r\n"},
		"ftp":  {"220-welcome\r\nno code on this line\r\n220 ready\r\n", "AUTH TLS\r\n", "234 begin TLS\r\n"},
		// ExtendedRequest for StartTLS; success answered with long-form lengths, as OpenLDAP writes them.
		"ldap": {"", "\x30\x1d\x02\x01\x01\x77\x18\x80\x16" + "1.3.6.1.4.1.1466.20037",
			"\x30\x84\x00\x00\x00\x10\x02\x01\x01\x78\x84\x00\x00\x00\x07\x0a\x01\x00\x04\x00\x04\x00"},
		"postgres": {"", "\x00\x00\x00\x08\x04\xd2\x16\x2f", "S"},
	} {
		t.Run(proto, func(t *testing.T) {
			r := scanAddr(t, serveStartTLS(t, script), proto, nist)
			if r.Err != "" {
				t.Fatalf("scan error: %s", r.Err)
			}
			if !slices.Equal(r.PQGroups, []string{"X25519MLKEM768"}) || slices.Contains(ids(r), "probe-inconclusive") {
				t.Errorf("PQGroups = %v, findings %v, unknown %v", r.PQGroups, ids(r), r.Unknown)
			}
			var text bytes.Buffer
			printText(&text, []*Result{r}, nist, time.Now())
			if want := r.Addr + " (" + proto + " STARTTLS)  TLS 1.3"; !strings.Contains(text.String(), want) {
				t.Errorf("text report lacks %q:\n%s", want, text.String())
			}
		})
	}

	t.Run("smtp without STARTTLS", func(t *testing.T) {
		r := scanAddr(t, serveStartTLS(t, []string{"220 mx.test\r\n", "EHLO pqready.invalid\r\n", "250-mx.test\r\n250 SIZE 1000\r\n"}), "smtp", nist)
		if !strings.Contains(r.Err, "does not offer STARTTLS") || !strings.Contains(r.Err, "250 SIZE 1000") {
			t.Errorf("Err = %q, want it to say STARTTLS is not offered and quote the EHLO answer", r.Err)
		}
	})
}

func TestRange(t *testing.T) {
	old := connectTimeout
	connectTimeout = 200 * time.Millisecond // macOS lets connects to unassigned loopback addresses time out
	t.Cleanup(func() { connectTimeout = old })
	ec, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	addr := serveTLS(t, &tls.Config{Certificates: []tls.Certificate{selfSigned(t, ec, time.Now().Add(time.Hour))}})
	_, port, _ := net.SplitHostPort(addr)

	targets, err := parseTarget("127.0.0.1/30", []string{port})
	if err != nil {
		t.Fatal(err)
	}
	results, silent, ranged := scanAll(targets, 2*time.Second, 8, policies["nist"])
	var got []string
	for _, r := range results {
		got = append(got, r.Addr+" "+r.Err)
	}
	if !slices.Equal(got, []string{addr + " "}) || silent != 3 || ranged != 4 {
		t.Errorf("results %q, %d of %d silent; want only %s, 3 of 4 silent", got, silent, ranged, addr)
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

	// NSA's profiles name pure ML-KEM-1024; its P-384 hybrids are transitional.
	for _, c := range []struct {
		r    *Result
		want []string
	}{
		{&Result{Protocol: "tls", Group: "MLKEM1024", PQGroups: []string{"MLKEM1024"}, Cipher: "TLS_AES_256_GCM_SHA384"}, nil},
		{&Result{Protocol: "tls", Group: "SecP384r1MLKEM1024", PQGroups: []string{"SecP384r1MLKEM1024"}, Cipher: "TLS_AES_256_GCM_SHA384"}, []string{"kex-transitional"}},
		{&Result{Protocol: "ssh", Kex: []string{"mlkem1024-sha384"}, Ciphers: []string{"aes256-gcm@openssh.com"}}, nil},
		{&Result{Protocol: "file", Settings: []Setting{{Line: 3, Name: "ssl_ecdh_curve", Value: "X25519MLKEM768:X25519"}}}, []string{"kex-below-policy"}},
		{&Result{Protocol: "file", Settings: []Setting{{Line: 3, Name: "Groups", Value: "MLKEM1024:X25519MLKEM768"}}}, nil},
		{&Result{Protocol: "ssh", Kex: []string{"mlkem1024nistp384-sha384", "mlkem768x25519-sha256"}, Ciphers: []string{"aes256-gcm@openssh.com"}}, []string{"kex-transitional"}},
	} {
		assess(c.r, policies["cnsa2"])
		if got := ids(c.r); !slices.Equal(got, c.want) {
			t.Errorf("cnsa2 %s %v%v: findings %v, want %v", c.r.Protocol, c.r.PQGroups, c.r.Kex, got, c.want)
		}
	}
}

func TestPinBelowPolicy(t *testing.T) {
	for _, c := range []struct {
		value string
		want  []string
	}{
		{"X25519MLKEM768:X25519", nil},
		{"auto", nil},
		{"X25519Kyber768Draft00:X25519", []string{"kex-below-policy"}},
		{"X25519:prime256v1", []string{"kex-pinned-classical"}},
	} {
		r := &Result{Protocol: "file", Settings: []Setting{{Line: 1, Name: "ssl_ecdh_curve", Value: c.value}}}
		assess(r, policies["nist"])
		if got := ids(r); !slices.Equal(got, c.want) {
			t.Errorf("nist, ssl_ecdh_curve %s: findings %v, want %v", c.value, got, c.want)
		}
	}
}

// Every finding the policy can raise must come with a fix line.
func TestFixes(t *testing.T) {
	src, err := os.ReadFile("policy.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range regexp.MustCompile(`add\((?:high|medium|low|unknown), "([a-z-]+)"`).FindAllSubmatch(src, -1) {
		if fixes[string(m[1])] == "" {
			t.Errorf("finding %s has no fix", m[1])
		}
	}
	ssh, tls := &Result{Protocol: "ssh"}, &Result{Protocol: "tls"}
	if fix(ssh, "kex-not-pq") == fix(tls, "kex-not-pq") || !strings.Contains(fix(ssh, "kex-not-pq"), "OpenSSH") {
		t.Error("SSH endpoints should get the SSH variant of a fix")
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

func scanAddr(t *testing.T, addr, scheme string, p Policy) *Result {
	t.Helper()
	ts, err := parseTarget(scheme+"://"+addr, nil)
	if err != nil {
		t.Fatal(err)
	}
	r := scan(ts[0], 2*time.Second)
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

// serveStartTLS plays script on each connection, alternately what the server
// sends and what it expects to read, then a TLS handshake that offers ML-KEM.
func serveStartTLS(t *testing.T, script []string) string {
	t.Helper()
	ec, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	cfg := &tls.Config{Certificates: []tls.Certificate{selfSigned(t, ec, time.Now().Add(time.Hour))},
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519}}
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
				for i, s := range script {
					if i%2 == 0 {
						io.WriteString(c, s)
						continue
					}
					got := make([]byte, len(s))
					if _, err := io.ReadFull(c, got); err != nil || string(got) != s {
						return
					}
				}
				tls.Server(c, cfg).Handshake()
			}()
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
