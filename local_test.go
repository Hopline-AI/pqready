package main

import (
	"bytes"
	"cmp"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"html"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

func TestLocal(t *testing.T) {
	dir := t.TempDir()
	write := func(name string, data []byte) {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	pemOf := func(typ string, der []byte) []byte { return pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der}) }
	soon, late := time.Now().Add(24*time.Hour), time.Date(2040, 1, 1, 0, 0, 0, 0, time.UTC)
	var secrets [][]byte // private keys whose bytes no report may contain

	rsa1024, _ := rsa.GenerateKey(rand.Reader, 1024)
	weak := pemOf("RSA PRIVATE KEY", x509.MarshalPKCS1PrivateKey(rsa1024))
	secrets = append(secrets, weak)
	write("certs/server.pem", slices.Concat(pemOf("CERTIFICATE", selfSigned(t, rsa1024, soon).Certificate[0]), weak))

	encrypted, _ := asn1.Marshal(struct {
		Alg  pkix.AlgorithmIdentifier
		Data []byte
	}{pkix.AlgorithmIdentifier{Algorithm: asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 5, 13}}, bytes.Repeat([]byte{7}, 64)})
	write("certs/enc.key", pemOf("ENCRYPTED PRIVATE KEY", encrypted))

	edPub, ed, _ := ed25519.GenerateKey(rand.Reader)
	plain, _ := ssh.MarshalPrivateKey(ed, "")
	locked, _ := ssh.MarshalPrivateKeyWithPassphrase(ed, "", []byte("passphrase"))
	secrets = append(secrets, pem.EncodeToMemory(plain), pem.EncodeToMemory(locked))
	write("keys/id_ed25519", pem.EncodeToMemory(plain))
	write("keys/id_ed25519_enc", pem.EncodeToMemory(locked))
	sshPub, _ := ssh.NewPublicKey(edPub)
	write("keys/authorized_keys", slices.Concat([]byte("# admins, and a legacy DSA key\nfrom=\"10.0.0.0/8\" "),
		ssh.MarshalAuthorizedKey(sshPub), []byte("ssh-dss AAAAB3NzaC1kc3MAAACBAP legacy@host\n")))
	write("win/administrators_authorized_keys", ssh.MarshalAuthorizedKey(sshPub)) // Windows OpenSSH

	ec, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	leaf, ca := selfSigned(t, ec, soon).Certificate[0], selfSigned(t, ec, late).Certificate[0]
	write("app/keystore.jks", jks(leaf, ca))

	var bundle []byte
	for range 6 { // long-lived roots: judged one by one, each would be flagged
		bundle = append(bundle, pemOf("CERTIFICATE", selfSigned(t, ec, late).Certificate[0])...)
	}
	write("ca/bundle.pem", bundle)

	write("ssh-a/sshd_config", []byte("#KexAlgorithms mlkem768x25519-sha256\nKexAlgorithms curve25519-sha256,ecdh-sha2-nistp256\n"))
	write("ssh-b/sshd_config", []byte("KexAlgorithms mlkem768x25519-sha256,curve25519-sha256\nHostKey /etc/ssh/ssh_host_ed25519_key\n"))
	write("ssh-b/crypto.conf", []byte("KexAlgorithms ^ecdh-sha2-nistp256\n")) // ^ edits the defaults: not a pin
	write("nginx/pinned.conf", []byte("server {\n    ssl_ecdh_curve X25519:prime256v1;\n}\n"))
	write("nginx/hybrid.conf", []byte("ssl_ecdh_curve X25519MLKEM768:X25519;\nssl_conf_command Groups ?*X25519MLKEM768:X25519;\n"))
	write("nginx/legacy.conf", []byte("ssl_protocols TLSv1 TLSv1.2;\n"))
	write("apache/ssl.conf", []byte("SSLProtocol all\\\n    -SSLv3\nSSLOpenSSLConfCmd Curves X25519MLKEM768:X25519\n"))
	write("haproxy/haproxy.cfg", []byte("frontend web\n  bind :443 ssl crt /x.pem curves X25519:P-256 ssl-min-ver TLSv1.2\n"))
	write("java/java.security", []byte("# TLSv1 and TLSv1.1 dropped from the list\njdk.tls.disabledAlgorithms=SSLv3, \\\n    RC4, DES\n"))
	write("openssl/openssl.cnf", []byte("[system_default_sect]\nMinProtocol = TLSv1.2\nGroups = ?X25519MLKEM768:X25519\n"))
	write("junk.p12", bytes.Repeat([]byte{0x30, 0}, 64))

	// None of these may produce a result.
	write("README.md", []byte("ssh keys and certificates live elsewhere\n"))
	write(".git/cert.pem", bundle)
	write("big.pem", slices.Concat(bundle, bytes.Repeat([]byte("#"), maxFileSize)))
	write("blob.bin", slices.Concat([]byte{0}, bundle))
	if err := os.Symlink(filepath.Join(dir, "ca"), filepath.Join(dir, "link")); err != nil {
		t.Fatal(err)
	}
	write("secret.pem", weak)
	os.Chmod(filepath.Join(dir, "secret.pem"), 0)

	results, unreadable := walk([]string{dir})
	byPath := map[string]*Result{}
	got := map[string][]string{}
	for _, r := range results {
		assess(r, policies["nist"])
		rel, _ := filepath.Rel(dir, r.Addr)
		byPath[rel], got[rel] = r, ids(r)
	}
	want := map[string][]string{
		"certs/server.pem":                   {"weak-certificate", "weak-key", "classical-auth"},
		"certs/enc.key":                      nil,
		"keys/id_ed25519":                    nil,
		"keys/id_ed25519_enc":                nil,
		"keys/authorized_keys":               {"weak-key"},
		"win/administrators_authorized_keys": nil,
		"app/keystore.jks":                   {"long-lived-classical-cert", "classical-auth"},
		"ca/bundle.pem":                      {"trust-store"},
		"ssh-a/sshd_config":                  {"kex-pinned-classical"},
		"ssh-b/sshd_config":                  nil,
		"ssh-b/crypto.conf":                  nil,
		"nginx/pinned.conf":                  {"kex-pinned-classical"},
		"nginx/hybrid.conf":                  nil,
		"nginx/legacy.conf":                  {"legacy-tls"},
		"apache/ssl.conf":                    {"legacy-tls"},
		"haproxy/haproxy.cfg":                {"kex-pinned-classical"},
		"java/java.security":                 {"legacy-tls"},
		"openssl/openssl.cnf":                nil,
		"junk.p12":                           {"not-inspected"},
	}
	for p, w := range want {
		if r, ok := got[p]; !ok || !slices.Equal(r, w) {
			t.Errorf("%s: findings %v (present %v), want %v", p, r, ok, w)
		}
	}
	for p := range got {
		if _, ok := want[p]; !ok {
			t.Errorf("unexpected result for %s: %v", p, got[p])
		}
	}
	if os.Geteuid() != 0 && unreadable["permission denied"] != 1 {
		t.Errorf("unreadable = %v, want 1 permission denied", unreadable)
	}

	for path, keys := range map[string][]Key{
		"certs/server.pem":                   {{Kind: "private", Alg: "RSA-1024", Bits: 1024}},
		"certs/enc.key":                      {{Kind: "private", Encrypted: true}},
		"keys/id_ed25519":                    {{Kind: "ssh-private", Alg: "Ed25519", Bits: 256}},
		"keys/id_ed25519_enc":                {{Kind: "ssh-private", Alg: "Ed25519", Bits: 256, Encrypted: true}},
		"keys/authorized_keys":               {{Kind: "ssh-public", Alg: "Ed25519", Bits: 256}, {Kind: "ssh-public", Alg: "DSA"}},
		"win/administrators_authorized_keys": {{Kind: "ssh-public", Alg: "Ed25519", Bits: 256}},
		"app/keystore.jks":                   {{Kind: "private", Alg: "ECDSA-P-256", Bits: 256, Encrypted: true}},
	} {
		if r := byPath[path]; r == nil || !slices.Equal(r.Keys, keys) {
			t.Errorf("%s: keys %+v, want %+v", path, r, keys)
		}
	}
	if r := byPath["app/keystore.jks"]; r == nil || len(r.Certs) != 2 {
		t.Errorf("keystore.jks: %+v, want 2 certificates", r)
	}
	if r := byPath["ssh-b/sshd_config"]; r == nil || !slices.Equal(r.Settings, []Setting{
		{1, "KexAlgorithms", "mlkem768x25519-sha256,curve25519-sha256"}, {2, "HostKey", "/etc/ssh/ssh_host_ed25519_key"}}) {
		t.Errorf("sshd_config settings: %+v", r)
	}
	// Java drops the leading white space of a continuation line.
	if r := byPath["java/java.security"]; r == nil || !slices.Equal(r.Settings, []Setting{{2, "jdk.tls.disabledAlgorithms", "SSLv3, RC4, DES"}}) {
		t.Errorf("java.security settings: %+v", r)
	}

	// Reports: no private key bytes anywhere, trust store summarised in one line.
	at := time.Now()
	var text, page, cbom, js bytes.Buffer
	printText(&text, results, policies["nist"], at)
	for _, w := range []func() error{
		func() error { return writeHTML(&page, results, policies["nist"], at) },
		func() error { return writeCBOM(&cbom, results, policies["nist"], at) },
		func() error { return writeJSON(&js, results, policies["nist"], at) },
	} {
		if err := w(); err != nil {
			t.Fatal(err)
		}
	}
	// html/template escapes base64's + as &#43;, so search the unescaped page.
	reports := map[string]string{"text": text.String(), "HTML": html.UnescapeString(page.String()), "CBOM": cbom.String(), "JSON": js.String()}
	for _, key := range secrets {
		body := strings.Split(strings.TrimSpace(string(key)), "\n")
		for _, line := range body[1 : len(body)-1] {
			for name, out := range reports {
				if strings.Contains(out, line) {
					t.Errorf("%s report contains private key bytes %q", name, line)
				}
			}
		}
	}
	if !strings.Contains(text.String(), "ca/bundle.pem  FILE · trust store · 6 certificates\n  LOW      trust-store") ||
		!strings.Contains(text.String(), "19 files with cryptography · 3 pin classical key exchange") {
		t.Errorf("text report:\n%s", text.String())
	}
	for _, want := range []string{"Line 2", "ssl_ecdh_curve X25519:prime256v1", "ECDSA-P-256", "encrypted", "files with cryptography"} {
		if !strings.Contains(reports["HTML"], want) {
			t.Errorf("HTML report lacks %q", want)
		}
	}

	var doc struct {
		Components []struct {
			Type             string `json:"type"`
			CryptoProperties struct {
				AssetType string `json:"assetType"`
				Material  struct {
					Type string `json:"type"`
				} `json:"relatedCryptoMaterialProperties"`
			} `json:"cryptoProperties"`
			Evidence struct {
				Occurrences []struct{ Location string } `json:"occurrences"`
			} `json:"evidence"`
		} `json:"components"`
	}
	if err := json.Unmarshal(cbom.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	count := map[string]int{}
	for _, c := range doc.Components {
		kind := cmp.Or(c.CryptoProperties.Material.Type, c.CryptoProperties.AssetType, c.Type)
		count[kind]++
		if (kind == "certificate" || kind == "private-key") && len(c.Evidence.Occurrences) == 0 {
			t.Errorf("%s component has no occurrence", kind)
		}
	}
	// server, two in the keystore, six roots; five private keys; one file component per result.
	if count["certificate"] != 9 || count["private-key"] != 5 || count["file"] != len(results) {
		t.Errorf("CBOM components %v", count)
	}
}

// jks builds a JKS keystore holding a private-key entry whose chain is leaf, and a
// trusted-certificate entry for ca.
func jks(leaf, ca []byte) []byte {
	var b bytes.Buffer
	u32 := func(v int) { binary.Write(&b, binary.BigEndian, uint32(v)) }
	utf := func(s string) { binary.Write(&b, binary.BigEndian, uint16(len(s))); b.WriteString(s) }
	u32(0xfeedfeed)
	u32(2) // version
	u32(2) // entries
	u32(1) // private key entry
	utf("server")
	b.Write(make([]byte, 8)) // creation time
	u32(48)
	b.Write(bytes.Repeat([]byte{9}, 48)) // the encrypted key
	u32(1)
	utf("X.509")
	u32(len(leaf))
	b.Write(leaf)
	u32(2) // trusted certificate entry
	utf("ca")
	b.Write(make([]byte, 8))
	utf("X.509")
	u32(len(ca))
	b.Write(ca)
	b.Write(make([]byte, 20)) // integrity check
	return b.Bytes()
}

func TestMinVersion(t *testing.T) {
	for v, want := range map[string]string{"TLSv1.0": "TLSv1, TLSv1.1", "TLSv1": "TLSv1, TLSv1.1", "SSLv3": "SSLv3, TLSv1, TLSv1.1", "TLSv1.1": "TLSv1.1", "TLSv1.2": ""} {
		for _, name := range []string{"ssl-min-ver", "MinProtocol"} {
			if got := strings.Join(allowedLegacy(Setting{1, name, v}), ", "); got != want {
				t.Errorf("%s %s allows %q, want %q", name, v, got, want)
			}
		}
	}
}
