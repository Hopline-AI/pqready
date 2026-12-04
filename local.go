// Old roots and internal CAs still carry negative serial numbers, which Go rejects by
// default. An inventory records them rather than dropping them.
//go:debug x509negativeserial=1

package main

import (
	"bytes"
	"crypto"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"golang.org/x/crypto/pkcs12"
	"golang.org/x/crypto/ssh"
)

const maxFileSize = 2 << 20

var skipDirs = map[string]bool{".git": true, "node_modules": true, "vendor": true}

func runLocal(args []string) {
	f := flag.NewFlagSet("pqready local", flag.ExitOnError)
	o := outputFlags(f)
	f.Usage = func() {
		fmt.Fprint(os.Stderr, `Usage: pqready local [flags] path...

Inventories certificates, keys, Java and PKCS#12 keystores, and the TLS and SSH
settings of sshd, nginx, Apache, HAProxy, OpenSSL and Java config files under each
path. Key material is never printed or written to any report.

`)
		f.PrintDefaults()
	}
	f.Parse(args)
	p := o.Policy()
	if f.NArg() == 0 {
		f.Usage()
		os.Exit(2)
	}
	at := time.Now().UTC()
	results, unreadable := walk(f.Args())
	for _, r := range results {
		assess(r, p)
	}
	o.emit(results, p, at)
	n := 0
	for _, c := range unreadable {
		n += c
	}
	if n > 0 {
		fmt.Fprintf(os.Stderr, "%d files unreadable (%s)\n", n, strings.Join(slices.Sorted(maps.Keys(unreadable)), ", "))
	}
}

// walk inspects every regular file under roots. Inside a root it does not follow
// symlinks, and it skips dependency and VCS directories, files over 2 MB and
// binaries. It counts unreadable files by reason.
func walk(roots []string) (results []*Result, unreadable map[string]int) {
	unreadable = map[string]int{}
	seen := map[string]bool{}
	skip := func(err error) {
		if pe := (*fs.PathError)(nil); errors.As(err, &pe) {
			err = pe.Err
		}
		unreadable[err.Error()]++
	}
	read := func(path string, size int64) {
		if size > maxFileSize || seen[path] {
			return
		}
		seen[path] = true
		data, err := os.ReadFile(path)
		if err != nil {
			skip(err)
		} else if r := inspect(path, data); r != nil {
			results = append(results, r)
		}
	}
	for _, root := range roots {
		fi, err := os.Stat(root)
		if err != nil {
			fail("%v", err)
		}
		if !fi.IsDir() {
			read(filepath.Clean(root), fi.Size())
			continue
		}
		// The trailing separator makes WalkDir follow a root that is itself a symlink.
		root = filepath.Clean(root) + string(filepath.Separator)
		filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			switch {
			case err != nil:
				skip(err)
			case d.IsDir():
				if path != root && skipDirs[d.Name()] {
					return filepath.SkipDir
				}
			case d.Type().IsRegular():
				if info, err := d.Info(); err != nil {
					skip(err)
				} else {
					read(path, info.Size())
				}
			}
			return nil
		})
	}
	return results, unreadable
}

// inspect lists the cryptography in one file, or returns nil if there is none.
func inspect(path string, data []byte) *Result {
	r := &Result{Target: path, Addr: path, Protocol: "file"}
	name := strings.ToLower(filepath.Base(path))
	ext := filepath.Ext(name)
	binary := bytes.IndexByte(data[:min(len(data), 8<<10)], 0) >= 0
	switch {
	case bytes.HasPrefix(data, []byte{0xfe, 0xed, 0xfe, 0xed}) || bytes.HasPrefix(data, []byte{0xce, 0xce, 0xce, 0xce}):
		readJKS(r, data)
	case ext == ".p12" || ext == ".pfx" || binary && isPFX(data):
		readPKCS12(r, data)
	case binary:
		if ext == ".crt" || ext == ".cer" || ext == ".der" {
			addCert(r, data)
		}
	default:
		readPEM(r, data)
		if strings.HasPrefix(name, "authorized_keys") || ext == ".pub" {
			readSSHKeys(r, data)
		}
		r.Settings = readSettings(path, data)
	}
	if len(r.Certs)+len(r.Keys)+len(r.Settings)+len(r.Unknown) == 0 {
		return nil
	}
	return r
}

func addCert(r *Result, der []byte) *x509.Certificate {
	c, err := x509.ParseCertificate(der)
	if err != nil {
		r.Unknown = append(r.Unknown, "A certificate could not be parsed: "+err.Error()+".")
		return nil
	}
	r.Certs = append(r.Certs, describe(c))
	return c
}

func readPEM(r *Result, data []byte) {
	for {
		var b *pem.Block
		if b, data = pem.Decode(data); b == nil {
			return
		}
		switch {
		case b.Type == "CERTIFICATE":
			addCert(r, b.Bytes)
		case b.Type == "PUBLIC KEY":
			if pub, err := x509.ParsePKIXPublicKey(b.Bytes); err == nil {
				alg, bits := keyAlg(pub)
				r.Keys = append(r.Keys, Key{Kind: "public", Alg: alg, Bits: bits})
			}
		case strings.HasSuffix(b.Type, "PRIVATE KEY"):
			r.Keys = append(r.Keys, privateKey(r, b))
		}
	}
}

// privateKey describes a PEM private key by its algorithm and size. The key itself
// is parsed only to read those and is never kept.
func privateKey(r *Result, b *pem.Block) Key {
	k := Key{Kind: "private"}
	if b.Type == "OPENSSH PRIVATE KEY" {
		k.Kind = "ssh-private"
	}
	if b.Type == "ENCRYPTED PRIVATE KEY" { // PKCS #8 encrypts the algorithm too
		k.Encrypted = true
		return k
	}
	priv, err := ssh.ParseRawPrivateKey(pem.EncodeToMemory(b))
	var locked *ssh.PassphraseMissingError
	switch {
	case err == nil:
		k.Alg, k.Bits = privAlg(priv)
	case errors.As(err, &locked):
		k.Encrypted = true
		if locked.PublicKey != nil { // OpenSSH keeps the public half in the clear
			k.Alg, k.Bits = sshKeyAlg(locked.PublicKey)
		} else { // legacy PEM encryption hides the size
			k.Alg = map[string]string{"RSA PRIVATE KEY": "RSA", "EC PRIVATE KEY": "ECDSA", "DSA PRIVATE KEY": "DSA"}[b.Type]
		}
	case b.Type == "DSA PRIVATE KEY": // x/crypto/ssh no longer parses DSA
		k.Alg = "DSA"
	default:
		var info struct {
			Version int
			Alg     pkix.AlgorithmIdentifier
		}
		asn1.Unmarshal(b.Bytes, &info)
		if k.Alg = mldsaOIDs[info.Alg.Algorithm.String()]; k.Alg == "" {
			r.Unknown = append(r.Unknown, fmt.Sprintf("A %s block could not be parsed: %v.", b.Type, err))
		}
	}
	return k
}

// mldsaOIDs name ML-DSA keys that crypto/x509 cannot parse, such as OpenSSL's default
// encoding, which carries both the seed and the expanded key.
var mldsaOIDs = map[string]string{"2.16.840.1.101.3.4.3.17": "ML-DSA-44", "2.16.840.1.101.3.4.3.18": "ML-DSA-65", "2.16.840.1.101.3.4.3.19": "ML-DSA-87"}

func privAlg(priv any) (string, int) {
	if k, ok := priv.(interface{ Public() crypto.PublicKey }); ok {
		return keyAlg(k.Public())
	}
	return "", 0
}

func sshKeyAlg(pk ssh.PublicKey) (string, int) {
	if c, ok := pk.(*ssh.Certificate); ok {
		pk = c.Key
	}
	if c, ok := pk.(ssh.CryptoPublicKey); ok {
		if alg, bits := keyAlg(c.CryptoPublicKey()); alg != "" {
			return alg, bits
		}
	}
	return pk.Type(), 0
}

func readSSHKeys(r *Result, data []byte) {
	for line := range bytes.Lines(data) {
		if t := bytes.TrimSpace(line); len(t) == 0 || t[0] == '#' {
			continue
		}
		if pk, _, _, _, err := ssh.ParseAuthorizedKey(line); err == nil {
			alg, bits := sshKeyAlg(pk)
			r.Keys = append(r.Keys, Key{Kind: "ssh-public", Alg: alg, Bits: bits})
		} else if slices.Contains(strings.Fields(string(line)), "ssh-dss") { // x/crypto/ssh no longer parses DSA
			r.Keys = append(r.Keys, Key{Kind: "ssh-public", Alg: "DSA"})
		}
	}
}

// readJKS lists a Java JKS or JCEKS keystore. Certificates are stored in the clear;
// the password guards only private keys and the trailing integrity check, which
// are skipped.
func readJKS(r *Result, b []byte) {
	bad := false
	take := func(n int) []byte {
		if bad || n < 0 || n > len(b) {
			bad = true
			return nil
		}
		v := b[:n]
		b = b[n:]
		return v
	}
	u32 := func() int {
		if v := take(4); v != nil {
			return int(binary.BigEndian.Uint32(v))
		}
		return 0
	}
	utf := func() { // Java modified UTF-8: a 2-byte length, then the bytes
		if v := take(2); v != nil {
			take(int(binary.BigEndian.Uint16(v)))
		}
	}
	take(4) // magic
	version := u32()
	cert := func() *x509.Certificate {
		if version == 2 {
			utf() // certificate type, "X.509"
		}
		return addCert(r, take(u32()))
	}
	for n := u32(); n > 0 && !bad; n-- {
		tag := u32()
		utf()   // alias
		take(8) // creation time
		switch tag {
		case 1: // private key, encrypted with the key password, then its certificate chain
			take(u32())
			k := Key{Kind: "private", Encrypted: true}
			for i := u32(); i > 0 && !bad; i-- {
				if c := cert(); c != nil && k.Alg == "" {
					k.Alg, k.Bits = keyAlg(c.PublicKey)
				}
			}
			r.Keys = append(r.Keys, k)
		case 2: // trusted certificate
			cert()
		default: // 3: a JCEKS secret key, stored as a serialized Java object
			r.Unknown = append(r.Unknown, "JCEKS secret-key entries were not inspected.")
			return
		}
	}
	if bad {
		r.Unknown = append(r.Unknown, "The keystore is truncated or malformed; entries after the damage were not inspected.")
	}
}

var (
	oidData           = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 1}
	oidKeyBag         = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 12, 10, 1, 1}
	oidShroudedKeyBag = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 12, 10, 1, 2}
	oidCertBag        = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 12, 10, 1, 3}
)

// pfx is the outer structure of a PKCS #12 file (RFC 7292).
type pfx struct {
	Version  int
	AuthSafe contentInfo
	MacData  asn1.RawValue `asn1:"optional"`
}

type contentInfo struct {
	Type    asn1.ObjectIdentifier
	Content asn1.RawValue `asn1:"tag:0,explicit,optional"`
}

type safeBag struct {
	ID    asn1.ObjectIdentifier
	Value asn1.RawValue `asn1:"tag:0,explicit"`
	Attrs asn1.RawValue `asn1:"optional"`
}

func isPFX(data []byte) bool {
	var p pfx
	_, err := asn1.Unmarshal(data, &p)
	return err == nil && p.Version == 3 && p.AuthSafe.Type.Equal(oidData)
}

// octets unwraps the [0] EXPLICIT OCTET STRING that holds a data ContentInfo's content.
func octets(v asn1.RawValue) []byte {
	var b []byte
	asn1.Unmarshal(v.Bytes, &b)
	return b
}

// readPKCS12 lists a PKCS #12 file. x/crypto/pkcs12 opens it if the password is
// empty; otherwise only what is stored in the clear is listed, which covers Java's
// password-less cacerts. Passwords are never guessed.
func readPKCS12(r *Result, data []byte) {
	if blocks, err := pkcs12.ToPEM(data, ""); err == nil {
		for _, b := range blocks {
			if b.Type == "CERTIFICATE" {
				addCert(r, b.Bytes)
				continue
			}
			// ToPEM encodes keys as PKCS #1 (RSA) or SEC 1 (ECDSA). The password is empty,
			// so the key is not protected.
			k := Key{Kind: "private"}
			if rk, err := x509.ParsePKCS1PrivateKey(b.Bytes); err == nil {
				k.Alg, k.Bits = privAlg(rk)
			} else if ek, err := x509.ParseECPrivateKey(b.Bytes); err == nil {
				k.Alg, k.Bits = privAlg(ek)
			}
			r.Keys = append(r.Keys, k)
		}
		return
	}
	var p pfx
	var safe []contentInfo
	if _, err := asn1.Unmarshal(data, &p); err != nil || p.Version != 3 || !p.AuthSafe.Type.Equal(oidData) {
		r.Unknown = append(r.Unknown, "Not a PKCS #12 file this tool can read; not inspected.")
		return
	}
	asn1.Unmarshal(octets(p.AuthSafe.Content), &safe)
	hidden := len(safe) == 0
	for _, ci := range safe {
		var bags []safeBag
		if !ci.Type.Equal(oidData) { // encryptedData: needs the password
			hidden = true
			continue
		}
		if _, err := asn1.Unmarshal(octets(ci.Content), &bags); err != nil {
			hidden = true
		}
		for _, b := range bags {
			switch {
			case b.ID.Equal(oidCertBag):
				var cb struct {
					ID   asn1.ObjectIdentifier
					Cert []byte `asn1:"tag:0,explicit"`
				}
				if _, err := asn1.Unmarshal(b.Value.Bytes, &cb); err == nil {
					addCert(r, cb.Cert)
				}
			case b.ID.Equal(oidKeyBag): // an unencrypted PKCS #8 key
				k, _ := x509.ParsePKCS8PrivateKey(b.Value.Bytes)
				alg, bits := privAlg(k)
				r.Keys = append(r.Keys, Key{Kind: "private", Alg: alg, Bits: bits})
			case b.ID.Equal(oidShroudedKeyBag):
				r.Keys = append(r.Keys, Key{Kind: "private", Encrypted: true})
			}
		}
	}
	if hidden {
		r.Unknown = append(r.Unknown, "Password-protected PKCS #12 contents were not inspected.")
	}
}

// directives are the settings recorded from config files, lower-cased, mapped to the
// file names they count in: ssh and openssl names are common words, so they count
// only in files whose path says ssh or openssl. HAProxy's curves and ssl-min-ver
// options are read from bind lines in readSettings.
var directives = map[string]string{
	"kexalgorithms": "ssh", "hostkeyalgorithms": "ssh", "ciphers": "ssh", "hostkey": "ssh",
	"groups": "openssl", "curves": "openssl", "minprotocol": "openssl", "cipherstring": "openssl",
	"ssl_protocols": "", "ssl_ecdh_curve": "", "ssl_ciphers": "", "ssl_conf_command groups": "", "ssl_conf_command curves": "",
	"sslprotocol": "", "sslciphersuite": "", "sslopensslconfcmd curves": "", "sslopensslconfcmd groups": "",
	"ssl-default-bind-curves": "", "ssl-default-bind-ciphers": "",
	"jdk.tls.disabledalgorithms": "",
}

// readSettings records the cryptographic directives of sshd/ssh, nginx, Apache,
// HAProxy, OpenSSL and java.security files, with their line numbers.
func readSettings(path string, data []byte) []Setting {
	base := strings.ToLower(filepath.Base(path))
	counts := map[string]bool{
		"":        true,
		"ssh":     strings.Contains(strings.ToLower(path), "ssh"),
		"openssl": strings.HasSuffix(base, ".cnf") || strings.Contains(base, "openssl"),
	}
	var out []Setting
	lines := strings.Split(string(data), "\n")
	for i := 0; i < len(lines); i++ {
		n, line := i+1, strings.TrimSuffix(lines[i], "\r")
		// A continuation, as in java.security or Apache. The space around the break
		// becomes one space: Java drops it, and Apache splits words at it.
		for strings.HasSuffix(line, `\`) && i+1 < len(lines) {
			i++
			line = strings.TrimRight(strings.TrimSuffix(line, `\`), " \t") + " " + strings.TrimLeft(strings.TrimSuffix(lines[i], "\r"), " \t\f")
		}
		line, _, _ = strings.Cut(line, "#")
		line = strings.TrimSuffix(strings.TrimSpace(line), ";")
		name, value, ok := strings.Cut(line, "=") // openssl.cnf, java.security, Keyword=value
		if name = strings.TrimSpace(name); !ok || strings.ContainsAny(name, " \t") {
			f := strings.Fields(line)
			if len(f) == 0 {
				continue
			}
			name, value = f[0], strings.Join(f[1:], " ")
			switch strings.ToLower(name) {
			case "ssl_conf_command", "sslopensslconfcmd": // nginx and Apache pass OpenSSL settings through
				if len(f) > 1 {
					name, value = f[0]+" "+f[1], strings.Join(f[2:], " ")
				}
			case "bind", "server", "default-server", "ssl-default-bind-options", "ssl-default-server-options": // HAProxy
				for j := 1; j+1 < len(f); j++ {
					if f[j] == "curves" || f[j] == "ssl-min-ver" {
						out = append(out, Setting{n, f[j], f[j+1]})
					}
				}
			}
		}
		value = strings.Trim(strings.TrimSpace(value), `"'`)
		if d, ok := directives[strings.ToLower(name)]; ok && counts[d] && value != "" {
			out = append(out, Setting{n, name, value})
		}
	}
	return out
}
