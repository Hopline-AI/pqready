package main

import (
	"cmp"
	"fmt"
	"slices"
	"strings"
	"time"
)

type Finding struct{ Severity, ID, Detail string }

const (
	high    = "HIGH"
	medium  = "MEDIUM"
	unknown = "UNKNOWN"
	low     = "LOW"
)

var severityRank = map[string]int{high: 0, medium: 1, unknown: 2, low: 3}

type Policy struct {
	Name           string
	TLSKex, SSHKex []string // key exchanges that count as post-quantum
	Transitional   []string // post-quantum key exchanges that fall short of the policy only in form
	AES256Only     bool
	Sunset         time.Time // classical certificates valid past this are flagged
	SunsetSource   string
}

var policies = map[string]Policy{
	"nist": {
		Name:   "nist",
		TLSKex: []string{"X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024", "MLKEM1024"},
		// sntrup761 is not a NIST standard, but it is OpenSSH's long-standing hybrid and
		// does protect recorded traffic.
		SSHKex: []string{"mlkem768x25519-sha256", "mlkem768nistp256-sha256", "mlkem1024nistp384-sha384", "mlkem1024-sha384",
			"sntrup761x25519-sha512", "sntrup761x25519-sha512@openssh.com"},
		Sunset:       time.Date(2035, 1, 1, 0, 0, 0, 0, time.UTC),
		SunsetSource: "NIST IR 8547's proposed 2035 cut-off",
	},
	// NSA's CNSA 2.0 profiles name pure ML-KEM-1024 only (draft-becker-cnsa2-tls-profile-06,
	// draft-becker-cnsa2-ssh-profile-07). Its hybrids with P-384 are transitional.
	"cnsa2": {
		Name:         "cnsa2",
		TLSKex:       []string{"MLKEM1024"},
		SSHKex:       []string{"mlkem1024-sha384"},
		Transitional: []string{"SecP384r1MLKEM1024", "mlkem1024nistp384-sha384"},
		AES256Only:   true,
		Sunset:       time.Date(2033, 1, 1, 0, 0, 0, 0, time.UTC),
		SunsetSource: "CNSA 2.0's 2033 deadline",
	},
}

// isPQ reports whether a key exchange is post-quantum under the most permissive policy.
func isPQ(kex string) bool {
	return slices.Contains(policies["nist"].TLSKex, kex) || slices.Contains(policies["nist"].SSHKex, kex)
}

func assess(r *Result, p Policy) {
	add := func(sev, id, format string, a ...any) {
		r.Findings = append(r.Findings, Finding{sev, id, fmt.Sprintf(format, a...)})
	}
	if r.Err != "" {
		return
	}
	judgeCert := func(c Cert, sunset bool) {
		if (strings.HasPrefix(c.Key, "RSA-") && c.Bits < 2048) || strings.Contains(c.Sig, "SHA1") || strings.Contains(c.Sig, "MD5") {
			add(high, "weak-certificate", "%s uses %s with %s, which is weak even against classical attacks.", c.Subject, c.Key, c.Sig)
		}
		if sunset && !strings.HasPrefix(c.Key, "ML-DSA") && c.NotAfter.After(p.Sunset) {
			add(medium, "long-lived-classical-cert", "%s (%s) is valid until %s, past %s.", c.Subject, c.Key, c.NotAfter.Format("2006-01-02"), p.SunsetSource)
		}
	}
	switch r.Protocol {
	case "tls":
		kexFinding(add, r.PQGroups, p.TLSKex, p, kexName(r))
		if len(r.PQGroups) > 0 && r.Group != "" && !isPQ(r.Group) && !r.PQHelloDropped {
			add(medium, "kex-prefers-classical", "Accepts %s, but chose %s when a modern client offered both.", strings.Join(r.PQGroups, ", "), r.Group)
		}
		if r.PQHelloDropped {
			add(high, "pq-hello-dropped", "A client offering ML-KEM could not connect; a classical-only client could. Something on the path rejects the larger post-quantum ClientHello, which current browsers already send.")
		}
		var legacy []string
		for _, v := range r.Versions {
			if v == "TLS 1.0" || v == "TLS 1.1" {
				legacy = append(legacy, v)
			}
		}
		if len(legacy) > 0 {
			add(high, "legacy-tls", "Accepts %s, deprecated by RFC 8996.", strings.Join(legacy, ", "))
		}
		if r.RSAKeyTransport {
			add(high, "rsa-key-transport", "Accepts RSA key transport (TLS_RSA_* suites), which has no forward secrecy: every recorded session falls with the server's RSA key.")
		}
		if len(r.WeakCiphers) > 0 {
			add(high, "weak-cipher", "Accepts %s.", strings.Join(r.WeakCiphers, "; "))
		}
		if len(r.Unknown) > 0 {
			add(unknown, "probe-inconclusive", "No clear answer (timeout or reset, not a TLS alert): %s.", strings.Join(r.Unknown, "; "))
		}
		if p.AES256Only && r.Cipher != "" && !strings.Contains(r.Cipher, "AES_256") {
			add(medium, "symmetric-below-policy", "Negotiated %s; CNSA 2.0 requires AES-256.", r.Cipher)
		}
		for i, c := range r.Certs {
			// A public CA's own certificates follow that CA's migration, not the customer's.
			judgeCert(c, i == 0 || !r.PublicChain)
		}
		if len(r.Certs) > 0 && !strings.HasPrefix(r.Certs[0].Key, "ML-DSA") {
			add(low, "classical-auth", "Authenticates with a classical %s certificate. Expected today; fix key exchange first, then plan ML-DSA certificates.", r.Certs[0].Key)
		}

	case "ssh":
		if strings.HasPrefix(r.Banner, "SSH-1.") {
			add(high, "legacy-ssh", "Speaks SSH protocol 1 (%s).", r.Banner)
		}
		if len(r.Kex) > 0 {
			var pq []string
			for _, k := range r.Kex {
				if isPQ(k) {
					pq = append(pq, k)
				}
			}
			kexFinding(add, pq, p.SSHKex, p, strings.Join(r.Kex, ", "))
		}
		var legacy []string
		for _, a := range slices.Concat(r.Kex, r.HostKeys, r.Ciphers) {
			if strings.HasSuffix(a, "-sha1") || a == "ssh-rsa" || a == "ssh-dss" ||
				strings.HasPrefix(a, "3des") || strings.HasPrefix(a, "arcfour") || strings.HasPrefix(a, "blowfish") {
				legacy = append(legacy, a)
			}
		}
		if len(legacy) > 0 {
			add(high, "legacy-ssh", "Offers %s.", strings.Join(legacy, ", "))
		}
		if p.AES256Only {
			var below []string
			for _, c := range r.Ciphers {
				if !strings.HasPrefix(c, "aes256") {
					below = append(below, c)
				}
			}
			if len(below) > 0 {
				add(medium, "symmetric-below-policy", "Offers %s; CNSA 2.0 allows only AES-256.", strings.Join(below, ", "))
			}
		}
		if len(r.HostKeys) > 0 && !slices.ContainsFunc(r.HostKeys, func(k string) bool { return strings.Contains(k, "mldsa") }) {
			add(low, "classical-auth", "Host keys are classical (%s). Expected today; fix key exchange first.", strings.Join(r.HostKeys, ", "))
		}

	case "file":
		if isTrustStore(r) {
			pq, late := 0, 0
			for _, c := range r.Certs {
				if strings.HasPrefix(c.Key, "ML-DSA") {
					pq++
				}
				if c.NotAfter.After(p.Sunset) {
					late++
				}
			}
			add(low, "trust-store", "Trust store of %d certificates: %d ML-DSA, %d valid past %s. Roots follow their CAs' migration, so they are listed in the CBOM, not judged one by one.", len(r.Certs), pq, late, p.SunsetSource)
		} else {
			var classical []string
			for _, c := range r.Certs {
				judgeCert(c, true)
				if !strings.HasPrefix(c.Key, "ML-DSA") && !slices.Contains(classical, c.Key) {
					classical = append(classical, c.Key)
				}
			}
			if len(classical) > 0 {
				add(low, "classical-auth", "Holds classical %s certificates. Expected today; fix key exchange first, then plan ML-DSA certificates.", strings.Join(classical, ", "))
			}
		}
		for _, k := range r.Keys {
			if (strings.HasPrefix(k.Alg, "RSA-") && k.Bits < 2048) || strings.HasPrefix(k.Alg, "DSA") {
				add(high, "weak-key", "%s %s key, which is weak even against classical attacks.", k.Alg, k.Kind)
			}
		}
		for _, s := range r.Settings {
			at := fmt.Sprintf("%s on line %d", s.Name, s.Line)
			switch strings.ToLower(s.Name) {
			case "kexalgorithms", "groups", "curves", "ssl_ecdh_curve", "ssl_conf_command groups", "ssl_conf_command curves",
				"sslopensslconfcmd groups", "sslopensslconfcmd curves", "ssl-default-bind-curves":
				pq, accepted := "X25519MLKEM768", p.TLSKex
				if strings.EqualFold(s.Name, "KexAlgorithms") {
					pq, accepted = "mlkem768x25519-sha256", p.SSHKex
				}
				if pinsClassical(s.Value) {
					add(high, "kex-pinned-classical", "%s pins classical key exchange (%s). Upgrading OpenSSL or OpenSSH will not turn on post-quantum key exchange while this pin stays; add %s.", at, s.Value, pq)
				} else if pinsOutside(s.Value, func(g string) bool {
					return slices.ContainsFunc(accepted, func(a string) bool { return strings.EqualFold(a, g) })
				}) {
					add(high, "kex-below-policy", "%s allows no key exchange the %s policy accepts (%s); add %s.", at, p.Name, s.Value, accepted[0])
				}
			case "ssl_protocols", "sslprotocol", "ssl-min-ver", "minprotocol", "jdk.tls.disabledalgorithms":
				if old := allowedLegacy(s); len(old) > 0 {
					add(high, "legacy-tls", "%s allows %s.", at, strings.Join(old, ", "))
				}
			}
		}
		for _, u := range r.Unknown {
			add(unknown, "not-inspected", "%s", u)
		}
	}
	slices.SortStableFunc(r.Findings, func(a, b Finding) int { return severityRank[a.Severity] - severityRank[b.Severity] })
}

func kexName(r *Result) string {
	switch {
	case r.Group != "":
		return r.Group
	case strings.HasPrefix(r.Cipher, "TLS_RSA_"):
		return "RSA key transport"
	}
	return "classical ECDHE or DHE"
}

// isTrustStore reports whether a file is a bundle of CA roots, such as /etc/ssl/cert.pem
// or Java's cacerts. Its roots follow their CAs' migration, so they are not judged one by one.
func isTrustStore(r *Result) bool {
	roots := 0
	for _, c := range r.Certs {
		if c.Subject == c.Issuer {
			roots++
		}
	}
	return r.Protocol == "file" && roots >= 5
}

// pinsClassical reports whether a configured key-exchange or group list leaves out every
// post-quantum option. OpenSSH's +, - and ^ forms edit the defaults, and OpenSSL's DEFAULT
// and nginx's auto keep them, so those pin nothing.
func pinsClassical(list string) bool {
	return pinsOutside(list, func(g string) bool {
		l := strings.ToLower(g)
		return isPQ(g) || strings.Contains(l, "mlkem") || strings.Contains(l, "kyber") || strings.Contains(l, "sntrup")
	})
}

// pinsOutside reports whether list is an explicit pin with no entry that ok accepts.
func pinsOutside(list string, ok func(string) bool) bool {
	if strings.IndexAny(list, "+-^") == 0 {
		return false
	}
	for _, g := range strings.FieldsFunc(list, func(c rune) bool { return strings.ContainsRune(":,/ \t", c) }) {
		g = strings.TrimLeft(g, "?*") // OpenSSL 3.5: ? skips unknown groups, * sends a key share
		if l := strings.ToLower(g); l == "default" || l == "auto" || ok(g) {
			return false
		}
	}
	return true
}

var legacyVersions = map[string]string{"sslv2": "SSLv2", "sslv3": "SSLv3", "tlsv1": "TLSv1", "tlsv1.0": "TLSv1", "tlsv1.1": "TLSv1.1"}

// allowedLegacy lists the protocol versions below TLS 1.2 that a setting allows.
func allowedLegacy(s Setting) []string {
	var on []string
	v := strings.ToLower(s.Value)
	switch strings.ToLower(s.Name) {
	case "ssl_protocols": // nginx: the versions allowed
		on = strings.Fields(v)
	case "ssl-min-ver", "minprotocol": // the lowest version allowed, so it and every later one
		order := []string{"sslv3", "tlsv1", "tlsv1.1"}
		if i := slices.Index(order, strings.TrimSuffix(v, ".0")); i >= 0 {
			on = order[i:]
		}
	case "sslprotocol": // Apache: all, +v and -v edit the set; a bare version replaces it
		set := map[string]bool{}
		for _, t := range strings.Fields(v) {
			op, name := t[0], strings.TrimLeft(t, "+-")
			if op != '+' && op != '-' {
				clear(set)
			}
			names := []string{name}
			if name == "all" {
				names = []string{"tlsv1", "tlsv1.1", "tlsv1.2", "tlsv1.3"}
			}
			for _, n := range names {
				set[n] = op != '-'
			}
		}
		for n, ok := range set {
			if ok {
				on = append(on, n)
			}
		}
	case "jdk.tls.disabledalgorithms": // Java: versions left off the list are allowed
		off := strings.Split(v, ",")
		for _, n := range []string{"sslv3", "tlsv1", "tlsv1.1"} {
			if !slices.ContainsFunc(off, func(o string) bool { return strings.TrimSpace(o) == n }) {
				on = append(on, n)
			}
		}
	}
	var old []string
	for _, n := range on {
		if l, ok := legacyVersions[n]; ok && !slices.Contains(old, l) {
			old = append(old, l)
		}
	}
	slices.Sort(old)
	return old
}

// kexFinding flags an endpoint whose post-quantum key exchanges (pq) include none the policy accepts.
func kexFinding(add func(string, string, string, ...any), pq, accepted []string, p Policy, classical string) {
	if slices.ContainsFunc(pq, func(k string) bool { return slices.Contains(accepted, k) }) {
		return
	}
	if i := slices.IndexFunc(pq, func(k string) bool { return slices.Contains(p.Transitional, k) }); i >= 0 {
		add(medium, "kex-transitional", "Supports %s, a hybrid with the right ML-KEM strength; the %s policy names %s on its own.", pq[i], p.Name, strings.Join(accepted, " or "))
		return
	}
	if len(pq) > 0 {
		add(high, "kex-below-policy", "Supports %s, but the %s policy requires %s.", strings.Join(pq, ", "), p.Name, strings.Join(accepted, " or "))
		return
	}
	add(high, "kex-not-pq", "Key exchange is classical (%s). Traffic recorded today can be decrypted once a large quantum computer exists.", classical)
}

// fixes holds one line of remediation per finding ID; "id/ssh" overrides it for SSH.
// Versions are from vendor release notes read on 2026-12-04; docs/REMEDIATION.md has the sources.
var fixes = map[string]string{
	"kex-not-pq":                 "Enable hybrid X25519MLKEM768 with TLS 1.3. It is on by default in OpenSSL 3.5+, Go 1.24+, JDK 27+, Caddy 2.10+ and Envoy 1.40+; Windows Schannel and most appliances need it switched on. nginx on OpenSSL 3.5: ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;",
	"kex-not-pq/ssh":             "Upgrade to OpenSSH 10.0+ (mlkem768x25519-sha256 is the default; 9.9 offers it, 9.0 offers sntrup761x25519-sha512) and check that KexAlgorithms does not remove it.",
	"kex-below-policy":           "Offer ML-KEM-1024 first, e.g. OpenSSL 3.5+ Groups MLKEM1024:SecP384r1MLKEM1024:X25519MLKEM768. Go 1.27+ supports MLKEM1024.",
	"kex-below-policy/ssh":       "Upstream OpenSSH has no ML-KEM-1024 method yet. Some vendor builds offer mlkem1024nistp384-sha384; record an exception until one offering mlkem1024-sha384 exists.",
	"kex-transitional":           "Add pure MLKEM1024 ahead of the hybrid, e.g. OpenSSL 3.5+ Groups MLKEM1024:SecP384r1MLKEM1024. NSA's draft CNSA 2.0 profiles name ML-KEM-1024 on its own.",
	"kex-transitional/ssh":       "NSA's draft CNSA 2.0 SSH profile names mlkem1024-sha384. Move to it when your SSH server offers it; until then record the hybrid as an exception.",
	"kex-prefers-classical":      "The server's group order puts a classical group first. List the hybrid first: nginx ssl_ecdh_curve X25519MLKEM768:X25519; Apache SSLOpenSSLConfCmd Groups X25519MLKEM768:X25519; Windows Enable-TlsEccCurve with -Position 0.",
	"pq-hello-dropped":           "A firewall, IPS or load balancer drops the larger ClientHello (it spans two TCP packets). Upgrade that device's firmware (known cases: tldr.fail). Turning off post-quantum key exchange in clients is not a fix.",
	"probe-inconclusive":         "The server closed or timed out without a TLS alert. Rescan with a longer -timeout; if it repeats, check for a middlebox between scanner and server.",
	"legacy-tls":                 "Disable TLS 1.0 and 1.1 (RFC 8996) and enable TLS 1.3, which hybrid key exchange needs. nginx: ssl_protocols TLSv1.2 TLSv1.3; Apache: SSLProtocol -all +TLSv1.2 +TLSv1.3",
	"rsa-key-transport":          "Remove TLS_RSA_WITH_* suites: no forward secrecy, so recorded traffic falls with the RSA key. Allow ECDHE suites only, e.g. nginx ssl_ciphers ECDHE+AESGCM:ECDHE+CHACHA20;",
	"weak-cipher":                "Disable RC4, 3DES, NULL, EXPORT and anonymous suites (RFC 9325). Keep AES-GCM and ChaCha20-Poly1305 only.",
	"symmetric-below-policy":     "CNSA 2.0 requires AES-256: prefer TLS_AES_256_GCM_SHA384, and ECDHE AES256-GCM-SHA384 suites in TLS 1.2.",
	"symmetric-below-policy/ssh": "CNSA 2.0 requires AES-256: set Ciphers aes256-gcm@openssh.com,aes256-ctr",
	"weak-certificate":           "Reissue with RSA-2048+ or ECDSA P-256+ and a SHA-256+ signature.",
	"weak-key":                   "Replace this key with RSA-2048+, ECDSA P-256+ or Ed25519, and reissue whatever it signs.",
	"long-lived-classical-cert":  "Shorten the validity, or plan to replace it with ML-DSA before the policy's cut-off. Private CAs first: they sign everything below them.",
	"classical-auth":             "Expected today: public CAs cannot issue ML-DSA certificates yet. Fix key exchange first; plan ML-DSA for private PKI.",
	"classical-auth/ssh":         "Expected today. Fix key exchange first; plan post-quantum host keys once your SSH server supports them.",
	"kex-pinned-classical":       "Put X25519MLKEM768 (SSH: mlkem768x25519-sha256) first in the list, or delete the setting to inherit the library default.",
	"legacy-ssh":                 "Upgrade the SSH server and remove diffie-hellman-group1-sha1, ssh-dss and ssh-rsa (SHA-1) from its configuration.",
	"trust-store":                "Nothing to do: roots change as their CAs migrate. Keep the bundle updated.",
	"not-inspected":              "Inspect it by hand, or rerun with the password-protected parts unlocked.",
}

func fix(r *Result, id string) string {
	return cmp.Or(fixes[id+"/"+r.Protocol], fixes[id])
}
