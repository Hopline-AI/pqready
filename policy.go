package main

import (
	"fmt"
	"slices"
	"strings"
	"time"
)

// This file is the only place that judges algorithms.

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
	AES256Only     bool
	Sunset         time.Time // classical certificates valid past this are flagged
	SunsetSource   string
}

var policies = map[string]Policy{
	"nist": {
		Name:   "nist",
		TLSKex: []string{"X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024", "MLKEM1024"},
		// sntrup761 is not a NIST standard, but it is OpenSSH's long-standing hybrid and
		// does protect recorded traffic; the report names it so readers can judge.
		SSHKex: []string{"mlkem768x25519-sha256", "mlkem768nistp256-sha256", "mlkem1024nistp384-sha384",
			"sntrup761x25519-sha512", "sntrup761x25519-sha512@openssh.com"},
		Sunset:       time.Date(2035, 1, 1, 0, 0, 0, 0, time.UTC),
		SunsetSource: "NIST IR 8547's proposed 2035 cut-off",
	},
	"cnsa2": {
		Name:         "cnsa2",
		TLSKex:       []string{"SecP384r1MLKEM1024", "MLKEM1024"},
		SSHKex:       []string{"mlkem1024nistp384-sha384"},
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
	switch r.Protocol {
	case "tls":
		kexFinding(add, r.PQGroups, p.TLSKex, p.Name, kexName(r))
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
			if (strings.HasPrefix(c.Key, "RSA-") && c.Bits < 2048) || strings.Contains(c.Sig, "SHA1") || strings.Contains(c.Sig, "MD5") {
				add(high, "weak-certificate", "%s uses %s with %s, which is weak even against classical attacks.", c.Subject, c.Key, c.Sig)
			}
			// A public CA's own certificates follow that CA's migration, not the customer's.
			if !strings.HasPrefix(c.Key, "ML-DSA") && c.NotAfter.After(p.Sunset) && (i == 0 || !r.PublicChain) {
				add(medium, "long-lived-classical-cert", "%s (%s) is valid until %s, past %s.", c.Subject, c.Key, c.NotAfter.Format("2006-01-02"), p.SunsetSource)
			}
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
			kexFinding(add, pq, p.SSHKex, p.Name, strings.Join(r.Kex, ", "))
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
	}
	slices.SortStableFunc(r.Findings, func(a, b Finding) int { return severityRank[a.Severity] - severityRank[b.Severity] })
}

// kexName names the key exchange a TLS endpoint negotiated.
func kexName(r *Result) string {
	switch {
	case r.Group != "":
		return r.Group
	case strings.HasPrefix(r.Cipher, "TLS_RSA_"):
		return "RSA key transport"
	}
	return "classical ECDHE or DHE"
}

// kexFinding flags an endpoint whose post-quantum key exchanges (pq) include none the policy accepts.
func kexFinding(add func(string, string, string, ...any), pq, accepted []string, policy, classical string) {
	for _, k := range pq {
		if slices.Contains(accepted, k) {
			return
		}
	}
	if len(pq) > 0 {
		add(high, "kex-below-policy", "Supports %s, but the %s policy requires %s.", strings.Join(pq, ", "), policy, strings.Join(accepted, " or "))
		return
	}
	add(high, "kex-not-pq", "Key exchange is classical (%s). Traffic recorded today can be decrypted once a large quantum computer exists.", classical)
}
