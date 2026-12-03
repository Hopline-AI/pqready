package main

import (
	"cmp"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"
)

var ipv4 = regexp.MustCompile(`\b\d{1,3}(?:\.\d{1,3}){3}\b`)

// redact replaces, in place, everything in results that identifies the scanned
// organisation: hostnames, IP addresses, directories, and the names, fingerprints
// and exact dates of its own certificates. Public CA names are kept. Pseudonyms
// are an HMAC of the original, stable across scans that share PQREADY_REDACT_KEY.
func redact(results []*Result) {
	key := []byte(os.Getenv("PQREADY_REDACT_KEY"))
	if len(key) == 0 {
		key = make([]byte, 32)
		rand.Read(key)
		fmt.Fprintln(os.Stderr, "pqready: -redact: set PQREADY_REDACT_KEY to keep pseudonyms stable across scans")
	}
	alias := func(kind, s string) string {
		m := hmac.New(sha256.New, key)
		m.Write([]byte(s))
		return kind + "-" + hex.EncodeToString(m.Sum(nil))[:8]
	}

	names := map[string]string{}
	add := func(kind, s string) {
		if _, done := names[s]; s != "" && !done {
			names[s] = alias(kind, s)
		}
	}
	for _, r := range results {
		if r.Protocol == "file" {
			add("dir", filepath.Dir(r.Addr))
		} else if host, _, err := net.SplitHostPort(r.Addr); err == nil {
			add("host", host)
		}
		add("ip", r.IP) // also catches IPv6, which the IPv4 pattern below does not
		for i := range r.Certs {
			if own := i == 0 || !r.PublicChain; own {
				c := &r.Certs[i]
				add("host", commonName(c.Subject)) // same alias as the hostname it usually is
				add("subject", c.Subject)
				if !r.PublicChain {
					add("host", commonName(c.Issuer))
					add("issuer", c.Issuer)
				}
				// A fingerprint or exact validity time finds the certificate in public CT logs.
				c.Fingerprint = alias("cert", c.Fingerprint)
				c.NotBefore, c.NotAfter = c.NotBefore.Truncate(24*time.Hour), c.NotAfter.Truncate(24*time.Hour)
			}
		}
	}
	// Longest first, so a subject DN is replaced whole before the hostname inside it.
	olds := make([]string, 0, len(names))
	for s := range names {
		olds = append(olds, s)
	}
	slices.SortFunc(olds, func(a, b string) int { return cmp.Compare(len(b), len(a)) })
	var pairs []string
	for _, s := range olds {
		pairs = append(pairs, s, names[s])
	}
	rep := strings.NewReplacer(pairs...)
	clean := func(s string) string {
		return ipv4.ReplaceAllStringFunc(rep.Replace(s), func(ip string) string { return alias("ip", ip) })
	}

	for _, r := range results {
		r.Target, r.Addr, r.IP, r.Err = clean(r.Target), clean(r.Addr), clean(r.IP), clean(r.Err)
		for i := range r.Certs {
			r.Certs[i].Subject, r.Certs[i].Issuer = clean(r.Certs[i].Subject), clean(r.Certs[i].Issuer)
		}
		for i := range r.Findings {
			r.Findings[i].Detail = clean(r.Findings[i].Detail)
		}
		for i := range r.Unknown {
			r.Unknown[i] = clean(r.Unknown[i])
		}
		for i := range r.Settings {
			r.Settings[i].Value = clean(r.Settings[i].Value)
		}
	}
}

func commonName(dn string) string {
	_, cn, ok := strings.Cut(dn, "CN=")
	if !ok {
		return ""
	}
	cn, _, _ = strings.Cut(cn, ",")
	return cn
}
