package main

import (
	"bytes"
	"strings"
	"testing"
	"time"
)

func TestRedact(t *testing.T) {
	sample := func() []*Result {
		leaf := "CN=netbanking.bank.example,O=Example Bank Ltd,C=IN"
		return []*Result{
			{Target: "netbanking.bank.example", Addr: "netbanking.bank.example:443", IP: "2001:db8::5", Protocol: "tls", PublicChain: true,
				Certs: []Cert{
					{Subject: leaf, Issuer: "CN=Sectigo DV E36,O=Sectigo Limited,C=GB", Fingerprint: "ab12cd",
						NotAfter: time.Date(2027, 3, 4, 5, 6, 7, 0, time.UTC)},
					{Subject: "CN=Sectigo DV E36,O=Sectigo Limited,C=GB", Issuer: "CN=Sectigo Root"},
				},
				Findings: []Finding{{low, "classical-auth", leaf + " uses ECDSA"}}},
			{Addr: "10.20.30.40:22", Protocol: "ssh", Findings: []Finding{{high, "kex-not-pq", "seen on 10.20.30.40"}}},
			{Addr: "core.bank.example:443", Protocol: "tls", Err: "unreachable: dial tcp 192.168.7.9:443: i/o timeout"},
			{Addr: "/srv/bank-example/nginx/nginx.conf", Protocol: "file",
				Settings: []Setting{{Line: 3, Name: "ssl_certificate", Value: "/etc/tls/netbanking.bank.example.pem"}}},
		}
	}
	render := func(rs []*Result) string {
		var b bytes.Buffer
		writeJSON(&b, rs, policies["nist"], time.Now())
		writeHTML(&b, rs, policies["nist"], time.Now())
		writeCBOM(&b, rs, policies["nist"], time.Now())
		printText(&b, rs, policies["nist"], time.Now())
		return b.String()
	}

	t.Setenv("PQREADY_REDACT_KEY", "k1")
	a := sample()
	redact(a)
	out := render(a)
	for _, leak := range []string{"bank.example", "Example Bank", "10.20.30.40", "192.168.7.9", "/srv/bank-example", "ab12cd", "05:06:07", "2001:db8::5"} {
		if strings.Contains(out, leak) {
			t.Errorf("redacted output still contains %q", leak)
		}
	}
	for _, keep := range []string{"Sectigo", "nginx.conf", ":443", "kex-not-pq"} {
		if !strings.Contains(out, keep) {
			t.Errorf("redacted output lost %q", keep)
		}
	}

	if !strings.HasPrefix(a[0].Addr, "host-") || strings.Contains(out, "cn-") {
		t.Errorf("a hostname that is also a certificate CN should get one host alias; Addr %s", a[0].Addr)
	}
	b := sample()
	redact(b)
	if a[0].Addr != b[0].Addr {
		t.Errorf("same key gave different pseudonyms: %s, %s", a[0].Addr, b[0].Addr)
	}
	t.Setenv("PQREADY_REDACT_KEY", "k2")
	c := sample()
	redact(c)
	if a[0].Addr == c[0].Addr {
		t.Error("different keys gave the same pseudonym")
	}
}
