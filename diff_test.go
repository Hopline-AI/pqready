package main

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestDiff(t *testing.T) {
	notPQ := Finding{high, "kex-not-pq", "Key exchange is classical (X25519)."}
	auth := Finding{low, "classical-auth", "classical cert"}
	old := Scan{Policy: "nist", At: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC), Results: []*Result{
		{Addr: "a:443", Protocol: "tls", Findings: []Finding{notPQ, auth}},
		{Addr: "b:443", Protocol: "tls", PQGroups: []string{"X25519MLKEM768"}, Findings: []Finding{auth}},
		{Addr: "gone:443", Protocol: "tls"},
	}}
	cur := Scan{Policy: "nist", At: time.Date(2026, 12, 8, 0, 0, 0, 0, time.UTC), Results: []*Result{
		{Addr: "a:443", Protocol: "tls", PQGroups: []string{"X25519MLKEM768"}, Findings: []Finding{auth}},
		{Addr: "b:443", Protocol: "tls", PQGroups: []string{"X25519MLKEM768"}, Findings: []Finding{auth}},
		{Addr: "c:443", Protocol: "tls", Findings: []Finding{notPQ}},
	}}

	// Round-trip through -json to prove diff reads what the scanner writes.
	var buf bytes.Buffer
	if err := writeJSON(&buf, cur.Results, policies["nist"], cur.At); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(buf.Bytes(), &cur); err != nil {
		t.Fatal(err)
	}

	var out bytes.Buffer
	regressed := writeDiff(&out, old, cur)
	got := out.String()
	for _, want := range []string{
		"post-quantum key exchange: none → X25519MLKEM768",
		"fixed  HIGH     kex-not-pq",
		"c:443\n  new endpoint\n  new    HIGH     kex-not-pq",
		"gone:443\n  not in the new scan",
		"high findings 1 → 1 · 1 fixed, 1 new",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("diff lacks %q:\n%s", want, got)
		}
	}
	if strings.Contains(got, "b:443") {
		t.Errorf("unchanged endpoint b:443 should not be listed:\n%s", got)
	}
	if !regressed {
		t.Error("a new HIGH finding should count as a regression")
	}
}
