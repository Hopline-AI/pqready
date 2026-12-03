package main

import (
	"cmp"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
)

// runDiff compares two -json scans. It exits 1 when a new HIGH finding appeared,
// so a scheduled re-scan can fail a pipeline on regression.
func runDiff(args []string) {
	if len(args) != 2 {
		fail("usage: pqready diff old.json new.json")
	}
	old, cur := loadScan(args[0]), loadScan(args[1])
	if old.Policy != cur.Policy {
		fmt.Fprintf(os.Stderr, "pqready: warning: the scans used different policies (%s, %s)\n", old.Policy, cur.Policy)
	}
	if writeDiff(os.Stdout, old, cur) {
		os.Exit(1)
	}
}

func loadScan(path string) Scan {
	b, err := os.ReadFile(path)
	if err != nil {
		fail("%v", err)
	}
	var s Scan
	if err := json.Unmarshal(b, &s); err != nil {
		fail("%s: not a pqready -json file: %v", path, err)
	}
	return s
}

// writeDiff prints what changed per endpoint and reports whether any new HIGH finding appeared.
func writeDiff(w io.Writer, old, cur Scan) (regressed bool) {
	key := func(r *Result) string { return r.Protocol + " " + r.StartTLS + " " + r.Addr }
	before := map[string]*Result{}
	for _, r := range old.Results {
		before[key(r)] = r
	}
	fmt.Fprintf(w, "%s → %s\n\n", old.At.Format("2006-01-02 15:04 MST"), cur.At.Format("2006-01-02 15:04 MST"))

	var fixed, added int
	seen := map[string]bool{}
	for _, r := range cur.Results {
		seen[key(r)] = true
		o := before[key(r)]
		var lines []string
		switch {
		case o == nil:
			lines = append(lines, "  new endpoint")
			o = &Result{}
		case r.Err != "" && o.Err == "":
			fmt.Fprintf(w, "%s\n  not scanned this time: %s\n\n", r.Addr, r.Err)
			continue
		}
		if a, b := strings.Join(pqOffered(o), ", "), strings.Join(pqOffered(r), ", "); o.Addr != "" && a != b {
			lines = append(lines, fmt.Sprintf("  post-quantum key exchange: %s → %s", cmp.Or(a, "none"), cmp.Or(b, "none")))
		}
		gone, came := findingDiff(o.Findings, r.Findings)
		for _, f := range gone {
			lines = append(lines, fmt.Sprintf("  fixed  %-8s %s  %s", f.Severity, f.ID, f.Detail))
		}
		for _, f := range came {
			lines = append(lines, fmt.Sprintf("  new    %-8s %s  %s", f.Severity, f.ID, f.Detail))
			regressed = regressed || f.Severity == high
		}
		fixed, added = fixed+len(gone), added+len(came)
		if len(lines) > 0 {
			fmt.Fprintf(w, "%s\n%s\n\n", r.Addr, strings.Join(lines, "\n"))
		}
	}
	for _, r := range old.Results {
		if !seen[key(r)] {
			fmt.Fprintf(w, "%s\n  not in the new scan\n\n", r.Addr)
		}
	}
	so, sn := summarise(old.Results), summarise(cur.Results)
	fmt.Fprintf(w, "meet the %s key-exchange policy: %d/%d → %d/%d · high findings %d → %d · %d fixed, %d new\n",
		cur.Policy, so.Ready, so.Scanned, sn.Ready, sn.Scanned, so.High, sn.High, fixed, added)
	return regressed
}

// findingDiff returns the findings only in a (gone) and only in b (came), counting duplicates.
func findingDiff(a, b []Finding) (gone, came []Finding) {
	left := map[Finding]int{}
	for _, f := range a {
		left[f]++
	}
	for _, f := range b {
		if left[f] > 0 {
			left[f]--
		} else {
			came = append(came, f)
		}
	}
	for _, f := range a {
		if left[f] > 0 {
			left[f]--
			gone = append(gone, f)
		}
	}
	return gone, came
}
