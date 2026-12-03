// Command pqready inventories quantum-vulnerable cryptography.
package main

import (
	"bufio"
	"flag"
	"fmt"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"
)

const version = "0.2.0"

func main() {
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "local":
			runLocal(os.Args[2:])
			return
		case "diff":
			runDiff(os.Args[2:])
			return
		case "version", "-version", "--version":
			fmt.Println("pqready", version)
			return
		}
	}
	runScan(os.Args[1:])
}

// outputs holds the flags every mode shares: the policy and the report files.
type outputs struct {
	policy, cbom, html, json *string
	redact                   *bool
}

func outputFlags(fs *flag.FlagSet) *outputs {
	return &outputs{
		policy: fs.String("policy", "nist", "`policy` to judge against: nist or cnsa2"),
		cbom:   fs.String("cbom", "", "write a CycloneDX 1.6 CBOM to `file`"),
		html:   fs.String("html", "", "write an HTML report to `file`"),
		json:   fs.String("json", "", "write machine-readable results to `file` (input for pqready diff)"),
		redact: fs.Bool("redact", false, "replace hostnames, IPs, paths and your certificate names with stable pseudonyms in every output"),
	}
}

func (o *outputs) Policy() Policy {
	p, ok := policies[*o.policy]
	if !ok {
		fail("unknown policy %q: use nist or cnsa2", *o.policy)
	}
	return p
}

// emit prints the text report and writes whichever report files were asked for.
func (o *outputs) emit(results []*Result, p Policy, at time.Time) {
	if *o.redact {
		redact(results)
	}
	printText(os.Stdout, results, p, at)
	for _, out := range []struct {
		path  string
		write func(*os.File) error
	}{
		{*o.cbom, func(f *os.File) error { return writeCBOM(f, results, p, at) }},
		{*o.html, func(f *os.File) error { return writeHTML(f, results, p, at) }},
		{*o.json, func(f *os.File) error { return writeJSON(f, results, p, at) }},
	} {
		if out.path != "" {
			writeFile(out.path, out.write)
		}
	}
}

func runScan(args []string) {
	fs := flag.NewFlagSet("pqready", flag.ExitOnError)
	file := fs.String("f", "", "read targets from `file`, one per line (# starts a comment)")
	timeout := fs.Duration("timeout", 5*time.Second, "per-connection timeout")
	workers := fs.Int("workers", 8, "endpoints scanned in parallel")
	o := outputFlags(fs)
	fs.Usage = func() {
		fmt.Fprintf(os.Stderr, `pqready %s: find quantum-vulnerable cryptography.

Usage:
  pqready [flags] target...           scan TLS and SSH endpoints
  pqready local [flags] path...       inventory certificates, keys and crypto settings on disk
  pqready diff old.json new.json      show what changed between two scans

A target is host, host:port, [ipv6]:port, ssh://host[:port] or https://host[:port].
Plain targets are TLS on 443; port 22 means SSH. Nothing is sent anywhere except the targets.

`, version)
		fs.PrintDefaults()
	}
	fs.Parse(args)
	p := o.Policy()

	args = fs.Args()
	if *file != "" {
		lines, err := readLines(*file)
		if err != nil {
			fail("%v", err)
		}
		args = append(args, lines...)
	}
	if len(args) == 0 {
		fs.Usage()
		os.Exit(2)
	}
	var targets []target
	for _, a := range args {
		t, err := parseTarget(a)
		if err != nil {
			fail("bad target %q: %v", a, err)
		}
		targets = append(targets, t)
	}

	fmt.Fprintf(os.Stderr, "pqready %s: scanning %d endpoints. Scan only systems you own or are authorised to test.\n\n", version, len(targets))
	at := time.Now().UTC()
	results := make([]*Result, len(targets))
	sem := make(chan struct{}, max(*workers, 1))
	var wg sync.WaitGroup
	for i, t := range targets {
		wg.Go(func() {
			sem <- struct{}{}
			defer func() { <-sem }()
			results[i] = scan(t, *timeout)
			assess(results[i], p)
		})
	}
	wg.Wait()
	o.emit(results, p, at)
}

func parseTarget(s string) (target, error) {
	raw, explicit := s, strings.Contains(s, "://")
	if !explicit {
		s = "tls://" + s
	}
	u, err := url.Parse(s)
	if err != nil {
		return target{}, err
	}
	t := target{raw: raw, host: u.Hostname(), port: u.Port()}
	switch u.Scheme {
	case "ssh":
		t.proto = "ssh"
	case "tls", "https":
		t.proto = "tls"
	default:
		return target{}, fmt.Errorf("unsupported scheme %q", u.Scheme)
	}
	if t.port == "" {
		t.port = map[string]string{"ssh": "22", "tls": "443"}[t.proto]
	}
	if !explicit && t.port == "22" {
		t.proto = "ssh"
	}
	if t.host == "" {
		return target{}, fmt.Errorf("no host")
	}
	return t, nil
}

func readLines(path string) ([]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var out []string
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line, _, _ := strings.Cut(sc.Text(), "#")
		if line = strings.TrimSpace(line); line != "" {
			out = append(out, line)
		}
	}
	return out, sc.Err()
}

func writeFile(path string, write func(*os.File) error) {
	f, err := os.Create(path)
	if err == nil {
		err = write(f)
		if cerr := f.Close(); err == nil {
			err = cerr
		}
	}
	if err != nil {
		fail("writing %s: %v", path, err)
	}
	fmt.Fprintf(os.Stderr, "wrote %s\n", path)
}

func fail(format string, a ...any) {
	fmt.Fprintf(os.Stderr, "pqready: "+format+"\n", a...)
	os.Exit(1)
}
