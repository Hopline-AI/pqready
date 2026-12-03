// Command pqready inventories quantum-vulnerable cryptography on TLS and SSH endpoints.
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

const version = "0.1.0"

func main() {
	file := flag.String("f", "", "read targets from `file`, one per line (# starts a comment)")
	policyName := flag.String("policy", "nist", "`policy` to judge against: nist or cnsa2")
	cbomPath := flag.String("cbom", "", "write a CycloneDX 1.6 CBOM to `file`")
	htmlPath := flag.String("html", "", "write an HTML report to `file`")
	timeout := flag.Duration("timeout", 5*time.Second, "per-connection timeout")
	workers := flag.Int("workers", 8, "endpoints scanned in parallel")
	flag.Usage = func() {
		fmt.Fprintf(os.Stderr, `pqready %s: find quantum-vulnerable cryptography on TLS and SSH endpoints.

Usage: pqready [flags] target...

A target is host, host:port, [ipv6]:port, ssh://host[:port] or https://host[:port].
Plain targets are TLS on 443; port 22 means SSH. Nothing is sent anywhere except the targets.

`, version)
		flag.PrintDefaults()
	}
	flag.Parse()

	p, ok := policies[*policyName]
	if !ok {
		fail("unknown policy %q: use nist or cnsa2", *policyName)
	}
	args := flag.Args()
	if *file != "" {
		lines, err := readLines(*file)
		if err != nil {
			fail("%v", err)
		}
		args = append(args, lines...)
	}
	if len(args) == 0 {
		flag.Usage()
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

	printText(os.Stdout, results, p, at)
	if *cbomPath != "" {
		writeFile(*cbomPath, func(f *os.File) error { return writeCBOM(f, results, p, at) })
	}
	if *htmlPath != "" {
		writeFile(*htmlPath, func(f *os.File) error { return writeHTML(f, results, p, at) })
	}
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
