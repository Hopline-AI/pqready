// Command pqready inventories quantum-vulnerable cryptography.
package main

import (
	"flag"
	"fmt"
	"net"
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
	portList := fs.String("p", "", "comma-separated `ports` to scan on targets given without one")
	timeout := fs.Duration("timeout", 5*time.Second, "per-connection timeout")
	fs.DurationVar(&connectTimeout, "connect-timeout", connectTimeout, "TCP connect timeout")
	workers := fs.Int("workers", 32, "endpoints scanned in parallel")
	rate := fs.Float64("rate", 0, "at most `n` new connections per second across all targets (0: no limit)")
	dryRun := fs.Bool("dry-run", false, "list the endpoints that would be scanned, then exit without connecting")
	o := outputFlags(fs)
	fs.Usage = func() {
		fmt.Fprintf(os.Stderr, `pqready %s: find quantum-vulnerable cryptography.

Usage:
  pqready [flags] target...           scan TLS and SSH endpoints
  pqready local [flags] path...       inventory certificates, keys and crypto settings on disk
  pqready diff old.json new.json      show what changed between two scans

A target is host, host:port, [ipv6]:port or a CIDR range (IPv4 up to /16, IPv6 up to /112),
optionally with a scheme: ssh, https, smtps, imaps, pop3s, ftps, ldaps, or for STARTTLS smtp,
imap, pop3, ftp, ldap, postgres. Without a scheme the port decides: 22 SSH; 25 and 587 SMTP,
143 IMAP, 110 POP3, 21 FTP, 389 LDAP and 5432 PostgreSQL with STARTTLS; any other port TLS.
The default port is 443 (22 for ssh://). Nothing is sent anywhere except the targets.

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
	ports, err := parsePorts(*portList)
	if err != nil {
		fail("-p: %v", err)
	}
	var targets []target
	for _, a := range args {
		t, err := parseTarget(a, ports)
		if err != nil {
			fail("bad target %q: %v", a, err)
		}
		targets = append(targets, t...)
	}

	if *dryRun {
		for _, t := range targets {
			fmt.Println(dryRunLine(t))
		}
		fmt.Fprintf(os.Stderr, "%d endpoints; nothing was sent\n", len(targets))
		return
	}
	if *rate > 0 {
		pace = time.Tick(time.Duration(float64(time.Second) / *rate))
	}
	fmt.Fprintf(os.Stderr, "pqready %s: scanning %d endpoints. Scan only systems you own or are authorised to test.\n\n", version, len(targets))
	at := time.Now().UTC()
	results, silent, ranged := scanAll(targets, *timeout, *workers, p)
	if ranged > 0 {
		fmt.Fprintf(os.Stderr, "%d of %d range addresses had no listener on the scanned ports\n\n", silent, ranged)
	}
	o.emit(results, p, at)
}

// scanAll scans targets in parallel. Range addresses with no listener are left
// out of the results; it also returns how many there were, of how many in all.
func scanAll(targets []target, timeout time.Duration, workers int, p Policy) (results []*Result, silent, ranged int) {
	all := make([]*Result, len(targets))
	sem := make(chan struct{}, max(workers, 1))
	var wg sync.WaitGroup
	for i, t := range targets {
		sem <- struct{}{} // before starting the goroutine, so a /16 does not start 65536 of them
		wg.Go(func() {
			defer func() { <-sem }()
			all[i] = scan(t, timeout)
			assess(all[i], p)
		})
	}
	wg.Wait()
	for i, r := range all {
		if targets[i].ranged {
			ranged++
			if strings.HasPrefix(r.Err, "unreachable") {
				silent++
				continue
			}
		}
		results = append(results, r)
	}
	return results, silent, ranged
}

func dryRunLine(t target) string {
	s := net.JoinHostPort(t.host, t.port) + "  " + t.proto
	if t.starttls != "" {
		s += " (" + t.starttls + " STARTTLS)"
	}
	return s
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
