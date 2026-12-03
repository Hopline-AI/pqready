package main

import (
	"bufio"
	"cmp"
	"fmt"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"strings"
)

// schemes maps a target's scheme to its protocol, STARTTLS dialect and default port.
var schemes = map[string]struct{ proto, starttls, port string }{
	"tls": {"tls", "", "443"}, "https": {"tls", "", "443"}, "ssh": {"ssh", "", "22"},
	"smtp": {"tls", "smtp", "25"}, "imap": {"tls", "imap", "143"}, "pop3": {"tls", "pop3", "110"},
	"ftp": {"tls", "ftp", "21"}, "ldap": {"tls", "ldap", "389"}, "postgres": {"tls", "postgres", "5432"},
	"smtps": {"tls", "", "465"}, "imaps": {"tls", "", "993"}, "pop3s": {"tls", "", "995"},
	"ftps": {"tls", "", "990"}, "ldaps": {"tls", "", "636"},
}

// wellKnown is the scheme assumed for a port when the target names none. Other ports are TLS.
var wellKnown = map[string]string{"22": "ssh", "25": "smtp", "587": "smtp", "143": "imap", "110": "pop3",
	"21": "ftp", "389": "ldap", "5432": "postgres"}

// parseTarget turns one target into endpoints: a host, or every address of a
// CIDR range, on each of ports when the target gives no port itself.
func parseTarget(s string, ports []string) ([]target, error) {
	scheme, rest, explicit := strings.Cut(s, "://")
	scheme = strings.ToLower(scheme)
	if !explicit {
		scheme, rest = "tls", s
	}
	if _, ok := schemes[scheme]; !ok {
		return nil, fmt.Errorf("unsupported scheme %q", scheme)
	}

	var hosts []string
	port := ""
	prefix, err := netip.ParsePrefix(rest)
	ranged := err == nil
	if ranged {
		limit := 112
		if prefix.Addr().Is4() {
			limit = 16
		}
		if prefix.Bits() < limit {
			return nil, fmt.Errorf("range larger than /%d: split it into smaller ranges", limit)
		}
		for a := prefix.Masked().Addr(); prefix.Contains(a); a = a.Next() {
			hosts = append(hosts, a.String())
		}
	} else {
		u, err := url.Parse(scheme + "://" + rest)
		if err != nil {
			return nil, err
		}
		if u.Hostname() == "" {
			return nil, fmt.Errorf("no host")
		}
		hosts, port = []string{u.Hostname()}, u.Port()
	}

	if port != "" {
		ports = []string{port}
	} else if len(ports) == 0 {
		ports = []string{schemes[scheme].port}
	}
	var out []target
	for _, h := range hosts {
		for _, p := range ports {
			sc := scheme
			if !explicit {
				sc = cmp.Or(wellKnown[p], "tls")
			}
			out = append(out, target{raw: s, host: h, port: p, proto: schemes[sc].proto,
				starttls: schemes[sc].starttls, ranged: ranged})
		}
	}
	return out, nil
}

// parsePorts reads the -p list: comma-separated ports.
func parsePorts(s string) ([]string, error) {
	if s == "" {
		return nil, nil
	}
	ports := strings.Split(s, ",")
	for i, p := range ports {
		n, err := strconv.Atoi(strings.TrimSpace(p))
		if err != nil || n < 1 || n > 65535 {
			return nil, fmt.Errorf("bad port %q", p)
		}
		ports[i] = strconv.Itoa(n)
	}
	return ports, nil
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
