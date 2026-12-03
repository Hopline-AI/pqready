package main

import (
	"bytes"
	"cmp"
	"fmt"
	"io"
	"net"
	"slices"
	"strings"
)

// startTLS runs a service's plaintext STARTTLS exchange on c, up to the point
// where the TLS handshake begins.
func startTLS(c net.Conn, proto string) error {
	switch proto {
	case "smtp":
		if _, err := say(c, "", "220"); err != nil {
			return err
		}
		ehlo, err := say(c, "EHLO pqready.invalid", "250")
		if err != nil {
			return err
		}
		if !slices.ContainsFunc(strings.Split(ehlo, "\n"), func(l string) bool {
			return len(l) > 4 && strings.EqualFold(strings.TrimSpace(l[4:]), "STARTTLS")
		}) {
			return fmt.Errorf("server does not offer STARTTLS; EHLO answered %.300q", ehlo)
		}
		_, err = say(c, "STARTTLS", "220")
		return err
	case "imap":
		return chat(c, "* OK", "a1 STARTTLS", "a1 OK")
	case "pop3":
		return chat(c, "+OK", "STLS", "+OK")
	case "ftp":
		return chat(c, "220", "AUTH TLS", "234")
	case "ldap":
		// ExtendedRequest{requestName: 1.3.6.1.4.1.1466.20037}, message ID 1 (RFC 4511 4.14.1).
		req := append([]byte{0x30, 0x1d, 0x02, 0x01, 0x01, 0x77, 0x18, 0x80, 0x16}, "1.3.6.1.4.1.1466.20037"...)
		if _, err := c.Write(req); err != nil {
			return err
		}
		return ldapResult(c)
	case "postgres":
		if _, err := c.Write([]byte{0, 0, 0, 8, 0x04, 0xd2, 0x16, 0x2f}); err != nil { // SSLRequest
			return err
		}
		b := []byte{0}
		if _, err := io.ReadFull(c, b); err != nil {
			return fmt.Errorf("SSLRequest: %w", err)
		}
		if b[0] != 'S' {
			return fmt.Errorf("SSLRequest: server answered %q, not \"S\" (\"N\" means TLS is off)", b)
		}
		return nil
	}
	return fmt.Errorf("unknown protocol %q", proto)
}

// chat reads the greeting, which must start with hello, then sends cmd and
// expects an answer starting with want.
func chat(c net.Conn, hello, cmd, want string) error {
	if _, err := say(c, "", hello); err != nil {
		return err
	}
	_, err := say(c, cmd, want)
	return err
}

// say sends cmd, if any, and reads the server's answer, whose last line must
// start with want. An answer is one line, or several for SMTP and FTP multi-line
// replies and IMAP untagged data. It reads at most 100 lines.
func say(c net.Conn, cmd, want string) (string, error) {
	what := cmp.Or(cmd, "greeting")
	if cmd != "" {
		if _, err := io.WriteString(c, cmd+"\r\n"); err != nil {
			return "", fmt.Errorf("%s: %w", what, err)
		}
	}
	var lines []string
	for {
		line, err := readLine(c)
		lines = append(lines, line)
		text := strings.Join(lines, "\n")
		if err != nil {
			return text, fmt.Errorf("%s: %w (server sent %.300q)", what, err, text)
		}
		first := lines[0]
		more := len(first) > 3 && first[3] == '-' && !strings.HasPrefix(line+" ", first[:3]+" ") ||
			strings.HasPrefix(line, "* ") && !strings.HasPrefix(want, "*")
		switch {
		case !more && !strings.HasPrefix(strings.ToUpper(line), strings.ToUpper(want)):
			return text, fmt.Errorf("%s: server answered %.300q", what, text)
		case !more:
			return text, nil
		case len(lines) == 100:
			return text, fmt.Errorf("%s: answer longer than 100 lines", what)
		}
	}
}

// readLine reads one line of at most 1 KiB. It reads a byte at a time so that
// nothing after the line, such as the server's TLS handshake, is consumed.
func readLine(c net.Conn) (string, error) {
	var line []byte
	b := []byte{0}
	for len(line) < 1024 {
		if _, err := io.ReadFull(c, b); err != nil {
			return string(line), err
		}
		if b[0] == '\n' {
			return strings.TrimSuffix(string(line), "\r"), nil
		}
		line = append(line, b[0])
	}
	return string(line), fmt.Errorf("line longer than 1 KiB")
}

// ldapResult reads the answer to the StartTLS ExtendedRequest and checks that
// its resultCode is success (RFC 4511 4.12).
func ldapResult(c net.Conn) error {
	tag, msg, err := readTLV(c)
	if err != nil {
		return fmt.Errorf("StartTLS request: %w", err)
	}
	r := bytes.NewReader(msg)
	readTLV(r) // messageID
	opTag, op, _ := readTLV(r)
	r = bytes.NewReader(op)
	codeTag, code, _ := readTLV(r)
	readTLV(r) // matchedDN
	_, diag, _ := readTLV(r)
	switch {
	case tag != 0x30 || opTag != 0x78 || codeTag != 0x0a || len(code) != 1:
		return fmt.Errorf("server answered % .64x, not an LDAP ExtendedResponse", msg)
	case code[0] != 0:
		return fmt.Errorf("server answered resultCode %d %.300q", code[0], diag)
	}
	return nil
}

// readTLV reads one BER element of definite length, at most 64 KiB.
func readTLV(r io.Reader) (tag byte, val []byte, err error) {
	h := []byte{0, 0}
	if _, err := io.ReadFull(r, h); err != nil {
		return 0, nil, err
	}
	n := int(h[1])
	if n&0x80 != 0 { // long form: the low bits count the length bytes that follow
		l := make([]byte, n&0x7f)
		if len(l) == 0 || len(l) > 4 {
			return 0, nil, fmt.Errorf("unsupported BER length byte %#x", h[1])
		}
		if _, err := io.ReadFull(r, l); err != nil {
			return 0, nil, err
		}
		n = 0
		for _, b := range l {
			n = n<<8 | int(b)
		}
	}
	if n > 1<<16 {
		return 0, nil, fmt.Errorf("BER element of %d bytes", n)
	}
	val = make([]byte, n)
	_, err = io.ReadFull(r, val)
	return h[0], val, err
}
