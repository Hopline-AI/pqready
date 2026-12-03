package main

import (
	"errors"
	"net"
)

// startTLS runs a service's plaintext STARTTLS exchange on c.
func startTLS(c net.Conn, proto string) error {
	return errors.New("not supported yet")
}
