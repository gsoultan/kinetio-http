// An independent TLS 1.3 client (Go's crypto/tls) that exercises the
// tachyon TLS server. Run by tests/interop.rs with the server address and
// the certificate to trust. Prints "PASS" and exits 0 when every check
// holds.
package main

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"os"
	"strings"
)

func fail(format string, args ...any) {
	fmt.Printf("FAIL: "+format+"\n", args...)
	os.Exit(1)
}

func dial(addr string, roots *x509.CertPool, protos []string) *tls.Conn {
	conn, err := tls.Dial("tcp", addr, &tls.Config{
		RootCAs:    roots,
		ServerName: "localhost",
		NextProtos: protos,
		MinVersion: tls.VersionTLS13,
	})
	if err != nil {
		fail("dial: %v", err)
	}
	state := conn.ConnectionState()
	if state.Version != tls.VersionTLS13 || state.CipherSuite != tls.TLS_CHACHA20_POLY1305_SHA256 {
		fail("negotiated %x %x", state.Version, state.CipherSuite)
	}
	return conn
}

func echo(conn *tls.Conn, text string) {
	if _, err := conn.Write([]byte(text)); err != nil {
		fail("write: %v", err)
	}
	got := make([]byte, len(text))
	if _, err := io.ReadFull(conn, got); err != nil {
		fail("read: %v", err)
	}
	if string(got) != strings.ToUpper(text) {
		fail("echo: got %q", got)
	}
}

func main() {
	pem, err := os.ReadFile(os.Args[2])
	if err != nil {
		fail("%v", err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(pem) {
		fail("no certificate in %s", os.Args[2])
	}

	// ALPN: the server's preference wins.
	conn := dial(os.Args[1], roots, []string{"http/1.1", "h2"})
	if proto := conn.ConnectionState().NegotiatedProtocol; proto != "h2" {
		fail("alpn: %q", proto)
	}
	echo(conn, "hello from go")
	// Many small writes, then a megabyte in each direction.
	for i := 0; i < 200; i++ {
		echo(conn, fmt.Sprintf("message %d", i))
	}
	big := strings.Repeat("abcdefgh", 1<<17)
	done := make(chan error, 1)
	go func() {
		_, err := conn.Write([]byte(big))
		done <- err
	}()
	got := make([]byte, len(big))
	if _, err := io.ReadFull(conn, got); err != nil {
		fail("big read: %v", err)
	}
	if err := <-done; err != nil {
		fail("big write: %v", err)
	}
	if string(got) != strings.ToUpper(big) {
		fail("big echo differs")
	}
	if err := conn.Close(); err != nil {
		fail("close: %v", err)
	}

	// A response far larger than one record, then a clean end of stream.
	conn = dial(os.Args[1], roots, []string{"http/1.1"})
	if proto := conn.ConnectionState().NegotiatedProtocol; proto != "http/1.1" {
		fail("alpn: %q", proto)
	}
	if _, err := conn.Write([]byte("big 3000000\n")); err != nil {
		fail("write: %v", err)
	}
	if err := conn.CloseWrite(); err != nil {
		fail("close write: %v", err)
	}
	all, err := io.ReadAll(conn)
	if err != nil {
		fail("read all: %v", err)
	}
	if len(all) != 3000000 || bytes.Count(all, []byte("z")) != len(all) {
		fail("big response: %d bytes", len(all))
	}
	conn.Close()

	// No ALPN at all.
	conn = dial(os.Args[1], roots, nil)
	if proto := conn.ConnectionState().NegotiatedProtocol; proto != "" {
		fail("alpn: %q", proto)
	}
	echo(conn, "no alpn")
	conn.Close()
	fmt.Println("PASS")
}
