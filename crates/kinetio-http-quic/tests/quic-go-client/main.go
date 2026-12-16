// A quic-go client that exercises tachyon's QUIC server: the test in
// ../interop.rs runs it against an echo server. Usage:
//
//	quic-go-client <address> <CA certificate file>
package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"os"
	"sync"
	"time"

	"github.com/quic-go/quic-go"
)

func fail(format string, args ...any) {
	fmt.Printf("FAIL: "+format+"\n", args...)
	os.Exit(1)
}

// echo sends data on a new stream and returns what comes back.
func echo(ctx context.Context, conn *quic.Conn, data []byte) []byte {
	stream, err := conn.OpenStreamSync(ctx)
	if err != nil {
		fail("open stream: %v", err)
	}
	go func() {
		if _, err := stream.Write(data); err != nil {
			fail("write: %v", err)
		}
		stream.Close()
	}()
	reply, err := io.ReadAll(stream)
	if err != nil {
		fail("read: %v", err)
	}
	return reply
}

func main() {
	if len(os.Args) != 3 {
		fail("usage: quic-go-client <address> <CA file>")
	}
	pem, err := os.ReadFile(os.Args[2])
	if err != nil {
		fail("read CA: %v", err)
	}
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(pem)
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()

	conn, err := quic.DialAddr(ctx, os.Args[1], &tls.Config{
		RootCAs:    roots,
		ServerName: "localhost",
		NextProtos: []string{"echo"},
	}, &quic.Config{})
	if err != nil {
		fail("dial: %v", err)
	}
	if proto := conn.ConnectionState().TLS.NegotiatedProtocol; proto != "echo" {
		fail("negotiated %q", proto)
	}

	// The server greets on a stream of its own.
	greeting, err := conn.AcceptUniStream(ctx)
	if err != nil {
		fail("accept uni stream: %v", err)
	}
	text, err := io.ReadAll(greeting)
	if err != nil || string(text) != "hello from tachyon" {
		fail("greeting %q: %v", text, err)
	}

	// A small echo.
	if reply := echo(ctx, conn, []byte("hello quic")); string(reply) != "HELLO QUIC" {
		fail("small echo: %q", reply)
	}
	// An empty stream: only a FIN each way.
	if reply := echo(ctx, conn, nil); len(reply) != 0 {
		fail("empty echo: %q", reply)
	}

	// A large echo, many times every flow control window.
	big := make([]byte, 6<<20)
	for i := range big {
		big[i] = 'a' + byte((i*7+i/251)%26)
	}
	want := sha256.Sum256(bytes.ToUpper(big))
	reply := echo(ctx, conn, big)
	if len(reply) != len(big) || sha256.Sum256(reply) != want {
		fail("large echo: %d bytes back", len(reply))
	}

	// More streams, one after another, than the initial stream limit.
	for i := 0; i < 350; i++ {
		message := fmt.Sprintf("stream number %d", i)
		if reply := echo(ctx, conn, []byte(message)); string(reply) != string(bytes.ToUpper([]byte(message))) {
			fail("sequential echo %d: %q", i, reply)
		}
	}

	// Streams side by side.
	var group sync.WaitGroup
	for i := 0; i < 60; i++ {
		group.Add(1)
		go func(i int) {
			defer group.Done()
			message := bytes.Repeat([]byte(fmt.Sprintf("concurrent %d ", i)), 3000)
			if reply := echo(ctx, conn, message); !bytes.Equal(reply, bytes.ToUpper(message)) {
				fail("concurrent echo %d: %d bytes", i, len(reply))
			}
		}(i)
	}
	group.Wait()

	// A stream the client gives up on, and one it stops reading.
	abandoned, err := conn.OpenStreamSync(ctx)
	if err != nil {
		fail("open stream: %v", err)
	}
	abandoned.Write([]byte("never mind"))
	abandoned.CancelWrite(7)
	abandoned.CancelRead(8)
	if reply := echo(ctx, conn, []byte("still here")); string(reply) != "STILL HERE" {
		fail("echo after cancel: %q", reply)
	}

	conn.CloseWithError(0, "done")
	fmt.Println("PASS")
}
