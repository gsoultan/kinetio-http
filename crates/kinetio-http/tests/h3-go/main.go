// An HTTP/3 client (quic-go) that exercises a tachyon server: the test in
// ../http3.rs runs it. Usage:
//
//	h3-go <address> <CA certificate file>
//	h3-go <address> <host name> who <certificate file or -> <key file>
package main

import (
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/quic-go/quic-go/http3"
)

func fail(format string, args ...any) {
	fmt.Printf("FAIL: "+format+"\n", args...)
	os.Exit(1)
}

func read(response *http.Response, err error) (*http.Response, []byte) {
	if err != nil {
		fail("request: %v", err)
	}
	defer response.Body.Close()
	body, err := io.ReadAll(response.Body)
	if err != nil {
		fail("read body: %v", err)
	}
	if response.ProtoMajor != 3 {
		fail("spoke %s", response.Proto)
	}
	return response, body
}

// who asks for /who as a client of host, with a certificate if there is one,
// and prints the answer. Whom it talks to is not checked.
func who(address, host, certificate, key string) {
	config := &tls.Config{ServerName: host, InsecureSkipVerify: true}
	if certificate != "-" {
		pair, err := tls.LoadX509KeyPair(certificate, key)
		if err != nil {
			fail("certificate: %v", err)
		}
		config.Certificates = []tls.Certificate{pair}
	}
	transport := &http3.Transport{TLSClientConfig: config}
	defer transport.Close()
	client := &http.Client{Transport: transport, Timeout: 20 * time.Second}
	_, body := read(client.Get("https://" + address + "/who"))
	fmt.Print(string(body))
}

func main() {
	if len(os.Args) == 6 && os.Args[3] == "who" {
		who(os.Args[1], os.Args[2], os.Args[4], os.Args[5])
		return
	}
	if len(os.Args) != 3 {
		fail("usage: h3-go <address> <CA file>")
	}
	pem, err := os.ReadFile(os.Args[2])
	if err != nil {
		fail("read CA: %v", err)
	}
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(pem)
	transport := &http3.Transport{
		TLSClientConfig: &tls.Config{RootCAs: roots, ServerName: "localhost"},
	}
	defer transport.Close()
	client := &http.Client{Transport: transport, Timeout: 60 * time.Second}
	base := "https://" + os.Args[1]

	// A plain request, with the headers a response should carry.
	response, body := read(client.Get(base + "/"))
	if response.StatusCode != 200 || string(body) != "hello over h3" {
		fail("GET /: %d %q", response.StatusCode, body)
	}
	if got := response.Header.Get("content-type"); got != "text/plain; charset=utf-8" {
		fail("content-type %q", got)
	}
	if response.Header.Get("date") == "" || response.ContentLength != 13 {
		fail("date %q, content-length %d", response.Header.Get("date"), response.ContentLength)
	}
	if got := response.Header.Get("x-custom"); got != "a value" {
		fail("x-custom %q", got)
	}

	// Path parameters, a query, request headers and cookies.
	request, _ := http.NewRequest("GET", base+"/users/42?verbose=1", nil)
	request.Header.Set("x-token", "secret")
	request.AddCookie(&http.Cookie{Name: "a", Value: "1"})
	request.AddCookie(&http.Cookie{Name: "b", Value: "2"})
	response, body = read(client.Do(request))
	if want := "user 42 verbose=1 token=secret cookie=a=1; b=2 host=" + os.Args[1]; string(body) != want {
		fail("GET /users/42: %q", body)
	}

	// Statuses.
	if response, _ = read(client.Get(base + "/missing")); response.StatusCode != 404 {
		fail("GET /missing: %d", response.StatusCode)
	}
	response, body = read(client.Head(base + "/"))
	if response.StatusCode != 200 || len(body) != 0 || response.ContentLength != 13 {
		fail("HEAD /: %d, %d bytes, length %d", response.StatusCode, len(body), response.ContentLength)
	}
	response, _ = read(client.Post(base+"/", "text/plain", strings.NewReader("x")))
	if response.StatusCode != 405 {
		fail("POST /: %d", response.StatusCode)
	}

	// A body each way, larger than any one packet or window.
	upload := make([]byte, 900_000)
	for i := range upload {
		upload[i] = byte(i*31 + i/255)
	}
	response, body = read(client.Post(base+"/echo", "application/octet-stream", bytes.NewReader(upload)))
	if response.StatusCode != 200 || !bytes.Equal(body, upload) {
		fail("POST /echo: %d, %d bytes", response.StatusCode, len(body))
	}
	response, body = read(client.Get(base + "/big"))
	if len(body) != 3_000_000 || bytes.Count(body, []byte{'x'}) != len(body) {
		fail("GET /big: %d bytes", len(body))
	}
	// One too large is refused, and the connection stays usable.
	response, _ = read(client.Post(base+"/echo", "application/octet-stream", bytes.NewReader(make([]byte, 2_000_000))))
	if response.StatusCode != 413 {
		fail("oversized POST: %d", response.StatusCode)
	}

	// A streamed exchange: the body goes up in pieces and comes back
	// transformed, followed by trailers.
	stream := make([]byte, 5_000_000)
	for i := range stream {
		stream[i] = 'a' + byte((i*7+i/251)%26)
	}
	response, body = read(client.Post(base+"/stream", "application/octet-stream", bytes.NewReader(stream)))
	if response.StatusCode != 200 || sha256.Sum256(body) != sha256.Sum256(bytes.ToUpper(stream)) {
		fail("POST /stream: %d, %d bytes", response.StatusCode, len(body))
	}
	if got := response.Trailer.Get("x-total"); got != "5000000" {
		fail("trailer x-total %q (%v)", got, response.Trailer)
	}

	// Many requests side by side, then many more than the stream limit
	// one after another.
	var group sync.WaitGroup
	for i := 0; i < 80; i++ {
		group.Add(1)
		go func(i int) {
			defer group.Done()
			_, body := read(client.Get(fmt.Sprintf("%s/users/%d", base, i)))
			if !strings.HasPrefix(string(body), fmt.Sprintf("user %d ", i)) {
				fail("concurrent %d: %q", i, body)
			}
		}(i)
	}
	group.Wait()
	for i := 0; i < 300; i++ {
		_, body := read(client.Get(fmt.Sprintf("%s/users/%d", base, i)))
		if !strings.HasPrefix(string(body), fmt.Sprintf("user %d ", i)) {
			fail("sequential %d: %q", i, body)
		}
	}

	// A handler that panics answers 500 and harms nothing else.
	if response, _ = read(client.Get(base + "/panic")); response.StatusCode != 500 {
		fail("GET /panic: %d", response.StatusCode)
	}
	if response, _ = read(client.Get(base + "/")); response.StatusCode != 200 {
		fail("GET / after a panic: %d", response.StatusCode)
	}
	fmt.Println("PASS")
}
