// A closed-loop HTTP/3 load generator on quic-go. Each connection keeps
// STREAMS requests in flight for SECONDS.
// Usage: h3-load ADDRESS PATH CONNECTIONS STREAMS SECONDS [UPLOAD_BYTES]
//
// With UPLOAD_BYTES every request is a POST with a body of that size.
package main

import (
	"bytes"
	"crypto/tls"
	"fmt"
	"io"
	"net/http"
	"os"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/quic-go/quic-go/http3"
)

func number(at int) int {
	if len(os.Args) <= at {
		return 0
	}
	n, err := strconv.Atoi(os.Args[at])
	if err != nil {
		panic(err)
	}
	return n
}

func main() {
	if len(os.Args) < 6 {
		fmt.Fprintln(os.Stderr, "usage: h3-load ADDRESS PATH CONNECTIONS STREAMS SECONDS [UPLOAD_BYTES]")
		os.Exit(2)
	}
	url := "https://" + os.Args[1] + os.Args[2]
	connections, streams, seconds := number(3), number(4), number(5)
	upload := make([]byte, number(6))

	var (
		lock      sync.Mutex
		group     sync.WaitGroup
		latencies []time.Duration
		received  int64
	)
	start := time.Now()
	end := start.Add(time.Duration(seconds) * time.Second)
	for range connections {
		// The server's certificate is a test fixture.
		transport := &http3.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}
		defer transport.Close()
		client := &http.Client{Transport: transport, Timeout: 30 * time.Second}
		for range streams {
			group.Add(1)
			go func() {
				defer group.Done()
				var took []time.Duration
				var bodies int64
				for time.Now().Before(end) {
					began := time.Now()
					var response *http.Response
					var err error
					if len(upload) > 0 {
						response, err = client.Post(url, "application/octet-stream", bytes.NewReader(upload))
					} else {
						response, err = client.Get(url)
					}
					if err != nil {
						panic(err)
					}
					n, err := io.Copy(io.Discard, response.Body)
					response.Body.Close()
					if err != nil || response.StatusCode != 200 {
						panic(fmt.Sprint(response.Status, " ", err))
					}
					bodies += n
					took = append(took, time.Since(began))
				}
				lock.Lock()
				latencies = append(latencies, took...)
				received += bodies
				lock.Unlock()
			}()
		}
	}
	group.Wait()
	elapsed := time.Since(start).Seconds()
	slices.Sort(latencies)
	requests := len(latencies)
	sent := int64(requests) * int64(len(upload))
	fmt.Printf("requests=%d rps=%.0f mbytes_s=%.1f p50_us=%d p99_us=%d\n",
		requests, float64(requests)/elapsed, float64(received+sent)/elapsed/1e6,
		latencies[requests/2].Microseconds(), latencies[requests*99/100].Microseconds())
}
