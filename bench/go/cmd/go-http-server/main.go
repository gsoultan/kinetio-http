// The Go side of the HTTP comparison: net/http with the same three routes,
// serving HTTP/1.1 and cleartext HTTP/2 (h2c, prior knowledge) on one port.
// Usage: go-http-server PORT WORKERS
package main

import (
	"encoding/json"
	"net/http"
	"os"
	"runtime"

	bench "kinetio-http-bench/go"
)

type message struct {
	Message string `json:"message"`
	ID      uint64 `json:"id"`
}

func main() {
	port, workers := "8082", 2
	if len(os.Args) > 1 {
		port = os.Args[1]
	}
	if len(os.Args) > 2 {
		if n := atoi(os.Args[2]); n > 0 {
			workers = n
		}
	}
	runtime.GOMAXPROCS(workers)
	bench.ServeAllocCounts()

	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Write([]byte("Hello, World!"))
	})
	mux.HandleFunc("GET /json", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(message{Message: "Hello, World!", ID: 42})
	})
	mux.HandleFunc("GET /hello/{name}", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Write([]byte("Hello, " + r.PathValue("name") + "!"))
	})

	var protocols http.Protocols
	protocols.SetHTTP1(true)
	protocols.SetUnencryptedHTTP2(true)
	srv := &http.Server{Addr: "127.0.0.1:" + port, Handler: mux, Protocols: &protocols}
	if err := srv.ListenAndServe(); err != nil {
		panic(err)
	}
}

func atoi(s string) int {
	n := 0
	for _, c := range s {
		if c < '0' || c > '9' {
			return 0
		}
		n = n*10 + int(c-'0')
	}
	return n
}
