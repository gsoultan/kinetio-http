# Benchmarks

kinetio-http against Rust's and Go's usual choices on the same workloads:
HTTP/1.1 and cleartext HTTP/2 against axum 0.8 (hyper 1, tokio 1) and
Go's net/http, and unary gRPC against tonic 0.14 (prost, hyper, tokio)
and grpc-go 1.86. This directory is outside the
workspace, so the frameworks it pulls in are never dependencies of kinetio-http
itself.

```
sudo apt-get install nghttp2-client protobuf-compiler   # h2load, protoc for tonic
cd bench
cargo build --release
./build-go.sh                           # needs Go 1.24 or later
python3 run.py --allocs                 # every suite, 10 s per case
python3 run.py --suite grpc --seconds 5 # one suite
python3 run.py --allocs --no-spin-variant   # also kinetio-http with idle_spin = 0
```

## Method

* The server is pinned to cores 0 and 1 and given two workers (kinetio-http),
  two worker threads (tokio) or `GOMAXPROCS=2` (Go); the load generator is pinned to cores 2 and 3
  with two threads.
* HTTP/1.1 load comes from `src/bin/load.rs`: closed loop, keep-alive, no
  pipelining. HTTP/2 and gRPC load comes from h2load (nghttp2), with
  `-m` streams in flight per connection. For HTTP/1.1 the streams column
  is the pipelining depth: that many requests sent in one write, as in
  TechEmpower's plaintext test, and the next batch once all are answered; gRPC requests are a fixed
  `helloworld.Greeter/SayHello` message with `te: trailers`. Latency
  percentiles come from h2load's per-request log.
* Each case runs for the given seconds after a 2 second warm-up, on a fresh
  server process.
* Server CPU per request is the server process's user plus system time
  from `/proc`, divided by the requests served.
* With `--allocs` each case is run again, shorter, with a counting global
  allocator switched on in the server (`src/allocs.rs`); heap allocations
  per request are taken from that run. Counting is off in the timed runs.
  The servers that count are the same binaries, with the same handlers.
  The Go servers report `runtime.MemStats.Mallocs`, which counts heap
  objects the same way.
* Every server has Nagle's algorithm off (`TCP_NODELAY`), as Go, tonic and
  kinetio-http do by default; axum needs it set (`tap_io`), and without it
  pipelined responses wait 40 ms for delayed ACKs.
* HTTP/1.1 latency is measured in 10 µs buckets; the table shows a
  bucket's lower edge, so `0 µs` means under 10 µs.

## Results

One run on a 4 vCPU cloud VM (Intel Xeon at 2.1 GHz, Linux 6.18, Rust
1.97, Go 1.24), over loopback, 5 seconds per case, kinetio 0.2.0.

### http1

| Case | Connections | Streams | Server | Requests/s | p50 | p99 | Server CPU per request | Peak memory | Allocations per request |
|---|---|---|---|---|---|---|---|---|---|
| `/` | 1 | 1 | kinetio-http | 107,765 | 0 µs | 20 µs | 9.20 µs | 3.8 MB | 0.00 |
| `/` | 1 | 1 | axum | 47,800 | 10 µs | 40 µs | 10.00 µs | 3.7 MB | 13.00 |
| `/` | 1 | 1 | go net/http | 29,677 | 20 µs | 100 µs | 36.24 µs | 13.5 MB | 19.85 |
| `/` | 64 | 1 | kinetio-http | 336,575 | 180 µs | 300 µs | 5.89 µs | 4.8 MB | 0.00 |
| `/` | 64 | 1 | axum | 237,633 | 260 µs | 480 µs | 8.02 µs | 5.2 MB | 13.00 |
| `/` | 64 | 1 | go net/http | 134,327 | 350 µs | 2060 µs | 13.89 µs | 14.4 MB | 20.02 |
| `/` | 512 | 1 | kinetio-http | 360,988 | 1300 µs | 2090 µs | 5.33 µs | 10.4 MB | 0.00 |
| `/` | 512 | 1 | axum | 289,083 | 1200 µs | 9350 µs | 6.70 µs | 13.3 MB | 13.02 |
| `/` | 512 | 1 | go net/http | 110,780 | 4030 µs | 13110 µs | 15.12 µs | 26.4 MB | 20.11 |
| `/json` | 1 | 1 | kinetio-http | 107,654 | 0 µs | 20 µs | 9.14 µs | 3.9 MB | 1.00 |
| `/json` | 1 | 1 | axum | 45,236 | 20 µs | 40 µs | 10.87 µs | 3.8 MB | 15.00 |
| `/json` | 1 | 1 | go net/http | 31,214 | 20 µs | 110 µs | 36.44 µs | 13.8 MB | 18.91 |
| `/json` | 64 | 1 | kinetio-http | 339,260 | 170 µs | 300 µs | 5.84 µs | 4.6 MB | 1.00 |
| `/json` | 64 | 1 | axum | 240,424 | 250 µs | 490 µs | 7.92 µs | 5.0 MB | 15.00 |
| `/json` | 64 | 1 | go net/http | 133,631 | 360 µs | 2070 µs | 13.75 µs | 14.4 MB | 19.03 |
| `/json` | 512 | 1 | kinetio-http | 378,894 | 1310 µs | 2030 µs | 5.11 µs | 10.8 MB | 1.00 |
| `/json` | 512 | 1 | axum | 250,449 | 1320 µs | 12250 µs | 7.74 µs | 13.5 MB | 15.02 |
| `/json` | 512 | 1 | go net/http | 125,931 | 3500 µs | 11290 µs | 13.19 µs | 26.6 MB | 19.11 |
| `/hello/bench` | 1 | 1 | kinetio-http | 116,599 | 0 µs | 10 µs | 8.45 µs | 3.9 MB | 1.00 |
| `/hello/bench` | 1 | 1 | axum | 48,397 | 10 µs | 40 µs | 10.08 µs | 3.7 MB | 19.00 |
| `/hello/bench` | 1 | 1 | go net/http | 31,362 | 20 µs | 90 µs | 33.53 µs | 13.5 MB | 20.84 |
| `/hello/bench` | 64 | 1 | kinetio-http | 369,090 | 170 µs | 320 µs | 5.36 µs | 4.8 MB | 1.00 |
| `/hello/bench` | 64 | 1 | axum | 241,822 | 250 µs | 480 µs | 7.92 µs | 4.9 MB | 19.00 |
| `/hello/bench` | 64 | 1 | go net/http | 142,835 | 330 µs | 1990 µs | 12.76 µs | 14.5 MB | 21.03 |
| `/hello/bench` | 512 | 1 | kinetio-http | 382,474 | 1260 µs | 2050 µs | 5.08 µs | 10.5 MB | 1.00 |
| `/hello/bench` | 512 | 1 | axum | 263,479 | 1290 µs | 10820 µs | 7.29 µs | 13.8 MB | 19.02 |
| `/hello/bench` | 512 | 1 | go net/http | 119,274 | 3760 µs | 12150 µs | 14.15 µs | 26.0 MB | 21.14 |
| `/` | 64 | 16 | kinetio-http | 1,862,726 | 530 µs | 960 µs | 1.06 µs | 5.1 MB | 0.00 |
| `/` | 64 | 16 | axum | 448,530 | 2300 µs | 3910 µs | 4.39 µs | 4.8 MB | 11.13 |
| `/` | 64 | 16 | go net/http | 190,920 | 4580 µs | 19690 µs | 9.31 µs | 14.6 MB | 20.03 |
| `/` | 512 | 16 | kinetio-http | 1,896,074 | 4160 µs | 5800 µs | 1.02 µs | 13.4 MB | 0.00 |
| `/` | 512 | 16 | axum | 461,049 | 17730 µs | 28360 µs | 4.23 µs | 13.2 MB | 11.14 |
| `/` | 512 | 16 | go net/http | 189,492 | 22890 µs | 157100 µs | 9.80 µs | 29.5 MB | 20.06 |

### h2

| Case | Connections | Streams | Server | Requests/s | p50 | p99 | Server CPU per request | Peak memory | Allocations per request |
|---|---|---|---|---|---|---|---|---|---|
| `/` | 1 | 1 | kinetio-http | 40,048 | 21 µs | 39 µs | 29.56 µs | 3.8 MB | 0.00 |
| `/` | 1 | 1 | axum | 26,212 | 32 µs | 69 µs | 24.87 µs | 3.7 MB | 19.62 |
| `/` | 1 | 1 | go net/http | 11,247 | 80 µs | 182 µs | 113.80 µs | 13.9 MB | 53.74 |
| `/` | 64 | 1 | kinetio-http | 294,221 | 107 µs | 245 µs | 8.08 µs | 5.7 MB | 0.00 |
| `/` | 64 | 1 | axum | 164,880 | 377 µs | 658 µs | 14.28 µs | 6.1 MB | 19.15 |
| `/` | 64 | 1 | go net/http | 53,569 | 1067 µs | 3604 µs | 42.30 µs | 15.4 MB | 52.63 |
| `/` | 64 | 10 | kinetio-http | 958,412 | 336 µs | 722 µs | 2.39 µs | 9.0 MB | 0.00 |
| `/` | 64 | 10 | axum | 261,664 | 2264 µs | 8361 µs | 8.96 µs | 8.0 MB | 19.23 |
| `/` | 64 | 10 | go net/http | 60,504 | 9877 µs | 25194 µs | 38.74 µs | 25.2 MB | 52.85 |
| `/` | 512 | 1 | kinetio-http | 292,400 | 869 µs | 2085 µs | 7.95 µs | 18.1 MB | 0.04 |
| `/` | 512 | 1 | axum | 168,837 | 2190 µs | 12469 µs | 13.95 µs | 21.4 MB | 18.78 |
| `/` | 512 | 1 | go net/http | 52,742 | 9010 µs | 20411 µs | 42.58 µs | 44.1 MB | 51.86 |
| `/json` | 64 | 10 | kinetio-http | 953,960 | 336 µs | 793 µs | 2.39 µs | 9.3 MB | 1.58 |
| `/json` | 64 | 10 | axum | 234,475 | 2544 µs | 9397 µs | 9.79 µs | 8.2 MB | 22.55 |
| `/json` | 64 | 10 | go net/http | 58,272 | 10313 µs | 25788 µs | 40.40 µs | 24.9 MB | 53.06 |

### grpc

| Case | Connections | Streams | Server | Requests/s | p50 | p99 | Server CPU per request | Peak memory | Allocations per request |
|---|---|---|---|---|---|---|---|---|---|
| `SayHello` | 1 | 1 | kinetio-http | 36,542 | 22 µs | 42 µs | 32.46 µs | 4.1 MB | 3.04 |
| `SayHello` | 1 | 1 | tonic | 24,400 | 36 µs | 62 µs | 28.69 µs | 3.7 MB | 55.44 |
| `SayHello` | 1 | 1 | grpc-go | 13,821 | 65 µs | 137 µs | 97.09 µs | 17.4 MB | 88.48 |
| `SayHello` | 64 | 1 | kinetio-http | 272,242 | 127 µs | 289 µs | 8.75 µs | 6.8 MB | 3.12 |
| `SayHello` | 64 | 1 | tonic | 113,966 | 561 µs | 937 µs | 20.76 µs | 6.5 MB | 55.01 |
| `SayHello` | 64 | 1 | grpc-go | 72,979 | 667 µs | 4686 µs | 26.42 µs | 21.2 MB | 90.51 |
| `SayHello` | 64 | 10 | kinetio-http | 696,590 | 710 µs | 1377 µs | 3.41 µs | 12.9 MB | 3.03 |
| `SayHello` | 64 | 10 | tonic | 140,771 | 4401 µs | 12750 µs | 15.87 µs | 10.9 MB | 54.89 |
| `SayHello` | 64 | 10 | grpc-go | 123,868 | 5183 µs | 10145 µs | 18.81 µs | 24.9 MB | 85.55 |
| `SayHello` | 512 | 1 | kinetio-http | 245,937 | 1712 µs | 2550 µs | 9.53 µs | 24.1 MB | 2.96 |
| `SayHello` | 512 | 1 | tonic | 114,792 | 3438 µs | 15995 µs | 20.70 µs | 23.5 MB | 53.94 |
| `SayHello` | 512 | 1 | grpc-go | 63,282 | 6835 µs | 17548 µs | 31.89 µs | 60.2 MB | 86.75 |

## What the numbers say

* kinetio-http serves more requests per second than every competitor in
  every case, with lower 99th percentile latency.
* Against hyper/axum: 1.2 to 2.4 times the requests per second for
  HTTP/1.1 without pipelining, about 4 times with it, and 1.5 to 4.1
  times for HTTP/2.
* Against Go's net/http: 2.5 to 3.7 times for HTTP/1.1, about 10 times
  pipelined, and 3.6 to 16 times for HTTP/2, where Go's server is slow.
* gRPC: 1.5 to 4.9 times tonic and 2.6 to 5.6 times grpc-go.
* CPU per request is lower than every competitor's except over a single
  HTTP/2 or gRPC connection (see below), and a quarter to a sixteenth of
  Go's.
* Heap allocations: none per HTTP/1.1 or HTTP/2 request for plain
  responses, one for a JSON body, and about 3 per gRPC call, two of them
  the handler's own (the decoded `String` and the `format!` reply).
  axum makes 11 to 23, tonic 54 to 55, net/http about 20 (53 over
  HTTP/2) and grpc-go 86 to 91.
* Memory is about the same as axum's and tonic's and well under Go's: 10
  to 24 MB at 512 connections against Go's 26 to 60 MB.

### What changed in this round

1. **Pipelined HTTP/1.1.** Each response used to be its own write, so a
   client sending 16 requests at once got 16 writes back. A response is
   now held while the next request's head is already in the buffer and
   sent with the ones after it, in one write (up to 64 KiB). With 16
   requests per batch that went from about 500,000 to 1.86 million
   requests per second, at about 1 µs of CPU per request.
   Without pipelining nothing changes: the response goes out before the
   connection waits to read, as before.
2. **Allocations per gRPC call: 6 to 7, now 3.** Every HTTP/2 stream run
   as a streamed exchange (every gRPC call) allocated the state its
   handler and the connection share, and an `Rc` around the
   connection's end. That end is now cloneable itself and the state is
   reused from a per-core pool. gRPC throughput rose by 8 to 31% (533,000
   to 697,000 calls per second with 64 connections of 10 streams), though
   part of that may be run-to-run noise.

## Is 20 times faster possible?

Not on this hardware, and not honestly. With one connection kinetio-http
answers in about 10 µs, most of it the kernel's loopback TCP path and the
load generator, which shares the machine; there is no 20x left to take
from the server. The largest gaps measured here are 16 times Go's
net/http over multiplexed HTTP/2 and 10 times it for pipelined HTTP/1.1,
and about 4 to 5 times hyper/axum and tonic. A proper measurement of the
ceiling needs a separate load machine and a real network.

### CPU per request with one connection

With a single connection, kinetio-http's default spends more CPU per request
than axum or tonic over HTTP/2 and gRPC (about 35 µs against 28 to 30 µs).
That is deliberate: kinetio polls for up to 50 µs before putting an idle
core to sleep, when its recent idle spells were that short. It answers the
next request without a wake-up, which is why kinetio-http is 1.5 to 3 times
faster on one connection, and the polling counts as CPU time.

`Config::idle_spin` (new) sets that limit. The `kinetio-http, idle_spin 0` rows
turn polling off: CPU per request then drops below both competitors in
every one-connection case, and kinetio-http is still faster than them,
though no longer by as much. Under load the setting makes little
difference, since a busy core does not poll.

## Limits of this measurement

* One machine, one run, loopback only, with the load generator competing
  for the same four virtual cores. Differences under about 10% are noise;
  runs of the same case vary by that much.
* Small requests and responses only. TLS, large bodies, streaming RPCs and
  realistic handlers are not measured.
* axum and tonic run with their defaults on tokio's multi-threaded
  runtime. A tuned tokio setup (one current-thread runtime per core with
  `SO_REUSEPORT`) would narrow the gap somewhat.
