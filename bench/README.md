# Benchmarks

kinetio-http against hyper and tonic on the same workloads: HTTP/1.1 and
cleartext HTTP/2 against axum 0.8 (hyper 1, tokio 1), and unary gRPC
against tonic 0.14 (prost, hyper, tokio). This directory is outside the
workspace, so the frameworks it pulls in are never dependencies of kinetio-http
itself.

```
sudo apt-get install nghttp2-client protobuf-compiler   # h2load, protoc for tonic
cd bench
cargo build --release
python3 run.py --allocs                 # every suite, 10 s per case
python3 run.py --suite grpc --seconds 5 # one suite
python3 run.py --allocs --no-spin-variant   # also kinetio-http with idle_spin = 0
```

## Method

* The server is pinned to cores 0 and 1 and given two workers (kinetio-http) or
  two worker threads (tokio); the load generator is pinned to cores 2 and 3
  with two threads.
* HTTP/1.1 load comes from `src/bin/load.rs`: closed loop, keep-alive, no
  pipelining. HTTP/2 and gRPC load comes from h2load (nghttp2), with
  `-m` streams in flight per connection; gRPC requests are a fixed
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
* HTTP/1.1 latency is measured in 10 µs buckets; the table shows a
  bucket's lower edge, so `0 µs` means under 10 µs.

## Results

One run on a 4 vCPU cloud VM (Intel Xeon at 2.1 GHz, Linux 6.18, Rust
1.97), over loopback, 10 seconds per case, kinetio 0.1.0.

### http1

| Case | Connections | Streams | Server | Requests/s | p50 | p99 | Server CPU per request | Peak memory | Allocations per request |
|---|---|---|---|---|---|---|---|---|---|
| `/` | 1 | 1 | kinetio-http | 102,031 | 0 µs | 20 µs | 9.60 µs | 3.9 MB | 0.00 |
| `/` | 1 | 1 | kinetio-http, idle_spin 0 | 43,797 | 20 µs | 50 µs | 10.32 µs | 3.9 MB | 0.00 |
| `/` | 1 | 1 | axum | 32,684 | 20 µs | 60 µs | 14.38 µs | 3.5 MB | 13.00 |
| `/` | 64 | 1 | kinetio-http | 374,092 | 160 µs | 320 µs | 5.27 µs | 4.9 MB | 0.00 |
| `/` | 64 | 1 | kinetio-http, idle_spin 0 | 283,145 | 210 µs | 440 µs | 6.91 µs | 4.8 MB | 0.00 |
| `/` | 64 | 1 | axum | 183,454 | 330 µs | 670 µs | 10.31 µs | 4.8 MB | 13.00 |
| `/` | 512 | 1 | kinetio-http | 299,465 | 1620 µs | 2900 µs | 6.52 µs | 10.8 MB | 0.00 |
| `/` | 512 | 1 | kinetio-http, idle_spin 0 | 249,548 | 1900 µs | 3210 µs | 7.84 µs | 10.7 MB | 0.00 |
| `/` | 512 | 1 | axum | 235,115 | 1430 µs | 11650 µs | 8.17 µs | 13.3 MB | 13.01 |
| `/json` | 1 | 1 | kinetio-http | 82,581 | 10 µs | 20 µs | 12.00 µs | 3.9 MB | 1.00 |
| `/json` | 1 | 1 | kinetio-http, idle_spin 0 | 39,652 | 20 µs | 50 µs | 11.27 µs | 3.9 MB | 1.00 |
| `/json` | 1 | 1 | axum | 30,541 | 30 µs | 60 µs | 14.70 µs | 3.6 MB | 15.00 |
| `/json` | 64 | 1 | kinetio-http | 305,493 | 190 µs | 380 µs | 6.49 µs | 4.8 MB | 1.00 |
| `/json` | 64 | 1 | kinetio-http, idle_spin 0 | 305,205 | 190 µs | 430 µs | 6.42 µs | 4.9 MB | 1.00 |
| `/json` | 64 | 1 | axum | 197,265 | 310 µs | 650 µs | 9.62 µs | 5.0 MB | 15.00 |
| `/json` | 512 | 1 | kinetio-http | 370,575 | 1260 µs | 2690 µs | 5.27 µs | 10.8 MB | 1.00 |
| `/json` | 512 | 1 | kinetio-http, idle_spin 0 | 302,620 | 1480 µs | 3010 µs | 6.47 µs | 10.7 MB | 1.00 |
| `/json` | 512 | 1 | axum | 223,388 | 1580 µs | 11260 µs | 8.61 µs | 13.5 MB | 15.01 |
| `/hello/bench` | 1 | 1 | kinetio-http | 75,970 | 10 µs | 30 µs | 13.10 µs | 4.0 MB | 1.00 |
| `/hello/bench` | 1 | 1 | kinetio-http, idle_spin 0 | 42,469 | 20 µs | 40 µs | 10.99 µs | 3.8 MB | 1.00 |
| `/hello/bench` | 1 | 1 | axum | 39,961 | 20 µs | 40 µs | 11.63 µs | 3.6 MB | 19.00 |
| `/hello/bench` | 64 | 1 | kinetio-http | 364,855 | 160 µs | 340 µs | 5.44 µs | 5.0 MB | 1.00 |
| `/hello/bench` | 64 | 1 | kinetio-http, idle_spin 0 | 341,950 | 180 µs | 400 µs | 5.78 µs | 4.9 MB | 1.00 |
| `/hello/bench` | 64 | 1 | axum | 169,138 | 350 µs | 770 µs | 11.25 µs | 5.0 MB | 19.00 |
| `/hello/bench` | 512 | 1 | kinetio-http | 278,002 | 1760 µs | 2780 µs | 7.06 µs | 10.8 MB | 1.00 |
| `/hello/bench` | 512 | 1 | kinetio-http, idle_spin 0 | 303,735 | 1600 µs | 3120 µs | 6.47 µs | 10.9 MB | 1.00 |
| `/hello/bench` | 512 | 1 | axum | 255,220 | 1330 µs | 10670 µs | 7.55 µs | 13.0 MB | 19.02 |

### h2

| Case | Connections | Streams | Server | Requests/s | p50 | p99 | Server CPU per request | Peak memory | Allocations per request |
|---|---|---|---|---|---|---|---|---|---|
| `/` | 1 | 1 | kinetio-http | 30,936 | 28 µs | 53 µs | 35.23 µs | 4.0 MB | 0.00 |
| `/` | 1 | 1 | kinetio-http, idle_spin 0 | 22,032 | 40 µs | 88 µs | 25.24 µs | 4.0 MB | 0.00 |
| `/` | 1 | 1 | axum | 17,780 | 50 µs | 98 µs | 30.03 µs | 3.6 MB | 17.33 |
| `/` | 64 | 1 | kinetio-http | 263,236 | 123 µs | 340 µs | 8.29 µs | 5.9 MB | 0.00 |
| `/` | 64 | 1 | kinetio-http, idle_spin 0 | 215,343 | 153 µs | 448 µs | 8.98 µs | 5.7 MB | 0.00 |
| `/` | 64 | 1 | axum | 136,940 | 423 µs | 955 µs | 15.63 µs | 6.0 MB | 16.89 |
| `/` | 64 | 10 | kinetio-http | 819,573 | 396 µs | 997 µs | 2.36 µs | 9.4 MB | 0.00 |
| `/` | 64 | 10 | kinetio-http, idle_spin 0 | 866,639 | 376 µs | 825 µs | 1.93 µs | 9.3 MB | 0.00 |
| `/` | 64 | 10 | axum | 236,395 | 2456 µs | 9391 µs | 8.90 µs | 8.2 MB | 18.25 |
| `/` | 512 | 1 | kinetio-http | 209,311 | 1344 µs | 4034 µs | 9.64 µs | 18.7 MB | 0.04 |
| `/` | 512 | 1 | kinetio-http, idle_spin 0 | 196,644 | 2451 µs | 3026 µs | 10.98 µs | 18.5 MB | 0.03 |
| `/` | 512 | 1 | axum | 159,569 | 2172 µs | 16102 µs | 13.68 µs | 22.0 MB | 17.23 |
| `/json` | 64 | 10 | kinetio-http | 873,703 | 371 µs | 811 µs | 2.23 µs | 9.5 MB | 1.35 |
| `/json` | 64 | 10 | kinetio-http, idle_spin 0 | 850,141 | 383 µs | 1047 µs | 1.96 µs | 8.9 MB | 1.37 |
| `/json` | 64 | 10 | axum | 191,932 | 3113 µs | 10508 µs | 10.64 µs | 8.4 MB | 18.66 |

### grpc

| Case | Connections | Streams | Server | Requests/s | p50 | p99 | Server CPU per request | Peak memory | Allocations per request |
|---|---|---|---|---|---|---|---|---|---|
| `SayHello` | 1 | 1 | kinetio-http | 30,785 | 28 µs | 52 µs | 35.37 µs | 4.0 MB | 5.50 |
| `SayHello` | 1 | 1 | kinetio-http, idle_spin 0 | 22,230 | 41 µs | 70 µs | 24.38 µs | 3.8 MB | 5.38 |
| `SayHello` | 1 | 1 | tonic | 20,618 | 43 µs | 75 µs | 28.52 µs | 3.7 MB | 48.67 |
| `SayHello` | 64 | 1 | kinetio-http | 260,691 | 127 µs | 259 µs | 8.42 µs | 6.5 MB | 5.73 |
| `SayHello` | 64 | 1 | kinetio-http, idle_spin 0 | 239,232 | 139 µs | 286 µs | 8.74 µs | 6.5 MB | 5.76 |
| `SayHello` | 64 | 1 | tonic | 103,667 | 612 µs | 1069 µs | 20.95 µs | 6.4 MB | 49.64 |
| `SayHello` | 64 | 10 | kinetio-http | 596,250 | 780 µs | 1793 µs | 3.60 µs | 12.8 MB | 6.27 |
| `SayHello` | 64 | 10 | kinetio-http, idle_spin 0 | 579,546 | 830 µs | 2019 µs | 3.67 µs | 13.2 MB | 6.51 |
| `SayHello` | 64 | 10 | tonic | 126,258 | 4832 µs | 13676 µs | 15.71 µs | 11.1 MB | 49.20 |
| `SayHello` | 512 | 1 | kinetio-http | 225,928 | 1790 µs | 3318 µs | 9.30 µs | 25.1 MB | 6.74 |
| `SayHello` | 512 | 1 | kinetio-http, idle_spin 0 | 204,286 | 2006 µs | 3616 µs | 10.27 µs | 24.1 MB | 6.69 |
| `SayHello` | 512 | 1 | tonic | 106,747 | 3450 µs | 20608 µs | 20.44 µs | 25.1 MB | 47.84 |

## What the numbers say

* kinetio-http serves more requests per second than hyper/axum and tonic in
  every case: 1.1 to 4.6 times axum over HTTP/1.1 and HTTP/2, and 1.5 to
  4.7 times tonic over gRPC. Its 99th percentile latency is lower in every
  case, by 3 to 10 times under heavy load.
* It spends less CPU on each request whenever there is more than one
  connection: a quarter to a half of tonic's for gRPC, a quarter of
  axum's for multiplexed HTTP/2, and from about half of axum's to nearly
  the same for HTTP/1.1.
* Heap allocations: none per HTTP/1.1 or HTTP/2 request for plain
  responses, one for a JSON body; about 5 to 7 per gRPC call against about
  49 for tonic. Of kinetio-http's gRPC allocations, two are the handler's own
  (the decoded `String` and the `format!` reply).
* Memory is about the same as the competitors. At 512 connections kinetio-http
  uses less than axum and the same as tonic; with 64 connections and 10
  streams each it uses 1 to 2 MB more, for the streams in flight.

### Where kinetio-http used to lose, and what changed

The first run of this harness found three places where kinetio-http did worse:

1. **Memory per HTTP/2 connection.** Every connection held a 32 KiB read
   buffer and a 16 KiB write buffer from the start; at 512 gRPC
   connections kinetio-http used 34 MB against tonic's 24 MB. The buffers now
   start at 8 and 4 KiB, double when they run short, and shrink back
   once empty after growing past 64 KiB. Now 25 MB, the same as tonic.
2. **Allocations per gRPC call: 16.** Request and response bytes were
   copied between buffers at each hand-off (connection, exchange,
   handler), and each copy allocated. Buffers are now handed over whole
   when the receiving side is empty (`ResponseWriter::write_vec`, and the
   same in `BodyReader::read` and the HTTP/2 connection), the per-call
   buffers come from a small per-core pool (`kinetio_http_core::pool`), and the
   `grpc-status` value is a static string. Now about 4 on a quiet
   connection and 5 to 7 under load.
3. **Bytes on the wire.** The HPACK encoder never used the dynamic table,
   so every response repeated `content-type`, `date` and the other headers
   in full: 118 bytes per gRPC response against tonic's 47. The new
   `IndexingEncoder` adds repeated fields to the table (but not
   `content-length` or sensitive fields), follows the peer's
   `SETTINGS_HEADER_TABLE_SIZE`, and keeps at most 4 KiB. Now about 50
   bytes per response, the same as tonic.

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
