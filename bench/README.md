# Benchmarks

tachyon against axum 0.8.9 (hyper 1.13, tokio 1.54) on the same three
routes. This directory is outside the workspace, so the frameworks it
pulls in are never dependencies of tachyon itself.

```
cd bench
cargo build --release
python3 run.py 10
```

## Method

* The server is pinned to cores 0 and 1 and given two workers (tachyon) or
  two worker threads (tokio). The load generator is pinned to cores 2 and
  3.
* The load generator (`src/bin/load.rs`) is closed-loop HTTP/1.1 with
  keep-alive and no pipelining: each connection sends a request, waits for
  the whole response, and repeats.
* Each case runs for 10 seconds after a 2 second warm-up.
* Server CPU per request is the server process's user plus system time
  from `/proc`, divided by the requests served. It is the figure least
  affected by the load generator sharing the machine.
* Latency is measured in 10 µs buckets; the table shows a bucket's lower
  edge, so `0 µs` means under 10 µs.

## Results

One run on a 4 vCPU cloud VM (Intel Xeon at 2.1 GHz, Linux 6.18, Rust
1.97), over loopback.

| Route | Connections | Server | Requests/s | p50 | p99 | Server CPU per request | Peak memory |
|---|---|---|---|---|---|---|---|
| `/` | 1 | tachyon | 101,692 | 0 µs | 20 µs | 9.60 µs | 3.4 MB |
| `/` | 1 | axum | 44,361 | 20 µs | 40 µs | 10.62 µs | 3.3 MB |
| `/` | 64 | tachyon | 377,580 | 160 µs | 300 µs | 5.23 µs | 4.3 MB |
| `/` | 64 | axum | 257,007 | 240 µs | 450 µs | 7.46 µs | 4.6 MB |
| `/` | 512 | tachyon | 367,392 | 1310 µs | 2410 µs | 5.31 µs | 10.2 MB |
| `/` | 512 | axum | 271,495 | 1310 µs | 9490 µs | 7.17 µs | 12.7 MB |
| `/json` | 1 | tachyon | 106,094 | 0 µs | 20 µs | 9.22 µs | 3.3 MB |
| `/json` | 1 | axum | 44,273 | 20 µs | 40 µs | 10.82 µs | 3.3 MB |
| `/json` | 64 | tachyon | 368,052 | 160 µs | 340 µs | 5.33 µs | 4.2 MB |
| `/json` | 64 | axum | 229,873 | 270 µs | 550 µs | 8.36 µs | 4.6 MB |
| `/json` | 512 | tachyon | 360,174 | 1370 µs | 2450 µs | 5.43 µs | 10.6 MB |
| `/json` | 512 | axum | 255,565 | 1380 µs | 9560 µs | 7.56 µs | 12.5 MB |
| `/hello/bench` | 1 | tachyon | 103,539 | 0 µs | 20 µs | 9.42 µs | 3.4 MB |
| `/hello/bench` | 1 | axum | 43,075 | 20 µs | 50 µs | 11.35 µs | 3.3 MB |
| `/hello/bench` | 64 | tachyon | 367,493 | 160 µs | 330 µs | 5.37 µs | 4.4 MB |
| `/hello/bench` | 64 | axum | 239,383 | 260 µs | 490 µs | 8.02 µs | 4.7 MB |
| `/hello/bench` | 512 | tachyon | 353,302 | 1330 µs | 2830 µs | 5.51 µs | 10.1 MB |
| `/hello/bench` | 512 | axum | 256,836 | 1380 µs | 9910 µs | 7.59 µs | 13.1 MB |

A second run with 5 second cases agreed with these to within about 10%.

## What the numbers say

* Under load tachyon serves about 1.4 to 1.6 times as many requests per
  second as axum and spends about 30% less CPU on each.
* With a single connection it is about 2.3 times faster, which is mostly
  the runtime: kinetio answers on the core that read the request, with no
  cross-thread wake-up.
* At 512 connections tachyon's 99th percentile latency is about a quarter
  of axum's.
* Memory use is about the same.

This is not ten times faster, and for requests this small it cannot be.
At around 5 µs per request, most of the time is the kernel's TCP stack,
which both servers pay for equally; the framework's own share is what
tachyon shrinks. Larger gains need work outside the framework, such as
pipelined or batched clients, or kernel bypass.

## Limits of this measurement

* One machine, one run, loopback only, with the load generator competing
  for the same four virtual cores. Treat differences under 10% as noise.
* Only HTTP/1.1 with tiny responses. HTTP/2, TLS, gRPC, large bodies and
  realistic handlers are not measured.
* axum is run with its defaults; a tuned tokio setup (one current-thread
  runtime per core with `SO_REUSEPORT`) would narrow the gap.
