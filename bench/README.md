# Benchmarks

kinetio-http against Rust's and Go's usual choices on the same workloads:
HTTP/1.1 against hyper 1 and axum 0.8, each on tokio and on kinetio,
cleartext HTTP/2 against axum on tokio, both also against Go's net/http, and unary gRPC against tonic 0.14 (prost, hyper, tokio)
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
python3 run.py --rounds 5               # median of 5 runs, servers in turn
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

### http1: hyper and axum on either runtime

hyper is a library, so it and axum also run on kinetio, one listener per
core, which separates what the runtime adds from what the framework adds.
A later run than the tables above, on the same kind of VM with Rust 1.97,
2 seconds per run, the median of 5 runs taken in turn (lowest and highest
in brackets), kinetio from its main branch plus the idle-polling change
that follows 0.3.1:

    P='patch.crates-io.kinetio.path="../../kinetio"'
    cargo update --config "$P" -p kinetio && cargo build --release --config "$P"
    python3 run.py --suite http1 --seconds 2 --rounds 5 --allocs \
        --servers "kinetio-http,hyper on kinetio,axum on kinetio,hyper on tokio,axum on tokio"

| Case | Connections | Streams | Server | Requests/s | p50 | p99 | Server CPU per request | Peak memory | Allocations per request |
|---|---|---|---|---|---|---|---|---|---|
| `/` | 1 | 1 | kinetio-http | 73,878 (68k to 102k) | 10 µs | 40 µs | 13.12 µs | 3.5 MB | 0.00 |
| `/` | 1 | 1 | hyper on kinetio | 73,066 (69k to 83k) | 10 µs | 40 µs | 12.92 µs | 4.0 MB | 5.00 |
| `/` | 1 | 1 | axum on kinetio | 67,853 (63k to 83k) | 10 µs | 70 µs | 13.25 µs | 4.5 MB | 14.00 |
| `/` | 1 | 1 | hyper on tokio | 30,283 (27k to 39k) | 20 µs | 120 µs | 14.35 µs | 3.3 MB | 5.00 |
| `/` | 1 | 1 | axum on tokio | 28,797 (27k to 31k) | 20 µs | 140 µs | 16.83 µs | 3.7 MB | 13.00 |
| `/` | 64 | 1 | kinetio-http | 249,236 (232k to 313k) | 240 µs | 490 µs | 7.83 µs | 4.3 MB | 0.00 |
| `/` | 64 | 1 | hyper on kinetio | 259,066 (234k to 287k) | 220 µs | 600 µs | 7.54 µs | 4.8 MB | 5.00 |
| `/` | 64 | 1 | axum on kinetio | 241,302 (216k to 315k) | 240 µs | 560 µs | 8.18 µs | 5.2 MB | 14.00 |
| `/` | 64 | 1 | hyper on tokio | 194,882 (182k to 210k) | 310 µs | 620 µs | 9.64 µs | 4.2 MB | 5.00 |
| `/` | 64 | 1 | axum on tokio | 167,287 (149k to 184k) | 370 µs | 660 µs | 11.31 µs | 5.1 MB | 13.00 |
| `/` | 512 | 1 | kinetio-http | 204,532 (171k to 229k) | 2270 µs | 4570 µs | 9.08 µs | 10.2 MB | 0.00 |
| `/` | 512 | 1 | hyper on kinetio | 203,573 (183k to 221k) | 2210 µs | 4900 µs | 9.09 µs | 10.3 MB | 5.01 |
| `/` | 512 | 1 | axum on kinetio | 175,697 (160k to 239k) | 2580 µs | 4430 µs | 10.36 µs | 10.4 MB | 14.01 |
| `/` | 512 | 1 | hyper on tokio | 163,509 (141k to 186k) | 1980 µs | 15470 µs | 10.97 µs | 10.7 MB | 5.02 |
| `/` | 512 | 1 | axum on tokio | 139,791 (135k to 148k) | 2310 µs | 16530 µs | 13.21 µs | 13.2 MB | 13.04 |
| `/json` | 1 | 1 | kinetio-http | 74,244 (65k to 82k) | 10 µs | 40 µs | 12.98 µs | 3.5 MB | 1.00 |
| `/json` | 1 | 1 | hyper on kinetio | 70,035 (60k to 76k) | 10 µs | 40 µs | 13.61 µs | 4.0 MB | 7.00 |
| `/json` | 1 | 1 | axum on kinetio | 68,646 (54k to 92k) | 10 µs | 40 µs | 14.04 µs | 4.5 MB | 16.00 |
| `/json` | 1 | 1 | hyper on tokio | 29,533 (24k to 35k) | 20 µs | 140 µs | 15.22 µs | 3.3 MB | 7.00 |
| `/json` | 1 | 1 | axum on tokio | 28,100 (24k to 30k) | 20 µs | 210 µs | 16.53 µs | 3.9 MB | 15.00 |
| `/json` | 64 | 1 | kinetio-http | 249,545 (244k to 305k) | 220 µs | 650 µs | 7.79 µs | 4.4 MB | 1.00 |
| `/json` | 64 | 1 | hyper on kinetio | 238,709 (229k to 271k) | 230 µs | 720 µs | 8.21 µs | 4.8 MB | 7.00 |
| `/json` | 64 | 1 | axum on kinetio | 222,279 (214k to 252k) | 250 µs | 710 µs | 8.74 µs | 5.2 MB | 16.00 |
| `/json` | 64 | 1 | hyper on tokio | 181,521 (166k to 203k) | 330 µs | 780 µs | 10.23 µs | 4.3 MB | 7.00 |
| `/json` | 64 | 1 | axum on tokio | 160,049 (146k to 198k) | 370 µs | 920 µs | 11.66 µs | 5.3 MB | 15.00 |
| `/json` | 512 | 1 | kinetio-http | 199,187 (171k to 234k) | 2220 µs | 4550 µs | 9.12 µs | 10.7 MB | 1.00 |
| `/json` | 512 | 1 | hyper on kinetio | 199,008 (187k to 208k) | 2290 µs | 4600 µs | 9.18 µs | 10.3 MB | 7.01 |
| `/json` | 512 | 1 | axum on kinetio | 181,180 (173k to 192k) | 2560 µs | 4600 µs | 10.17 µs | 10.2 MB | 16.01 |
| `/json` | 512 | 1 | hyper on tokio | 176,179 (174k to 181k) | 1850 µs | 14360 µs | 10.42 µs | 10.5 MB | 7.01 |
| `/json` | 512 | 1 | axum on tokio | 145,639 (134k to 156k) | 2260 µs | 15130 µs | 12.41 µs | 13.5 MB | 15.03 |
| `/hello/bench` | 1 | 1 | kinetio-http | 71,259 (64k to 89k) | 10 µs | 40 µs | 13.60 µs | 3.5 MB | 1.00 |
| `/hello/bench` | 1 | 1 | hyper on kinetio | 91,386 (65k to 105k) | 10 µs | 40 µs | 10.11 µs | 4.1 MB | 7.00 |
| `/hello/bench` | 1 | 1 | axum on kinetio | 70,588 (63k to 77k) | 10 µs | 40 µs | 13.73 µs | 4.4 MB | 20.00 |
| `/hello/bench` | 1 | 1 | hyper on tokio | 31,756 (29k to 34k) | 20 µs | 130 µs | 14.16 µs | 3.3 MB | 7.00 |
| `/hello/bench` | 1 | 1 | axum on tokio | 29,120 (28k to 34k) | 20 µs | 140 µs | 16.30 µs | 3.9 MB | 19.00 |
| `/hello/bench` | 64 | 1 | kinetio-http | 273,075 (246k to 310k) | 220 µs | 500 µs | 7.24 µs | 4.3 MB | 1.00 |
| `/hello/bench` | 64 | 1 | hyper on kinetio | 262,859 (231k to 322k) | 210 µs | 680 µs | 7.45 µs | 4.7 MB | 7.00 |
| `/hello/bench` | 64 | 1 | axum on kinetio | 232,108 (228k to 309k) | 230 µs | 700 µs | 8.33 µs | 5.2 MB | 20.00 |
| `/hello/bench` | 64 | 1 | hyper on tokio | 192,837 (172k to 229k) | 320 µs | 640 µs | 9.75 µs | 4.3 MB | 7.00 |
| `/hello/bench` | 64 | 1 | axum on tokio | 164,115 (160k to 182k) | 370 µs | 780 µs | 11.53 µs | 5.2 MB | 19.00 |
| `/hello/bench` | 512 | 1 | kinetio-http | 210,139 (196k to 224k) | 2080 µs | 4390 µs | 8.73 µs | 10.2 MB | 1.00 |
| `/hello/bench` | 512 | 1 | hyper on kinetio | 201,342 (183k to 231k) | 2380 µs | 3580 µs | 9.23 µs | 10.1 MB | 7.01 |
| `/hello/bench` | 512 | 1 | axum on kinetio | 182,931 (163k to 207k) | 2490 µs | 4980 µs | 10.07 µs | 10.5 MB | 20.01 |
| `/hello/bench` | 512 | 1 | hyper on tokio | 192,761 (179k to 197k) | 1720 µs | 13140 µs | 9.46 µs | 11.8 MB | 7.01 |
| `/hello/bench` | 512 | 1 | axum on tokio | 150,443 (135k to 165k) | 2130 µs | 16340 µs | 12.06 µs | 13.0 MB | 19.04 |
| `/` | 64 | 16 | kinetio-http | 1,293,893 (1228k to 1346k) | 800 µs | 1220 µs | 1.53 µs | 4.7 MB | 0.00 |
| `/` | 64 | 16 | hyper on kinetio | 404,127 (396k to 486k) | 2420 µs | 5220 µs | 4.84 µs | 4.9 MB | 3.13 |
| `/` | 64 | 16 | axum on kinetio | 357,568 (329k to 383k) | 2760 µs | 5180 µs | 5.49 µs | 5.3 MB | 12.13 |
| `/` | 64 | 16 | hyper on tokio | 364,519 (351k to 384k) | 2770 µs | 4870 µs | 5.39 µs | 4.3 MB | 3.13 |
| `/` | 64 | 16 | axum on tokio | 317,470 (297k to 365k) | 3260 µs | 5490 µs | 6.21 µs | 5.0 MB | 11.13 |
| `/` | 512 | 16 | kinetio-http | 1,348,396 (1128k to 1575k) | 5240 µs | 8350 µs | 1.38 µs | 12.7 MB | 0.00 |
| `/` | 512 | 16 | hyper on kinetio | 413,953 (329k to 479k) | 16840 µs | 24470 µs | 4.49 µs | 10.8 MB | 3.13 |
| `/` | 512 | 16 | axum on kinetio | 337,534 (327k to 368k) | 23290 µs | 31660 µs | 5.56 µs | 11.3 MB | 12.13 |
| `/` | 512 | 16 | hyper on tokio | 415,956 (340k to 424k) | 18620 µs | 30770 µs | 4.47 µs | 11.4 MB | 3.13 |
| `/` | 512 | 16 | axum on tokio | 329,532 (305k to 351k) | 22090 µs | 45010 µs | 5.63 µs | 14.0 MB | 11.14 |

* kinetio-http against axum on tokio: about 2.5 times the requests per
  second with one connection, 1.4 to 1.7 times with 64 and 512, and 4.1
  times with 16 requests pipelined.
* Against hyper on tokio: 2.2 to 2.5 times with one connection, 1.3 to 1.4
  times with 64, 1.1 to 1.25 times with 512, 3.2 to 3.5 times pipelined.
* Against hyper on kinetio it is level without pipelining: most of the gain
  over tokio is the runtime. kinetio-http adds routing and extractors at
  that speed, with 0 or 1 allocation per request against hyper's 5 to 7,
  and is 3.2 to 3.3 times faster pipelined.
* hyper and axum gain from kinetio too: 1.3 to 1.4 times with 64
  connections, 1.04 to 1.26 times with 512 and 2.3 to 2.9 times with one.
* Runs of one case differ by up to 40%, so differences under about 15% in
  this table say nothing.

### http1: before and after the read and write path was rewritten

kinetio-http 0.2.1 against the version after it, both with kinetio 0.3.0
and Rust 1.100.1, on the same VM: one second per run, the median of 5 runs
taken in turn. The tables above are older and were not run again.

| Case | Connections | Streams | Requests/s | after | Server CPU per request | after | of it outside the kernel | after |
|---|---|---|---|---|---|---|---|---|
| `/` | 1 | 1 | 75,733 | 76,632 | 12.71 µs | 13.16 µs | 7.06 µs | 7.31 µs |
| `/` | 64 | 1 | 259,941 | 291,193 | 7.49 µs | 6.39 µs | 1.56 µs | 1.02 µs |
| `/` | 512 | 1 | 206,822 | 200,625 | 8.31 µs | 8.79 µs | 2.38 µs | 1.98 µs |
| `/` | 64 | 16 | 1,400,490 | 2,547,540 | 1.34 µs | 0.79 µs | 0.94 µs | 0.38 µs |
| `/` | 512 | 16 | 1,051,901 | 1,628,452 | 1.59 µs | 1.03 µs | 1.09 µs | 0.51 µs |
| `/` | 64 | 64 | 1,802,246 | 3,868,737 | 1.07 µs | 0.51 µs | 0.95 µs | 0.38 µs |
| `/json` | 64 | 16 | 1,539,716 | 2,511,656 | 1.21 µs | 0.77 µs | 0.85 µs | 0.42 µs |
| `/hello/bench` | 64 | 16 | 1,516,949 | 2,148,592 | 1.26 µs | 0.89 µs | 0.87 µs | 0.48 µs |

* Pipelined requests are served 1.4 to 2.1 times as fast. Without
  pipelining the difference is within the noise of this machine, because
  about four fifths of the work there is the kernel's.
* A `Json` response no longer allocates. `/hello/bench` still allocates
  once, in the handler's own `format!`; `Response::text_fmt` avoids it.

### http1: connections steered by CPU

`Server::steer_by_cpu(true)` against the default, which spreads connections
by a hash. kinetio 0.3.2, `/` without pipelining, one second per run, the
median of 7 runs taken in turn (lowest and highest in brackets), each on a
port of its own.

| Where packets arrive | Connections | Hash | Steered | Server CPU per request | steered |
|---|---|---|---|---|---|
| On the CPU of the client, which the server shares (4 cores, loopback) | 64 | 278,791 (257k to 290k) | 702,537 (620k to 752k) | 7.23 µs | 2.93 µs |
| the same | 512 | 267,575 (235k to 294k) | 497,820 (356k to 625k) | 6.37 µs | 3.43 µs |
| Spread over the server's 2 CPUs | 64 | 201,905 (185k to 239k) | 238,744 (217k to 263k) | 9.08 µs | 7.12 µs |
| the same | 512 | 169,050 (141k to 186k) | 191,536 (175k to 207k) | 9.74 µs | 8.54 µs |
| All on one of the server's 2 CPUs | 64 | 244,325 (199k to 269k) | 125,611 (90k to 144k) | 6.90 µs | 7.55 µs |
| On CPUs the server does not use | 64 | 324,357 (295k to 346k) | 327,761 (255k to 348k) | 5.92 µs | 5.93 µs |

* The first case is the best there is: client and server take turns on one
  CPU and nothing crosses to another. Clients pinned to CPUs on the same
  machine come close to it.
* The second and third stand in for a network card with several receive
  queues and with one, using a virtual interface (veth) and receive packet
  steering (`rps_cpus`). No real card was measured. The load generator had
  the other two CPUs, and may be what limits the second case.
* So it is off by default: it gained about 15% where the queues match the
  cores and halved the throughput where they do not.

To repeat them, `KINETIO_STEER=1` turns it on in `kinetio-http-server`,
`BENCH_ADDR` sets its address, and `LOAD_SPIN_US=0` stops the load generator
polling, which it did in the first two rows.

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

Not on this hardware, and not honestly.

* **Without pipelining: no.** With 64 connections about 5.4 of the 6.4 µs
  of CPU per request are spent in the kernel's TCP path. A server that
  took no time at all would be about 1.2 times as fast. With one
  connection an answer takes about 10 µs, most of it that same path and
  the load generator, which shares the machine.
* **With pipelining: no, but it had room.** The kernel's part is shared by
  the whole batch, which is why the rewrite above shows there. At 64
  requests per batch 0.13 of the 0.51 µs are the kernel's, so even then no
  more than about 4 times is left.
* More cores add throughput, which these runs, on two, do not show.

The largest gaps measured against others are 16 times Go's net/http over
multiplexed HTTP/2 and 10 times it for pipelined HTTP/1.1, and about 4 to 5
times hyper/axum and tonic. A proper measurement of the ceiling needs a
separate load machine and a real network.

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

### HTTP/3

What sending and receiving UDP datagrams in batches changed, with a
quic-go client over loopback. There is no comparison with other servers
yet, and `run.py` does not cover it:

    cargo build --release --features http3 --bin kinetio-http-h3-server
    ./build-go.sh
    TACHYON_IDLE_SPIN_US=0 taskset -c 0 target/release/kinetio-http-h3-server 8443 &
    taskset -c 1-3 target/release/h3-load 127.0.0.1:8443 /big 4 4 5
    taskset -c 1-3 target/release/h3-load 127.0.0.1:8443 /upload 4 4 5 1000000

The server has one core and idle polling off; the client has the other
three of a 4 vCPU cloud VM (Intel Xeon at 2.1 GHz, Linux 6.18, Rust 1.100,
Go 1.27). Medians of 5 runs of 1 second, before and after taken in turn,
both on the same kinetio with io_uring. Sends come from
`OutDatagrams` in `/proc/net/snmp`, which counts a batch once and includes
the client's own.

| Case | Connections | Streams | MB/s before | MB/s after | CPU per request before | after | Sends per request before | after |
|---|---|---|---|---|---|---|---|---|
| 1 MiB response | 1 | 1 | 351 | 446 | 2880 µs | 1568 µs | 964 | 62 |
| 1 MiB response | 4 | 4 | 323 | 564 | 3228 µs | 1806 µs | 966 | 70 |
| 1 MiB response | 32 | 1 | 281 | 550 | 3130 µs | 1884 µs | 963 | 67 |
| 1 MB upload | 4 | 4 | 213 | 364 | 4512 µs | 2545 µs | 551 | 211 |
| 13 byte response | 1 | 64 | 0.5 | 0.5 | 9.7 µs | 9.3 µs | 1.0 | 1.0 |
| 13 byte response | 64 | 1 | 0.6 | 0.6 | 14.7 µs | 15.3 µs | 2.1 | 2.1 |

Small responses do not change: they already share datagrams or go to
different clients. Loopback never cuts a batch into packets, so a network
card without segmentation offload will show a smaller gain. That has not
been measured.
