# tachyon

A thread-per-core HTTP framework for Rust, built from scratch on the
[kinetio](https://github.com/gsoultan/kinetio) io_uring runtime. kinetio is
the only dependency: no tokio, hyper, tower, serde or any other crate.

```rust
use tachyon::{routing::get, Request, Router, Server};

async fn hello(req: Request<'_>) -> String {
    format!("Hello, {}!", req.param("name").unwrap_or("world"))
}

fn main() -> std::io::Result<()> {
    // One copy of the app per core; handlers and state need not be `Send`.
    Server::bind("0.0.0.0:8080")?
        .serve(|_core| Router::new().route("/hello/{name}", get(hello)))
}
```

Run the example with `cargo run --release --example hello`.

## What works today

* HTTP/1.1 server: keep-alive, pipelining, `Content-Length` and chunked
  request bodies, `Expect: 100-continue`, `HEAD`, HTTP/1.0 clients.
* A strict parser that rejects request-smuggling vectors (both
  `Content-Length` and `Transfer-Encoding`, conflicting lengths, bare line
  feeds, folded headers, whitespace before a header colon).
* Router with static, `{param}` and `{*wildcard}` segments, per-method
  handlers, automatic `HEAD` and `405` with `Allow`.
* Limits and timeouts by default: head size, body size, header count,
  request timeout (408), idle keep-alive timeout.
* A panicking handler becomes a `500`; the server keeps running.
* Graceful shutdown that waits for requests in flight.
* JSON from scratch: a strict RFC 8259 reader and writer with
  `#[derive(ToJson, FromJson)]`, typed request access (`req.json()`,
  `req.param_as()`, `req.query_as()`) and a `Json<T>` response.
* Middleware as generic layers: `Timeout`, `ConcurrencyLimit`,
  `SetResponseHeader`, `Trace`, `MapResponse`.
* Zero heap allocations per request after warmup, checked by
  `crates/tachyon/tests/zero_alloc.rs`.

## Not built yet

Streaming bodies, an HTTP client, HTTP/2, gRPC, TLS and HTTP/3. Until TLS
lands, put a TLS-terminating proxy in front. No benchmarks against other
frameworks have been run yet.

## Crates

| Crate | Contains | Depends on |
|---|---|---|
| `tachyon-core` | `Request`, `Response`, headers, status, method | std |
| `tachyon-codec` | Sans-I/O HTTP/1.1 parser, chunked decoder, encoder | core |
| `tachyon-service` | `Service` and `Layer` traits without `Send` bounds | core |
| `tachyon-io` | kinetio connection driver and server; the only crate that does I/O | core, codec, service, kinetio |
| `tachyon-json` | JSON reader, writer and `Value` | std |
| `tachyon-macros` | `ToJson` / `FromJson` derives on `proc_macro` alone | none |
| `tachyon` | Router, extractors and the public facade | all of the above |

Every crate forbids `unsafe` except one module, `tachyon/src/router/slot.rs`,
which reuses storage for type-erased handler futures and is tested under
Miri. Library code denies `unwrap`, `expect`, `panic!` and unchecked
indexing through workspace clippy lints.

## Requirements

Linux 5.11+ (x86_64 or aarch64) with io_uring enabled, Rust 1.85+.

## License

MIT OR Apache-2.0
