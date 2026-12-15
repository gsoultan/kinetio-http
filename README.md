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
* Zero heap allocations per HTTP/1.1 request after warmup, checked by
  `crates/tachyon/tests/zero_alloc.rs`.
* HTTP/2 server (RFC 9113) on the same port as HTTP/1.1, picked by the
  client preface ("prior knowledge"): multiplexed streams with one task per
  request, flow control in both directions, HPACK (RFC 7541) with Huffman
  coding, CONTINUATION, trailers, `GOAWAY` on shutdown, per-request and idle
  timeouts. A client reset cancels its handler. Tested against curl
  (nghttp2) and the RFC 7541 vectors.
* Streamed exchanges over HTTP/2: a service can read a request body as it
  arrives and write the response in pieces with trailers
  (`Service::call_stream`), with backpressure in both directions and no
  body size limit.
* HTTP/2 abuse limits: concurrent streams, header list and header block
  size, rapid reset (CVE-2023-44487), CONTINUATION and control-frame
  floods, stalled flow-control windows.

## gRPC

`tachyon::grpc` serves gRPC over HTTP/2 with nothing borrowed from other
crates: message framing, status trailers, deadlines and the protobuf codec
are all in this repository.

```rust
use tachyon::grpc::{Call, GrpcService, Routes, Status};
use tachyon::protobuf::Message;

#[derive(Message, Default)]
struct HelloRequest { #[proto(1)] name: String }
#[derive(Message, Default)]
struct HelloReply { #[proto(1)] message: String }

struct Greeter;

impl GrpcService for Greeter {
    const NAME: &'static str = "helloworld.Greeter";

    async fn call(&self, method: &str, call: Call<'_>) -> Result<(), Status> {
        match method {
            "SayHello" => call.unary(async |req: HelloRequest| {
                Ok(HelloReply { message: format!("hello {}", req.name) })
            }).await,
            _ => Err(Status::unimplemented("unknown method")),
        }
    }
}

let app = Routes::new().add_service(Greeter).fallback(router);
```

Unary, server streaming, client streaming and bidirectional calls are
supported, as is the standard `grpc.health.v1.Health` service
(`tachyon::grpc::Health`). A `grpc-timeout` deadline or a reset from the
caller drops the handler. The test suite runs grpc-go against a tachyon
server. Message compression, code generation from `.proto` files,
reflection and gRPC-Web are not built yet; services are written by hand as
above.

## TLS

`tachyon::tls` is a TLS 1.3 server written in this repository, cryptography
included: SHA-2, HMAC, HKDF, ChaCha20-Poly1305, X25519 and ECDSA P-256.

```rust
use std::sync::Arc;
use tachyon::tls::ServerConfig;

let tls = ServerConfig::from_pem(&certificate_pem, &key_pem)?
    .alpn(&[b"h2", b"http/1.1"])?;
Server::bind("0.0.0.0:8443")?
    .with_tls(Arc::new(tls))
    .serve(|_core| app())
```

**The cryptography has not been audited.** It matches OpenSSL on about
1,400 test vectors and the server interoperates with OpenSSL, curl, Go's
`crypto/tls` and grpc-go, but passing tests is not a security review, and
constant-time behaviour is written for, not verified. Until someone
qualified has reviewed it, terminate TLS in front of tachyon for anything
that matters.

It is also narrow on purpose: TLS 1.3 only, one cipher suite
(`TLS_CHACHA20_POLY1305_SHA256`), X25519 key exchange, and ECDSA P-256
certificates. That covers current browsers, curl, Go and OpenSSL. It does
not cover clients limited to AES-GCM, RSA certificates, session
resumption, 0-RTT or client certificates. A handshake costs about one
P-256 signature, which is not yet optimised.

## Not built yet

Streaming over HTTP/1.1, an HTTP client and HTTP/3. An HTTP/2 request costs
one task allocation, so the zero-allocation claim covers HTTP/1.1 over
cleartext only. 

## Performance

On a 4 vCPU machine over loopback, with two cores for the server, tachyon
serves about 1.4 to 1.6 times as many small HTTP/1.1 requests per second
as axum, using about 30% less CPU per request, and about 2.3 times as many
on a single connection. The method, the full table and the limits of the
measurement are in [bench/README.md](bench/README.md). Only HTTP/1.1 has
been measured.

## Crates

| Crate | Contains | Depends on |
|---|---|---|
| `tachyon-core` | `Request`, `Response`, headers, status, method | std |
| `tachyon-codec` | Sans-I/O HTTP/1.1 parser and encoder; HTTP/2 frames, HPACK and connection state machine | core |
| `tachyon-service` | `Service` and `Layer` traits without `Send` bounds | core |
| `tachyon-io` | kinetio connection driver and server; the only crate that does I/O | core, codec, service, tls, kinetio |
| `tachyon-json` | JSON reader, writer and `Value` | std |
| `tachyon-macros` | JSON and protobuf derives on `proc_macro` alone | none |
| `tachyon-protobuf` | Protobuf wire format and field codecs | std |
| `tachyon-grpc` | gRPC framing, status, call shapes, routing, health | core, service, io, protobuf |
| `tachyon-crypto` | Hashes, HMAC, HKDF, ChaCha20-Poly1305, X25519, ECDSA P-256, DER, PEM | std |
| `tachyon-tls` | Sans-I/O TLS 1.3 server | crypto |
| `tachyon` | Router, extractors and the public facade | all of the above |

Every crate forbids `unsafe` except one module, `tachyon/src/router/slot.rs`,
which reuses storage for type-erased handler futures and is tested under
Miri. Library code denies `unwrap`, `expect`, `panic!` and unchecked
indexing through workspace clippy lints.

## Requirements

Linux 5.11+ (x86_64 or aarch64) with io_uring enabled, Rust 1.85+.

## License

MIT OR Apache-2.0
