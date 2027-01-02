# kinetio-http

A thread-per-core HTTP framework for Rust, built from scratch on the
[kinetio](https://github.com/gsoultan/kinetio) io_uring runtime. The
HTTP/1.1, HTTP/2, HTTP/3, QUIC, WebSocket, gRPC, JSON, protobuf and gzip
code is all written here: no tokio, hyper, quinn, tower or serde. By
default the only dependency is kinetio, for I/O. TLS and HTTP/3 are
[opt-in features](#features) that add
[rustls](https://github.com/rustls/rustls), with its aws-lc-rs library,
for TLS and cryptography.

```rust
use kinetio_http::{routing::get, Request, Router, Server};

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

## Features

| Feature | Adds | Third-party crates |
|---|---|---|
| none (default) | HTTP/1.1, HTTP/2, WebSocket, gRPC and the clients, in cleartext | none |
| `tls` | TLS for the server and the clients | rustls, aws-lc-rs and what they need; on Windows, rustls-platform-verifier |
| `http3` | HTTP/3 over QUIC; turns on `tls` | the same |

```toml
kinetio-http = { version = "0.2", features = ["tls"] }
```

Without `tls`, an `https` request fails with `ClientError::Tls` before
anything is sent. CI checks that the default build stays free of
third-party crates.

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
* A handler whose client has gone is dropped where it waits, so nothing is
  computed for nobody. Over HTTP/1.1 a client that closes only its sending
  side counts as gone, as in Go's `net/http`, unless the answer is ready as
  soon as the request is complete.
* Graceful shutdown that waits for requests in flight.
* JSON from scratch: a strict RFC 8259 reader and writer with
  `#[derive(ToJson, FromJson)]`, typed request access (`req.json()`,
  `req.param_as()`, `req.query_as()`) and a `Json<T>` response.
* Middleware as generic layers: `Timeout`, `ConcurrencyLimit`,
  `SetResponseHeader`, `Trace`, `MapResponse`, `Compression`.
* gzip from scratch (`kinetio-http-compress`): a DEFLATE compressor whose
  output is within about 5% of zlib's default level at a similar speed,
  and the matching decompressor, both checked against zlib.
* Zero heap allocations per HTTP/1.1 request after warmup, checked by
  `crates/kinetio-http/tests/zero_alloc.rs`.
* HTTP/2 server (RFC 9113) on the same port as HTTP/1.1, picked by the
  client preface ("prior knowledge"): multiplexed streams with one task per
  request, flow control in both directions, HPACK (RFC 7541) with Huffman
  coding, CONTINUATION, trailers, `GOAWAY` on shutdown, per-request and idle
  timeouts. A client reset cancels its handler. Tested against curl
  (nghttp2) and the RFC 7541 vectors.
* Streamed exchanges over HTTP/1.1, HTTP/2 and HTTP/3: a handler can read
  a request body as it arrives and write the response in pieces with
  trailers, with backpressure in both directions and no body size limit.
  Register one with `routing::stream(Method::Post, handler)`. Over
  HTTP/1.1 the response is chunked, unless the handler says how long it is
  (`send_sized_head`), and then its buffers go to the socket as they are.
  Parts of files go out with `stream::write_file`, without TLS straight from
  the kernel's memory.
  A response that ends before its length, or that the handler gives up on
  (`abort`), is cut off rather than passed off as complete. Implementing
  `Service::call_stream` directly, such an exchange allocates nothing once
  warm (`crates/kinetio-http/tests/bodies.rs`). The room that a large
  message took is given back once it has been passed on, and a stream takes
  no more memory the longer it is (`crates/kinetio-http/tests/buffers.rs`).
* Server-sent events on top of that: `kinetio_http::sse`.
* WebSocket (RFC 6455) over HTTP/1.1: `kinetio_http::ws`, with fragmented
  messages, automatic pongs, the closing handshake, subprotocols and a
  message size limit. Tested against gorilla/websocket. No compression
  extension, and not over HTTP/2 or HTTP/3. `WebSocket::into_shared`
  sends and receives at once, and `client::WebSocketClient` is the other
  end: over TCP or TLS, for streams that must pass a proxy speaking
  HTTP/1.1 to the server behind it.
* HTTP/2 abuse limits: concurrent streams, header list and header block
  size, rapid reset (CVE-2023-44487), CONTINUATION and control-frame
  floods, stalled flow-control windows. A client that keeps resetting its
  requests, or stops reading a response, is slowed down or loses that
  response, never the connection: a proxy may send the requests of all its
  visitors over one.
* HTTP/3 server (RFC 9114) over kinetio-http's own QUIC transport (RFC 9000 to
  9002), with buffered and streamed exchanges, trailers and `GOAWAY` on
  shutdown. See [HTTP/3](#http3) below.

## gRPC

`kinetio_http::grpc` serves gRPC over HTTP/2 with nothing borrowed from other
crates: message framing, status trailers, deadlines and the protobuf codec
are all in this repository.

```rust
use kinetio_http::grpc::{Call, GrpcService, Routes, Status};
use kinetio_http::protobuf::Message;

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
(`kinetio_http::grpc::Health`). A `grpc-timeout` deadline or a reset from the
caller drops the handler. A caller that goes silent can be given up on too:
`Routes::read_timeout` says how long a request may bring no bytes at all,
and `Streaming::set_read_timeout` says it for a single stream. The time
counts from the last byte and not from the last message, so a large message
may take as long as it needs over a slow line. Messages compressed with gzip
are accepted, and `Routes::send_gzip(true)` compresses responses for callers
that accept gzip; the message size limit applies after decompression. The
memory that a message's lists and maps take is bounded as well, since an
empty element is two bytes in the message but a whole struct in memory:
to 16 MiB plus 64 times the size of the message, or to what
`Routes::max_message_memory` sets. The test suite runs grpc-go against a
kinetio-http server.

### Calling services

`kinetio_http::grpc::Channel` is a gRPC client on kinetio-http's own HTTP/2 client:
one connection per channel, shared by any number of calls at once, made
again if it is lost. It does all four call shapes, deadlines
(`with_timeout`, sent as `grpc-timeout`), a limit on how long the server may
be silent (`with_read_timeout`), metadata, gzip both ways and TLS with `h2`
chosen by ALPN.

```rust
let channel = Channel::connect("http://127.0.0.1:50051").await?;
let guide = RouteGuideClient::new(channel);          // generated
let feature = guide.get_feature(&Point { latitude: 1, longitude: 2 }).await?;

let mut chat = guide.route_chat().await?;
chat.send(&note).await?;
while let Some(reply) = chat.message().await? { /* ... */ }
```

The tests call a grpc-go server with it, plain and over TLS, as well as
kinetio-http's own server.

### Code generation from `.proto` files

`kinetio-http-build` reads proto2 and proto3 files with its own parser and
writes the messages, enums, oneofs, a server trait and a typed client
for each service, as tonic-build does for tonic. In `build.rs`:

```rust
fn main() {
    kinetio_http_build::compile_protos("proto/routeguide.proto").unwrap();
}
```

Then include the result and implement the generated trait:

```rust
kinetio_http::include_protos!();
use routeguide::{Feature, Point, RouteGuide, RouteGuideServer};

struct Guide;

impl RouteGuide for Guide {
    async fn get_feature(&self, ctx: Context<'_>, p: Point) -> Result<Feature, Status> {
        ctx.add_header("x-served-by", "guide")?;
        Ok(Feature { name: "here".into(), location: Some(p) })
    }
    // ... list_features, record_route, route_chat
}

let app = Routes::new().add_service(RouteGuideServer(Guide));
```

Each package is a module, each message a struct with public fields,
nested types live in a module named after their message, and a message
that contains itself is boxed. The usual well-known types
(`google/protobuf/empty.proto`, `timestamp`, `duration`, `wrappers`,
`any`, `field_mask`, `struct`) can be imported without being on the
include path. The tests compile the same files with protocompile in Go and
check that every field type and all four call shapes agree through
grpc-go.

Each method gets the call's `Context`: the request (it dereferences to
`Request`, so `ctx.header("authorization")` works), plus `add_header` and
`add_trailer` for response metadata. Headers go out with the first
response message; trailers when the call ends, success or not. gRPC and
gRPC-Web carry them as metadata; Connect as HTTP headers, as `trailer-…`
headers on unary calls and as the end-of-stream `metadata` on streams.

An error can carry details, messages that say more than a code and a
string, which clients read back by type:

```rust
Err(Status::invalid_argument("bad latitude")
    .with_detail(&ErrorInfo { reason: "OUT_OF_RANGE".into(), ..Default::default() }))
// on the client
let info: Option<ErrorInfo> = status.detail();
```

They travel as `grpc-status-details-bin` (an encoded `google.rpc.Status`)
over gRPC and gRPC-Web, and in the error's `details` over Connect.

### Reflection

`kinetio_http::grpc::Reflection` serves `grpc.reflection.v1` (and `v1alpha`)
from the `FILE_DESCRIPTOR_SET` that `kinetio-http-build` generates, so grpcurl
and similar tools can list and call services without the `.proto` files:

```rust
let reflection = Reflection::new(&[FILE_DESCRIPTOR_SET]).unwrap();
let app = Routes::new()
    .add_service(RouteGuideServer(Guide))
    .add_service(reflection.v1alpha())
    .add_service(reflection);
```

The descriptors match protoc's, field for field, apart from file and
field options.

### gRPC-Web

The same `Routes` answer gRPC-Web, binary and base64 text, over
HTTP/1.1 and HTTP/2, so browsers can call the services with no
proxy in front. `Routes::grpc_web_cors(origin)` answers the browsers'
CORS preflight for pages on another origin. The tests call it with
connect-go's gRPC-Web client.

### Connect

The same `Routes` also speak the [Connect protocol](https://connectrpc.com/docs/protocol),
so connect-es in a browser and connect-go call the services with no proxy
and no change to the service code:

* Unary calls as plain HTTP: `POST /package.Service/Method` with an
  `application/json` or `application/proto` body, or `GET` with the
  message in the query string for clients that use it. A failed call is
  an HTTP status with the error as JSON: `{"code":"not_found","message":"...","details":[...]}`.
* Streams (server, client and bidirectional) in Connect's envelopes,
  `application/connect+json` or `application/connect+proto`, ending with
  the status in a last envelope, so they work over HTTP/1.1 too
  (bidirectional calls need HTTP/2).
* `connect-timeout-ms` deadlines, gzip both ways (`content-encoding` and
  `connect-content-encoding`; responses only with `Routes::send_gzip`),
  and CORS for browsers with `Routes::grpc_web_cors`.

A JSON or protobuf `POST` is taken as Connect only when its path names a
service in the `Routes` (or it carries `connect-protocol-version`), so a
`Router` behind `fallback` keeps its own JSON endpoints. A unary response
is written whole, head and body in one write with a `content-length`. The
tests run connect-go against a kinetio-http server with every call shape, both
message formats, POST and GET, gzip, HTTP/1.1 and h2c, and check headers,
trailers and error details on each.

### Protobuf JSON

Every message from `#[derive(Message)]`, and so every generated one, has
protobuf's canonical JSON mapping, as protojson, connect-go and connect-es
use it: `encode_json`, `decode_json` and `merge_json` on `Message`.

```rust
let json = point.encode_json_to_vec();          // {"latitude":1,"longitude":-2}
let point = Point::decode_json(br#"{"latitude":"1"}"#)?;
```

Field names are lowerCamelCase (or the `.proto` file's `json_name`), and
the original names are accepted too. Defaults are left out, 64-bit
integers are strings, `bytes` are base64, enums are their value names, and
`NaN` and the infinities are strings. `Timestamp` is RFC 3339, `Duration`
is `"1.5s"`, the wrappers are their bare value, `FieldMask` is a string
of lowerCamelCase paths, and `Struct`, `Value` and `ListValue` are plain
JSON. Unknown fields and enum names are skipped, as connect-go does.

An `Any` is the message it holds plus `@type`, as protojson writes it:
`{"@type":"type.googleapis.com/kitchen.common.Tag","key":"k"}`, or with
the JSON form of a well-known type under `value`. That needs the type
behind the URL, so types are registered once at startup: every type a
build compiled with the generated `register_types()`, or one at a time
with `kinetio_http::protobuf::json::register::<T>()`. An `Any` of a type
that is not registered keeps its bytes, `{"@type": ..., "value": base64}`.
The same JSON goes over gRPC and gRPC-Web as `application/grpc+json`.

## TLS

With the `tls` feature, TLS is provided by [rustls](https://github.com/rustls/rustls) with the
aws-lc-rs cryptography provider. kinetio-http contains no cryptography of its
own (the SHA-1 in the WebSocket handshake is a checksum, not a protection);
`kinetio_http::tls` is a thin wrapper that connects rustls to the server.

```rust
use std::sync::Arc;
use kinetio_http::tls::ServerConfig;

let tls = ServerConfig::from_pem(&certificate_pem, &key_pem)?
    .alpn(&[b"h2", b"http/1.1"])?;
Server::bind("0.0.0.0:8443")?
    .with_tls(Arc::new(tls))
    .serve(|_core| app())
```

TLS 1.3 and 1.2 are served with rustls's default cipher suites and key
exchange groups, and ECDSA, Ed25519 or RSA certificates. For any other
setting, build a `rustls::ServerConfig` yourself and wrap it with
`ServerConfig::from_rustls`. The tests run it against OpenSSL, curl, Go's
`crypto/tls` and grpc-go.

Hosts can have settings of their own. `choose_with` is given what the client
says first (its `Hello`: the host name it asks for, and what it can do) and
returns the configuration for that connection, or `None` to turn the client
away. It works for HTTP/3 as well.

```rust
let tls = public.clone().choose_with(move |hello| match hello.server_name()? {
    "admin.example.com" => Some(Choice::new(&needs_client_certificate)),
    "www.example.com" => Some(Choice::new(&public).mark(Arc::new(fingerprint(hello)))),
    _ => None,
});
```

A handler finds the host name, the client's certificate, the TLS version and
the mark in `req.tls()`. A connection may carry requests for other hosts than
the one it was opened for, so where hosts ask for different things, compare
the two and answer `421 Misdirected Request` if they differ.

A client has `Config::handshake_timeout` to complete its handshake, 10
seconds unless you say otherwise.

## HTTP/3

With the `http3` feature:

```rust
Server::bind("0.0.0.0:443")?
    .with_tls(Arc::new(tls))
    .with_http3()
    .serve(|_core| app())
```

`with_http3` serves HTTP/3 on the UDP port of the same number as the TCP
port, with the same application and certificate. A handler can tell by
`req.version()`. In a runtime of your own, `CoreServer::listen_h3` does the
same on one core. Browsers switch to HTTP/3 once a response over TCP carries
an `alt-svc` header such as `h3=":443"`, which `SetResponseHeader` can add.

The QUIC transport (`kinetio-http-quic`) is written here as a sans-I/O state
machine; rustls performs the TLS 1.3 handshake and packet protection. It
has loss detection and NewReno congestion control, flow control, key
updates, address-validation limits and idle timeouts, and is tested
against [quic-go](https://github.com/quic-go/quic-go) with up to 10% of
datagrams thrown away in each direction. HTTP/3 (`kinetio-http-h3`) is tested
against quic-go's HTTP/3 client.

On Linux the server sends and receives many datagrams per system call (UDP
segmentation and receive offload), which nearly halves the CPU time of
large responses and uploads over loopback; see
[bench/README.md](bench/README.md#http3).

What HTTP/3 does not do yet:

* It runs on one core. kinetio cannot yet share a UDP port between cores,
  so every QUIC connection is served from the first core.
* QPACK uses the static table and Huffman coding only, with no dynamic
  table, which the protocol allows but which compresses repeated headers
  less well.
* No 0-RTT, connection migration, path MTU discovery (datagrams stay at
  1200 bytes), Retry or server push.
* gRPC has only been tested over HTTP/2.

## HTTP client

```rust
use kinetio_http::client::Client;

let client = Client::new(); // one per core, kept and reused
let response = client.get("https://example.com/").send().await?;
println!("{} {:?}", response.status(), response.text());
```

An HTTP/1.1 client on the same runtime, over TCP or, with the `tls`
feature, TLS (rustls, with the
system's root certificates unless given others; on Windows, Windows checks
the certificates). Connections are kept
and reused, a request that met a connection the server had closed is
retried when that is safe, and every request has a deadline. It reads
`Content-Length`, chunked and close-delimited bodies, skips interim
responses, and can ask for and undo gzip. Tested against kinetio-http's own
server and Go's `net/http`.

Servers can be reached through an HTTP proxy, `https` ones in a `CONNECT`
tunnel: give the builder `Proxies`, made by hand or by
`Proxies::from_env()` from `HTTP_PROXY`, `HTTPS_PROXY` and `NO_PROXY`. The
environment is not looked at unasked.

It does not follow redirects, speak HTTP/2 or HTTP/3, or stream bodies
(`ClientConn`, below, does):
requests and responses are held in memory, the latter up to a limit. For
HTTP/2 there is `kinetio_http::client::Http2Client`, one
multiplexed connection whose requests are streams written and read as
they go; the gRPC `Channel` runs on it. `Http2Client::request_to` names the
request's `:authority` itself, as a reverse proxy passes on the host its
own client asked for. An `Http2Stream`'s methods take `&self`, so its
request body can be written while its response is read, as a proxy
relaying a bidirectional stream must. Name lookups use the system resolver on kinetio's
blocking pool.

`Client` allocates a few times per request (the URL, the headers, the
response it hands back). Where that matters, `kinetio_http::client::ClientConn`
is one HTTP/1.1 connection, over TCP, TLS or a Unix socket, that its owner drives: the caller
writes the whole request into a buffer it keeps, the connection reads the
response into one of its own and lends the body out until the next
exchange, so a warm exchange allocates nothing (`tests/client_conn.rs`
counts). An exchange that fails or is dropped part way leaves the
connection unusable rather than half read, and a failure on a reused
connection before any of the response arrived is flagged as stale so the
caller can decide whether its request is safe to repeat. Bodies too large
to hold in memory go through it in pieces: `send_head`, `send_body` and
`respond` send one, with a length or in chunks, and `start` and `read_body`
receive one.

For a response too large to hold, or one that must end up in a place of
the caller's, `ClientConn::start` reads the head alone and `read_body`
then a piece at a time into the caller's buffer, which without TLS and
chunks the kernel fills directly:

```rust
let mut conn = ClientConn::connect("files.local", 80, None, limit).await?;
conn.start(&mut request, false, |name, value| { /* content-length */ }).await?;
let mut piece = Vec::with_capacity(256 * 1024);
while timeout(limit, conn.read_body(&mut piece)).await?? > 0 {
    file.write_all(&piece)?;
    piece.clear();
}
```

`ClientConn::connect_via` makes the connection through a proxy's tunnel.

Between two processes on one machine, a Unix socket does without the
network stack and lets file permissions decide who may connect. Serve on
one with `serve_unix_on`, from as many cores as you like, each with a
`try_clone` of the listener, and reach it with `ClientConn::connect_unix`.

A connection stays on the core that accepted it, so a few long uploads or
downloads can end up together on one core while others are idle.
`Server::balance(true)` has a core hand such a connection to a less busy
one before it starts the next streamed request. In a runtime of your own,
`CoreServer` does the same for cores that share a `Balance`, and serves any
number of listeners.

Every connection takes a file and some memory, whoever opened it. A
`ConnectionLimit` refuses those past a number in all, and past a number from
one address, before a TLS handshake:

```rust
let limit = ConnectionLimit::new(1000).per_address(100);
Server::bind("0.0.0.0:8443")?.tls(config).limit_connections(&limit).serve(|_| app())
```

It counts what is open and what was refused, for a metric, and `on_refused`
calls you for each one, for an alert.

## Not built yet

Compression is gzip only (no Brotli or zstd) and covers buffered
responses, not streamed ones. The HTTP/1.1 `Client` does not upgrade to
HTTP/2 by itself; `Http2Client` is separate and has no connection pool. A request
over HTTP/2 or HTTP/3 costs one task allocation, so the zero-allocation
claim covers HTTP/1.1 over cleartext only.

## Performance

On a 4 vCPU machine over loopback, with two cores for the server, kinetio-http
serves about 1.4 to 1.6 times as many small HTTP/1.1 requests per second
as axum, using about 30% less CPU per request, and about 2.3 times as many
on a single connection. The method, the full table and the limits of the
measurement are in [bench/README.md](bench/README.md). HTTP/3 has only been
measured against its own earlier version.

## Crates

| Crate | Contains | Depends on |
|---|---|---|
| `kinetio-http-core` | `Request`, `Response`, headers, status, method | std |
| `kinetio-http-codec` | Sans-I/O HTTP/1.1 parser and encoder; HTTP/2 frames, HPACK and server and client state machines; WebSocket frames | core |
| `kinetio-http-service` | `Service` and `Layer` traits without `Send` bounds | core |
| `kinetio-http-quic` | Sans-I/O QUIC transport: packets, streams, loss recovery | rustls |
| `kinetio-http-h3` | Sans-I/O HTTP/3 connection and QPACK | core, codec, quic |
| `kinetio-http-io` | kinetio connection drivers, server and client; the only crate that does I/O | core, codec, compress, service, kinetio; optionally tls, quic, h3 |
| `kinetio-http-compress` | DEFLATE and gzip, both directions | std |
| `kinetio-http-json` | JSON reader, writer and `Value` | std |
| `kinetio-http-macros` | JSON and protobuf derives on `proc_macro` alone | none |
| `kinetio-http-protobuf` | Protobuf wire format, field codecs and the canonical JSON mapping | json |
| `kinetio-http-grpc` | gRPC, gRPC-Web and Connect: framing, status, call shapes, routing, health, reflection, gzip | core, compress, service, io, protobuf |
| `kinetio-http-build` | `.proto` parser and code generator, for `build.rs` | none |
| `kinetio-http-tls` | Sans-I/O wrapper around rustls, for servers and clients | core, rustls; on Windows, rustls-platform-verifier |
| `kinetio-http` | Router, extractors and the public facade | all of the above; tls, quic and h3 only with their features |

Every crate forbids `unsafe` except one module, `kinetio-http/src/router/slot.rs`,
which reuses storage for type-erased handler futures and is tested under
Miri. Library code denies `unwrap`, `expect`, `panic!` and unchecked
indexing through workspace clippy lints.

## Requirements

Linux 5.11+ (x86_64 or aarch64) with io_uring enabled, Rust 1.85+.

## License

MIT OR Apache-2.0
