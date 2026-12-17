//! Response compression.

use std::cell::RefCell;

use kinetio_http_compress::Deflater;
use kinetio_http_core::{Request, Response};
use kinetio_http_service::{Layer, Service};

/// Compresses response bodies with gzip for clients that accept it.
///
/// A response is compressed when all of these hold:
///
/// * the request's `accept-encoding` allows gzip;
/// * the body is at least [`Compression::min_size`] bytes;
/// * the `content-type` is one that compresses: text, JSON, XML,
///   JavaScript, SVG and the like, but not images, video or archives;
/// * the response has no `content-encoding` or `content-range` already.
///
/// A compressed response gains `content-encoding: gzip` and
/// `vary: accept-encoding`. Streamed responses pass through untouched.
///
/// Compressing a page that mixes secrets with text an attacker chooses
/// lets the attacker learn the secrets from the response's size (the
/// BREACH attack). Leave such responses out, for example by routing them
/// outside this layer.
///
/// ```
/// use kinetio_http::layer::Compression;
/// use kinetio_http::routing::get;
/// use kinetio_http::{Request, Router, ServiceExt};
///
/// let app = Router::new()
///     .route("/", get(async |_: Request<'_>| "hello"))
///     .layer(Compression::new());
/// # let _ = app;
/// ```
#[derive(Clone, Copy, Debug)]
#[must_use]
pub struct Compression {
    min_size: usize,
}

impl Default for Compression {
    fn default() -> Self {
        Compression::new()
    }
}

impl Compression {
    /// Compression of bodies of 1 KiB and more.
    pub const fn new() -> Compression {
        Compression { min_size: 1024 }
    }

    /// Leave bodies smaller than `bytes` alone. Very small bodies do not
    /// shrink enough to be worth the work.
    pub const fn min_size(mut self, bytes: usize) -> Compression {
        self.min_size = bytes;
        self
    }
}

impl<S> Layer<S> for Compression {
    type Service = CompressionService<S>;

    fn layer(&self, inner: S) -> Self::Service {
        CompressionService {
            inner,
            min_size: self.min_size,
            deflater: RefCell::new(Deflater::new()),
        }
    }
}

/// The service produced by [`Compression`].
#[derive(Debug)]
pub struct CompressionService<S> {
    inner: S,
    min_size: usize,
    /// One compressor per core, reused for every response.
    deflater: RefCell<Deflater>,
}

/// Whether an `accept-encoding` value allows gzip (RFC 9110 section
/// 12.5.3): listed, or covered by `*`, and not given a weight of zero.
fn accepts_gzip(header: Option<&str>) -> bool {
    let Some(header) = header else {
        return false;
    };
    let (mut gzip, mut any) = (None, None);
    for item in header.split(',') {
        let mut parts = item.split(';');
        let coding = parts.next().unwrap_or("").trim();
        let refused = parts.any(|param| {
            let weight = param
                .trim()
                .strip_prefix("q=")
                .or(param.trim().strip_prefix("Q="));
            weight.is_some_and(|q| q.trim().parse::<f32>().map_or(true, |q| q <= 0.0))
        });
        if coding.eq_ignore_ascii_case("gzip") || coding.eq_ignore_ascii_case("x-gzip") {
            gzip = Some(!refused);
        } else if coding == "*" {
            any = Some(!refused);
        }
    }
    gzip.or(any).unwrap_or(false)
}

/// Whether bodies of this media type are worth compressing.
fn is_compressible(content_type: Option<&str>) -> bool {
    let Some(content_type) = content_type else {
        return false;
    };
    let media = content_type.split(';').next().unwrap_or("").trim();
    let media = media.to_ascii_lowercase();
    media.starts_with("text/")
        || media.ends_with("+json")
        || media.ends_with("+xml")
        || matches!(
            media.as_str(),
            "application/json"
                | "application/javascript"
                | "application/xml"
                | "application/x-www-form-urlencoded"
                | "application/wasm"
                | "application/x-ndjson"
                | "image/svg+xml"
                | "image/x-icon"
                | "image/vnd.microsoft.icon"
                | "font/ttf"
                | "font/otf"
        )
}

impl<S: Service> Service for CompressionService<S> {
    kinetio_http_service::forward_stream!();

    async fn call(&self, req: Request<'_>) -> Response {
        let wanted = accepts_gzip(req.header("accept-encoding"));
        let response = self.inner.call(req).await;
        let headers = response.headers();
        let eligible = response.body_ref().len() >= self.min_size
            && !response.status_code().is_bodyless()
            && headers.get("content-encoding").is_none()
            && headers.get("content-range").is_none()
            && is_compressible(headers.get("content-type"));
        if !eligible {
            return response;
        }
        // The choice depends on the request, which caches must know
        // whether or not this response ends up compressed.
        let response = response.header("vary", "accept-encoding");
        if !wanted {
            return response;
        }
        let body = response.body_ref().as_bytes();
        let mut packed = Vec::with_capacity(body.len() / 3 + 64);
        kinetio_http_compress::gzip(&mut self.deflater.borrow_mut(), body, &mut packed);
        if packed.len() >= body.len() {
            return response;
        }
        response.header("content-encoding", "gzip").body(packed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accept_encoding() {
        for yes in [
            "gzip",
            "GZIP",
            "deflate, gzip;q=0.8, br",
            "gzip; q=0.001",
            "*",
            "br;q=1.0, *;q=0.5",
            "identity;q=0, gzip",
            "gzip, *;q=0",
        ] {
            assert!(accepts_gzip(Some(yes)), "{yes}");
        }
        for no in [
            "",
            "br, deflate",
            "gzip;q=0",
            "gzip; q=0.000",
            "*;q=0",
            "gzip;q=0, *",
            "gzipped",
            "gzip;q=nonsense",
        ] {
            assert!(!accepts_gzip(Some(no)), "{no}");
        }
        assert!(!accepts_gzip(None));
    }

    #[test]
    fn media_types() {
        for yes in [
            "text/html",
            "text/plain; charset=utf-8",
            "Application/JSON",
            "application/problem+json",
            "image/svg+xml",
            "application/atom+xml;charset=utf-8",
        ] {
            assert!(is_compressible(Some(yes)), "{yes}");
        }
        for no in [
            "image/png",
            "video/mp4",
            "application/zip",
            "application/grpc",
            "",
        ] {
            assert!(!is_compressible(Some(no)), "{no}");
        }
        assert!(!is_compressible(None));
    }
}
