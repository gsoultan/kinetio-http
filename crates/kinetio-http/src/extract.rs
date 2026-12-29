//! Reading typed data out of a request, and writing it into a response.

use std::borrow::Cow;
use std::str::FromStr;

use kinetio_http_core::{IntoResponse, Request, Response, StatusCode};
use kinetio_http_json::{ErrorKind, FromJson, ToJson};

/// Why typed data could not be read from a request. Converts into a
/// plain-text error response, so handlers can use `?`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rejection {
    status: StatusCode,
    message: Cow<'static, str>,
}

impl Rejection {
    /// A rejection answered with `status` and `message` as the body.
    pub fn new(status: StatusCode, message: impl Into<Cow<'static, str>>) -> Rejection {
        Rejection {
            status,
            message: message.into(),
        }
    }

    /// The status code the client will see.
    #[must_use]
    pub const fn status(&self) -> StatusCode {
        self.status
    }

    /// The explanation sent as the response body.
    #[must_use]
    pub fn message(&self) -> &str {
        &self.message
    }
}

impl std::fmt::Display for Rejection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.status, self.message)
    }
}

impl std::error::Error for Rejection {}

impl IntoResponse for Rejection {
    fn into_response(self) -> Response {
        let body = match self.message {
            Cow::Borrowed(s) => kinetio_http_core::Body::Static(s.as_bytes()),
            Cow::Owned(s) => kinetio_http_core::Body::Owned(s.into_bytes()),
        };
        Response::text(body).status(self.status)
    }
}

/// Typed access to a request's body, path parameters and query string.
///
/// ```
/// use kinetio_http::extract::{Json, Rejection, RequestExt};
/// use kinetio_http::json::{FromJson, ToJson};
/// use kinetio_http::Request;
///
/// #[derive(FromJson)]
/// struct NewUser { name: String, age: Option<u8> }
///
/// #[derive(ToJson)]
/// struct User { id: u64, name: String }
///
/// async fn create(req: Request<'_>) -> Result<Json<User>, Rejection> {
///     let new: NewUser = req.json()?;
///     let _ = new.age;
///     Ok(Json(User { id: 1, name: new.name }))
/// }
/// # let _ = create;
/// ```
pub trait RequestExt<'a> {
    /// Parse the body as JSON.
    ///
    /// # Errors
    /// `415` unless the content type is JSON, `400` for malformed JSON,
    /// `422` for JSON that does not fit `T`, `413` for lists and maps that
    /// would take too much memory.
    fn json<T: FromJson>(&self) -> Result<T, Rejection>;

    /// The body as UTF-8 text.
    ///
    /// # Errors
    /// `400` if the body is not valid UTF-8.
    fn text(&self) -> Result<&'a str, Rejection>;

    /// The path parameter `name`, percent-decoded and parsed.
    ///
    /// # Errors
    /// `400` if it cannot be decoded or parsed; `500` if the route has no
    /// such parameter.
    fn param_as<T: FromStr>(&self, name: &str) -> Result<T, Rejection>;

    /// The query parameter `name`, parsed; `None` if absent.
    ///
    /// # Errors
    /// `400` if it is present but cannot be parsed.
    fn query_as<T: FromStr>(&self, name: &str) -> Result<Option<T>, Rejection>;
}

fn is_json(content_type: &str) -> bool {
    let mime = content_type.split(';').next().unwrap_or("").trim();
    let Some((kind, subtype)) = mime.split_once('/') else {
        return false;
    };
    let subtype = subtype.to_ascii_lowercase();
    kind.eq_ignore_ascii_case("application") && (subtype == "json" || subtype.ends_with("+json"))
}

impl<'a> RequestExt<'a> for Request<'a> {
    fn json<T: FromJson>(&self) -> Result<T, Rejection> {
        if !self.header("content-type").is_some_and(is_json) {
            return Err(Rejection::new(
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
                "expected content-type: application/json",
            ));
        }
        kinetio_http_json::from_slice(self.body()).map_err(|e| {
            let status = match e.kind() {
                ErrorKind::WrongType(_)
                | ErrorKind::MissingField(_)
                | ErrorKind::DuplicateField(_)
                | ErrorKind::UnknownVariant
                | ErrorKind::NumberOutOfRange => StatusCode::UNPROCESSABLE_ENTITY,
                ErrorKind::Memory => StatusCode::PAYLOAD_TOO_LARGE,
                _ => StatusCode::BAD_REQUEST,
            };
            Rejection::new(status, format!("invalid JSON body: {e}"))
        })
    }

    fn text(&self) -> Result<&'a str, Rejection> {
        std::str::from_utf8(self.body())
            .map_err(|_| Rejection::new(StatusCode::BAD_REQUEST, "request body is not UTF-8"))
    }

    fn param_as<T: FromStr>(&self, name: &str) -> Result<T, Rejection> {
        if self.param(name).is_none() {
            return Err(Rejection::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("route has no parameter `{name}`"),
            ));
        }
        self.param_decoded(name)
            .and_then(|value| value.parse().ok())
            .ok_or_else(|| {
                Rejection::new(
                    StatusCode::BAD_REQUEST,
                    format!("invalid path parameter `{name}`"),
                )
            })
    }

    fn query_as<T: FromStr>(&self, name: &str) -> Result<Option<T>, Rejection> {
        match self.query_param(name) {
            None => Ok(None),
            Some(value) => value.parse().map(Some).map_err(|_| {
                Rejection::new(
                    StatusCode::BAD_REQUEST,
                    format!("invalid query parameter `{name}`"),
                )
            }),
        }
    }
}

/// A response body serialized as JSON, with the JSON content type.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Json<T>(pub T);

impl<T: ToJson> IntoResponse for Json<T> {
    fn into_response(self) -> Response {
        // The connection gives the buffer back once it is sent.
        let mut out = kinetio_http_core::pool::take();
        out.reserve(kinetio_http_core::pool::MIN_CAPACITY);
        self.0.write_json(&mut out);
        Response::json(out)
    }
}
