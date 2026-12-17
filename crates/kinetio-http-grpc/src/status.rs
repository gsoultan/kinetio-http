//! gRPC status codes and the status a call ends with.

use kinetio_http_core::HeaderList;

/// The gRPC status codes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
#[allow(missing_docs)]
pub enum Code {
    Ok = 0,
    Cancelled = 1,
    Unknown = 2,
    InvalidArgument = 3,
    DeadlineExceeded = 4,
    NotFound = 5,
    AlreadyExists = 6,
    PermissionDenied = 7,
    ResourceExhausted = 8,
    FailedPrecondition = 9,
    Aborted = 10,
    OutOfRange = 11,
    Unimplemented = 12,
    Internal = 13,
    Unavailable = 14,
    DataLoss = 15,
    Unauthenticated = 16,
}

impl Code {
    /// The code numbered `n`, if there is one.
    #[must_use]
    pub fn from_u8(n: u8) -> Option<Code> {
        const ALL: [Code; 17] = [
            Code::Ok,
            Code::Cancelled,
            Code::Unknown,
            Code::InvalidArgument,
            Code::DeadlineExceeded,
            Code::NotFound,
            Code::AlreadyExists,
            Code::PermissionDenied,
            Code::ResourceExhausted,
            Code::FailedPrecondition,
            Code::Aborted,
            Code::OutOfRange,
            Code::Unimplemented,
            Code::Internal,
            Code::Unavailable,
            Code::DataLoss,
            Code::Unauthenticated,
        ];
        ALL.get(usize::from(n)).copied()
    }
}

/// How a call ended: a code and a message for the caller.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Status {
    code: Code,
    message: String,
}

macro_rules! constructors {
    ($($(#[$doc:meta])* $name:ident => $code:ident,)*) => {
        $(
            $(#[$doc])*
            #[must_use]
            pub fn $name(message: impl Into<String>) -> Status {
                Status::new(Code::$code, message)
            }
        )*
    };
}

impl Status {
    /// A status with `code` and `message`.
    #[must_use]
    pub fn new(code: Code, message: impl Into<String>) -> Status {
        Status {
            code,
            message: message.into(),
        }
    }

    /// Success.
    #[must_use]
    pub fn ok() -> Status {
        Status::new(Code::Ok, "")
    }

    constructors! {
        /// The caller cancelled the call.
        cancelled => Cancelled,
        /// The request is wrong whatever the state of the system.
        invalid_argument => InvalidArgument,
        /// The deadline passed before the call finished.
        deadline_exceeded => DeadlineExceeded,
        /// Something the request named does not exist.
        not_found => NotFound,
        /// Something the request would create already exists.
        already_exists => AlreadyExists,
        /// The caller may not do this.
        permission_denied => PermissionDenied,
        /// A quota or size limit was hit.
        resource_exhausted => ResourceExhausted,
        /// The system is not in the state the request needs.
        failed_precondition => FailedPrecondition,
        /// The method is not implemented.
        unimplemented => Unimplemented,
        /// A bug or broken invariant on the server.
        internal => Internal,
        /// The service cannot serve right now; retrying may help.
        unavailable => Unavailable,
        /// The caller has not proved who it is.
        unauthenticated => Unauthenticated,
    }

    /// The status code.
    #[must_use]
    pub fn code(&self) -> Code {
        self.code
    }

    /// The message.
    #[must_use]
    pub fn message(&self) -> &str {
        &self.message
    }

    /// The status in `grpc-status` and `grpc-message`, if there is one.
    /// An unknown code reads as [`Code::Unknown`].
    #[must_use]
    pub fn from_headers(headers: &HeaderList) -> Option<Status> {
        let code = headers.get("grpc-status")?;
        let code = code
            .parse::<u8>()
            .ok()
            .and_then(Code::from_u8)
            .unwrap_or(Code::Unknown);
        let message = headers
            .get("grpc-message")
            .map(percent_decode)
            .unwrap_or_default();
        Some(Status::new(code, message))
    }

    /// Append `grpc-status` and, if there is a message, `grpc-message`.
    pub(crate) fn write(&self, headers: &mut HeaderList) {
        const DIGITS: [&str; 17] = [
            "0", "1", "2", "3", "4", "5", "6", "7", "8", "9", "10", "11", "12", "13", "14", "15",
            "16",
        ];
        let code = self.code as u8;
        let digits: std::borrow::Cow<'static, str> = match DIGITS.get(usize::from(code)) {
            Some(&digits) => digits.into(),
            None => code.to_string().into(),
        };
        // Neither insert can fail: digits and percent-encoded text are
        // valid header values.
        let _ = headers.insert("grpc-status", digits);
        if !self.message.is_empty() {
            let _ = headers.insert("grpc-message", percent_encode(&self.message));
        }
    }
}

impl std::fmt::Display for Status {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:?}: {}", self.code, self.message)
    }
}

impl std::error::Error for Status {}

/// `grpc-message` carries UTF-8 as percent-encoded ASCII.
fn percent_encode(message: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(message.len());
    for byte in message.bytes() {
        if (0x20..=0x7e).contains(&byte) && byte != b'%' {
            out.push(char::from(byte));
        } else {
            out.push('%');
            for nibble in [byte >> 4, byte & 0x0f] {
                out.push(char::from(
                    HEX.get(usize::from(nibble)).copied().unwrap_or(b'0'),
                ));
            }
        }
    }
    out
}

/// Undo [`percent_encode`]. Malformed escapes are kept as they are, and
/// bytes that are not UTF-8 are replaced, as the gRPC spec asks.
fn percent_decode(value: &str) -> String {
    let bytes = value.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while let Some(&byte) = bytes.get(i) {
        let hex = bytes
            .get(i + 1..i + 3)
            .and_then(|h| std::str::from_utf8(h).ok())
            .and_then(|h| u8::from_str_radix(h, 16).ok());
        match (byte, hex) {
            (b'%', Some(decoded)) => {
                out.push(decoded);
                i += 3;
            }
            _ => {
                out.push(byte);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Write a `grpc-timeout` value for `limit`, in the coarsest unit that
/// keeps it within eight digits.
pub(crate) fn format_timeout(limit: std::time::Duration) -> String {
    let nanos = limit.as_nanos();
    for (unit, per) in [
        ("n", 1),
        ("u", 1_000),
        ("m", 1_000_000),
        ("S", 1_000_000_000),
    ] {
        let n = nanos.div_ceil(per);
        if n < 100_000_000 {
            return format!("{n}{unit}");
        }
    }
    format!("{}M", nanos.div_ceil(60_000_000_000).min(99_999_999))
}

/// Parse a `grpc-timeout` value: up to eight digits and a unit.
pub(crate) fn parse_timeout(value: &str) -> Option<std::time::Duration> {
    use std::time::Duration;
    let (digits, unit) = value.split_at_checked(value.len().checked_sub(1)?)?;
    if digits.is_empty() || digits.len() > 8 || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let n: u64 = digits.parse().ok()?;
    Some(match unit {
        "H" => Duration::from_secs(n * 3600),
        "M" => Duration::from_secs(n * 60),
        "S" => Duration::from_secs(n),
        "m" => Duration::from_millis(n),
        "u" => Duration::from_micros(n),
        "n" => Duration::from_nanos(n),
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn trailers() {
        let mut headers = HeaderList::new();
        Status::ok().write(&mut headers);
        assert_eq!(headers.get("grpc-status"), Some("0"));
        assert_eq!(headers.get("grpc-message"), None);

        let mut headers = HeaderList::new();
        Status::unauthenticated("no t\u{f6}ken: 100%\n").write(&mut headers);
        assert_eq!(headers.get("grpc-status"), Some("16"));
        assert_eq!(
            headers.get("grpc-message"),
            Some("no t%C3%B6ken: 100%25%0A")
        );
    }

    #[test]
    fn status_round_trip() {
        let mut headers = HeaderList::new();
        Status::not_found("no t\u{f6}ken: 100%\n").write(&mut headers);
        assert_eq!(
            Status::from_headers(&headers),
            Some(Status::not_found("no t\u{f6}ken: 100%\n"))
        );
        let mut headers = HeaderList::new();
        headers.insert("grpc-status", "99").unwrap();
        headers.insert("grpc-message", "50%%zz%41").unwrap();
        let status = Status::from_headers(&headers).unwrap();
        assert_eq!(
            (status.code(), status.message()),
            (Code::Unknown, "50%%zzA")
        );
        assert_eq!(Status::from_headers(&HeaderList::new()), None);
        assert_eq!(Code::from_u8(16), Some(Code::Unauthenticated));
        assert_eq!(Code::from_u8(17), None);
    }

    #[test]
    fn timeouts_written() {
        for (limit, text) in [
            (Duration::from_millis(250), "250000u"),
            (Duration::from_secs(30), "30000000u"),
            (Duration::from_nanos(7), "7n"),
            (Duration::from_secs(86_400), "86400000m"),
            (Duration::from_secs(1 << 40), "99999999M"),
        ] {
            assert_eq!(format_timeout(limit), text);
            assert!(parse_timeout(text)
                .is_some_and(|d| d >= limit.min(Duration::from_secs(99_999_999 * 60))));
        }
    }

    #[test]
    fn timeouts() {
        assert_eq!(parse_timeout("1H"), Some(Duration::from_secs(3600)));
        assert_eq!(parse_timeout("2M"), Some(Duration::from_secs(120)));
        assert_eq!(parse_timeout("30S"), Some(Duration::from_secs(30)));
        assert_eq!(parse_timeout("250m"), Some(Duration::from_millis(250)));
        assert_eq!(parse_timeout("7u"), Some(Duration::from_micros(7)));
        assert_eq!(
            parse_timeout("99999999n"),
            Some(Duration::from_nanos(99_999_999))
        );
        for bad in [
            "",
            "S",
            "1",
            "1s",
            "-1S",
            "123456789S",
            "1.5S",
            "1 S",
            "\u{e9}",
        ] {
            assert_eq!(parse_timeout(bad), None, "{bad:?}");
        }
    }
}
