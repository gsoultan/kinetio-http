//! gRPC status codes and the status a call ends with.

use tachyon_core::HeaderList;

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

    /// Append `grpc-status` and, if there is a message, `grpc-message`.
    pub(crate) fn write(&self, headers: &mut HeaderList) {
        let code = self.code as u8;
        let digits = if code >= 10 {
            format!("{code}")
        } else {
            char::from(b'0' + code).to_string()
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
