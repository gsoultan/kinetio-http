//! The parts of the Connect protocol (connectrpc.com) that are not gRPC:
//! error codes by name, their HTTP statuses, error JSON and timeouts.

use std::time::Duration;

use kinetio_http_core::StatusCode;
use kinetio_http_protobuf::json::write_str;

use crate::{Code, Status};

/// The name Connect gives `code`.
pub(crate) fn code_name(code: Code) -> &'static str {
    match code {
        Code::Ok => "ok",
        Code::Cancelled => "canceled",
        Code::Unknown => "unknown",
        Code::InvalidArgument => "invalid_argument",
        Code::DeadlineExceeded => "deadline_exceeded",
        Code::NotFound => "not_found",
        Code::AlreadyExists => "already_exists",
        Code::PermissionDenied => "permission_denied",
        Code::ResourceExhausted => "resource_exhausted",
        Code::FailedPrecondition => "failed_precondition",
        Code::Aborted => "aborted",
        Code::OutOfRange => "out_of_range",
        Code::Unimplemented => "unimplemented",
        Code::Internal => "internal",
        Code::Unavailable => "unavailable",
        Code::DataLoss => "data_loss",
        Code::Unauthenticated => "unauthenticated",
    }
}

/// The HTTP status of a unary Connect response that ends with `code`.
pub(crate) fn http_status(code: Code) -> StatusCode {
    let status = match code {
        Code::Ok => 200,
        Code::Cancelled => 499,
        Code::Unknown | Code::Internal | Code::DataLoss => 500,
        Code::InvalidArgument | Code::FailedPrecondition | Code::OutOfRange => 400,
        Code::DeadlineExceeded => 504,
        Code::NotFound => 404,
        Code::AlreadyExists | Code::Aborted => 409,
        Code::PermissionDenied => 403,
        Code::ResourceExhausted => 429,
        Code::Unimplemented => 501,
        Code::Unavailable => 503,
        Code::Unauthenticated => 401,
    };
    StatusCode::from_u16(status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR)
}

/// Append the error object: `{"code":"not_found","message":"..."}`.
pub(crate) fn error_json(status: &Status, out: &mut Vec<u8>) {
    out.extend_from_slice(b"{\"code\":\"");
    out.extend_from_slice(code_name(status.code()).as_bytes());
    out.push(b'"');
    if !status.message().is_empty() {
        out.extend_from_slice(b",\"message\":");
        write_str(out, status.message());
    }
    out.push(b'}');
}

/// Append the JSON of a stream's last envelope: `{}` on success,
/// otherwise `{"error":{...}}`.
pub(crate) fn end_stream_json(status: &Status, out: &mut Vec<u8>) {
    if status.code() == Code::Ok {
        out.extend_from_slice(b"{}");
    } else {
        out.extend_from_slice(b"{\"error\":");
        error_json(status, out);
        out.push(b'}');
    }
}

/// Parse `connect-timeout-ms`: at most ten digits of milliseconds.
pub(crate) fn parse_timeout(value: &str) -> Option<Duration> {
    if value.is_empty() || value.len() > 10 || !value.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    value.parse().ok().map(Duration::from_millis)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn errors() {
        let mut out = Vec::new();
        error_json(&Status::not_found("no \"such\" user"), &mut out);
        assert_eq!(out, br#"{"code":"not_found","message":"no \"such\" user"}"#);
        out.clear();
        end_stream_json(&Status::ok(), &mut out);
        assert_eq!(out, b"{}");
        out.clear();
        end_stream_json(&Status::new(Code::Cancelled, ""), &mut out);
        assert_eq!(out, br#"{"error":{"code":"canceled"}}"#);
        assert_eq!(http_status(Code::Unauthenticated).as_u16(), 401);
        assert_eq!(http_status(Code::Cancelled).as_u16(), 499);
        assert_eq!(parse_timeout("1500"), Some(Duration::from_millis(1500)));
        assert_eq!(parse_timeout(""), None);
        assert_eq!(parse_timeout("12345678901"), None);
        assert_eq!(parse_timeout("-1"), None);
    }
}
