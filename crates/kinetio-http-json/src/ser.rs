use std::io::Write;

use crate::ToJson;

const HEX: &[u8; 16] = b"0123456789abcdef";

/// Whether a byte can't stand as it is in a JSON string: a quote, a
/// backslash or a control character. Text outside ASCII is written as it is.
///
/// Every comparison is made, with no branch between them, so that
/// [`plain_prefix`] can check a block of bytes with vector instructions.
#[inline(always)]
fn needs_escape(b: u8) -> bool {
    (b < 0x20) | (b == b'"') | (b == b'\\') | (b == 0x7f)
}

/// How many bytes at the start of `bytes` can be copied as they are. Nearly
/// all text needs no escape at all, so it is checked a block at a time.
#[inline]
fn plain_prefix(bytes: &[u8]) -> usize {
    const BLOCK: usize = 32;
    let mut at = 0;
    for block in bytes.chunks_exact(BLOCK) {
        // Known at compile time to be this long, so it fits in registers.
        let Ok(block) = <&[u8; BLOCK]>::try_from(block) else {
            break;
        };
        let mut any = 0u8;
        for &b in block {
            any |= u8::from(needs_escape(b));
        }
        if any != 0 {
            break;
        }
        at += BLOCK;
    }
    let rest = bytes.get(at..).unwrap_or(&[]);
    at + rest
        .iter()
        .position(|&b| needs_escape(b))
        .unwrap_or(rest.len())
}

/// Append `s` as a JSON string, with quotes and escapes.
pub fn write_str(out: &mut Vec<u8>, s: &str) {
    let mut bytes = s.as_bytes();
    out.reserve(bytes.len() + 2);
    out.push(b'"');
    loop {
        let (plain, rest) = bytes.split_at(plain_prefix(bytes));
        out.extend_from_slice(plain);
        let Some((&b, rest)) = rest.split_first() else {
            break;
        };
        match b {
            b'"' => out.extend_from_slice(b"\\\""),
            b'\\' => out.extend_from_slice(b"\\\\"),
            b'\n' => out.extend_from_slice(b"\\n"),
            b'\r' => out.extend_from_slice(b"\\r"),
            b'\t' => out.extend_from_slice(b"\\t"),
            _ => {
                let hi = HEX.get(usize::from(b >> 4)).copied().unwrap_or(b'0');
                let lo = HEX.get(usize::from(b & 0x0f)).copied().unwrap_or(b'0');
                out.extend_from_slice(&[b'\\', b'u', b'0', b'0', hi, lo]);
            }
        }
        bytes = rest;
    }
    out.push(b'"');
}

/// Append a float. JSON has no NaN or infinity; those become `null`.
pub fn write_f64(out: &mut Vec<u8>, value: f64) {
    if value.is_finite() {
        // Writing to a Vec cannot fail.
        let _ = write!(out, "{value}");
    } else {
        out.extend_from_slice(b"null");
    }
}

pub(crate) fn write_display(out: &mut Vec<u8>, value: impl std::fmt::Display) {
    // Writing to a Vec cannot fail.
    let _ = write!(out, "{value}");
}

/// Writes the members of one JSON object. Used by derived [`ToJson`] impls.
///
/// ```
/// use kinetio_http_json::ObjectWriter;
///
/// let mut out = Vec::new();
/// let mut object = ObjectWriter::new(&mut out);
/// object.field("id", &7u32);
/// object.field("name", "ada");
/// object.end();
/// assert_eq!(out, br#"{"id":7,"name":"ada"}"#);
/// ```
#[derive(Debug)]
pub struct ObjectWriter<'a> {
    out: &'a mut Vec<u8>,
    first: bool,
}

impl<'a> ObjectWriter<'a> {
    /// Open an object in `out`.
    pub fn new(out: &'a mut Vec<u8>) -> ObjectWriter<'a> {
        out.push(b'{');
        ObjectWriter { out, first: true }
    }

    /// Write one member.
    pub fn field<T: ToJson + ?Sized>(&mut self, name: &str, value: &T) {
        if !self.first {
            self.out.push(b',');
        }
        self.first = false;
        write_str(self.out, name);
        self.out.push(b':');
        value.write_json(self.out);
    }

    /// Close the object.
    pub fn end(self) {
        self.out.push(b'}');
    }
}
