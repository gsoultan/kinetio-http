//! JSON (RFC 8259) without dependencies.
//!
//! [`ToJson`] writes a value straight into a byte buffer and [`FromJson`]
//! reads one straight from input bytes through a pull [`Parser`], so typed
//! data never passes through an intermediate tree. [`Value`] is there for
//! JSON whose shape is not known in advance.
//!
//! The parser is strict: no trailing commas, comments, leading zeros,
//! unescaped control characters, lone surrogates or invalid UTF-8.
//! Nesting is limited to [`MAX_DEPTH`] so hostile input cannot overflow the
//! stack, and so is the memory that lists and maps take (see [`Parser`]).

#![forbid(unsafe_code)]

mod de;
mod impls;
mod ser;
mod value;

pub use de::{ArrayReader, Error, ErrorKind, ObjectReader, Parser, MAX_DEPTH};
pub use ser::{write_f64, write_str, ObjectWriter};
pub use value::{Number, Value};

/// A type that can be written as JSON.
pub trait ToJson {
    /// Append this value's JSON text to `out`.
    fn write_json(&self, out: &mut Vec<u8>);
}

/// A type that can be read from JSON.
pub trait FromJson: Sized {
    /// Read one value from `parser`.
    ///
    /// # Errors
    /// If the input is not valid JSON or does not fit this type.
    fn from_json(parser: &mut Parser<'_>) -> Result<Self, Error>;

    /// The value to use when an object has no such field. `None` (the
    /// default) makes the field required; `Option<T>` returns `Some(None)`.
    #[must_use]
    fn missing() -> Option<Self> {
        None
    }
}

/// Serialize `value` to JSON bytes.
#[must_use]
pub fn to_vec<T: ToJson + ?Sized>(value: &T) -> Vec<u8> {
    let mut out = Vec::with_capacity(128);
    value.write_json(&mut out);
    out
}

/// Serialize `value` to a JSON string.
#[must_use]
pub fn to_string<T: ToJson + ?Sized>(value: &T) -> String {
    // Writers only emit UTF-8: strings are copied from `str`s and everything
    // else is ASCII. The lossy conversion never has anything to replace.
    match String::from_utf8(to_vec(value)) {
        Ok(s) => s,
        Err(e) => String::from_utf8_lossy(e.as_bytes()).into_owned(),
    }
}

/// Parse a complete JSON document.
///
/// # Errors
/// If the input is not exactly one valid JSON value of type `T`.
pub fn from_slice<T: FromJson>(input: &[u8]) -> Result<T, Error> {
    let mut parser = Parser::new(input);
    let value = T::from_json(&mut parser)?;
    parser.finish()?;
    Ok(value)
}

/// Parse a complete JSON document from a string.
///
/// # Errors
/// If the input is not exactly one valid JSON value of type `T`.
pub fn from_str<T: FromJson>(input: &str) -> Result<T, Error> {
    from_slice(input.as_bytes())
}

/// Used by derived [`FromJson`] impls for a field absent from the input.
///
/// # Errors
/// If `T` has no default for a missing field.
pub fn missing_field<T: FromJson>(name: &'static str) -> Result<T, Error> {
    T::missing().ok_or(Error::new(ErrorKind::MissingField(name), 0))
}
