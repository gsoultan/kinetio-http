//! Protobuf's canonical JSON mapping ("proto3 JSON"), as protoc's
//! `protojson`, connect-go and connect-es speak it.
//!
//! Messages are objects keyed by each field's JSON name (lowerCamelCase
//! unless the `.proto` file sets `json_name`); the original field name is
//! accepted on input too. Fields holding their default value are left out.
//! 64-bit integers are strings, `bytes` are base64, enums are their value
//! names, and floats that JSON cannot hold are `"NaN"`, `"Infinity"` and
//! `"-Infinity"`. Readers accept every form the mapping allows: integers
//! as numbers or strings, enums as names or numbers, `null` for "not set",
//! base64 with or without padding and in either alphabet. Unknown fields
//! and unknown enum names are skipped, as connect-go does.
//!
//! The well-known types have their own forms ([`wkt`]): `Timestamp` is an
//! RFC 3339 string, `Duration` a string such as `"1.5s"`, the wrappers are
//! their bare value, `FieldMask` a comma-separated string, and `Struct`,
//! `Value` and `ListValue` are plain JSON. An `Any` is the message it holds
//! plus an `@type` member, for types made known with [`register`] (see
//! [`any`]).
//!
//! Writing appends to a caller's buffer and reading borrows from the input,
//! so a reused buffer means no allocation beyond the message's own
//! strings, vectors and maps.

use std::collections::{BTreeMap, HashMap};
use std::hash::{BuildHasher, Hash};

pub use kinetio_http_json::{write_str, Error, ErrorKind, Parser};

use crate::Message;

pub mod any;
pub mod wkt;

pub use any::register;

/// A value that can stand in a message field: a scalar, an enum or a
/// message. Implemented for the scalar types here, for messages through
/// [`Message`], and for enums by `#[derive(Enumeration)]`.
pub trait JsonValue: Sized + Default {
    /// Whether JSON `null` is a value of this type rather than "not set".
    /// Only `google.protobuf.Value` and `NullValue` say yes.
    const NULLABLE: bool = false;

    /// Append the value's JSON.
    fn put_json(&self, out: &mut Vec<u8>);

    /// Read one value.
    ///
    /// # Errors
    /// If the next JSON value is not one of this type.
    fn get_json(parser: &mut Parser<'_>) -> Result<Self, Error>;

    /// Read one value into an existing one: scalars are replaced, messages
    /// merged.
    ///
    /// # Errors
    /// As for [`JsonValue::get_json`].
    fn merge_json_value(&mut self, parser: &mut Parser<'_>) -> Result<(), Error> {
        *self = Self::get_json(parser)?;
        Ok(())
    }

    /// Whether the value is its type's default, which proto3 JSON leaves
    /// out for fields without explicit presence.
    fn is_json_default(&self) -> bool;
}

/// A type that can be a map key: written as a JSON string whatever its
/// type, as the mapping requires.
pub trait JsonKey: Sized {
    /// Append the key, quoted.
    fn put_key(&self, out: &mut Vec<u8>);

    /// The key a JSON member name stands for.
    fn get_key(text: &str) -> Option<Self>;
}

fn invalid(parser: &Parser<'_>, what: &'static str) -> Error {
    parser.error(ErrorKind::WrongType(what))
}

/// An integer written as `text`: plain digits, or any number whose value is
/// a whole number (`1e2`, `5.0`), as protojson accepts.
fn integer(text: &str) -> Option<i128> {
    let digits = text.strip_prefix('-').unwrap_or(text);
    if !digits.is_empty() && digits.len() <= 30 && digits.bytes().all(|b| b.is_ascii_digit()) {
        return text.parse::<i128>().ok();
    }
    let value = text.parse::<f64>().ok()?;
    // Past 2^64 a float cannot be a field's integer anyway.
    (value.is_finite() && value.fract() == 0.0 && value.abs() <= 1.9e19).then_some(value as i128)
}

/// An integer field: a JSON number or a string holding one.
fn read_integer(parser: &mut Parser<'_>, what: &'static str) -> Result<i128, Error> {
    let at = parser.error(ErrorKind::NumberOutOfRange);
    let value = if parser.peek()? == b'"' {
        let text = parser.parse_str()?;
        integer(&text)
    } else {
        integer(
            parser
                .parse_number_text()
                .map_err(|_| invalid(parser, what))?,
        )
    };
    value.ok_or(at)
}

/// Append the decimal digits of `value`, without the formatting machinery.
fn put_u64(out: &mut Vec<u8>, mut value: u64) {
    let mut digits = [0u8; 20];
    let mut at = digits.len();
    loop {
        at -= 1;
        if let Some(slot) = digits.get_mut(at) {
            *slot = b'0' + (value % 10) as u8;
        }
        value /= 10;
        if value == 0 || at == 0 {
            break;
        }
    }
    out.extend_from_slice(digits.get(at..).unwrap_or(&[]));
}

/// Append a signed integer in decimal.
fn put_i64(out: &mut Vec<u8>, value: i64) {
    if value < 0 {
        out.push(b'-');
    }
    put_u64(out, value.unsigned_abs());
}

/// Integers written by [`put_u64`] and [`put_i64`].
trait Decimal: Copy {
    fn put_decimal(self, out: &mut Vec<u8>);
}

impl Decimal for i32 {
    fn put_decimal(self, out: &mut Vec<u8>) {
        put_i64(out, i64::from(self));
    }
}

impl Decimal for u32 {
    fn put_decimal(self, out: &mut Vec<u8>) {
        put_u64(out, u64::from(self));
    }
}

impl Decimal for i64 {
    fn put_decimal(self, out: &mut Vec<u8>) {
        put_i64(out, self);
    }
}

impl Decimal for u64 {
    fn put_decimal(self, out: &mut Vec<u8>) {
        put_u64(out, self);
    }
}

fn put_display(out: &mut Vec<u8>, value: impl std::fmt::Display) {
    use std::io::Write;
    // Writing to a Vec cannot fail.
    let _ = write!(out, "{value}");
}

macro_rules! small_int {
    ($($ty:ty),*) => {$(
        impl JsonValue for $ty {
            fn put_json(&self, out: &mut Vec<u8>) {
                self.put_decimal(out);
            }

            fn get_json(parser: &mut Parser<'_>) -> Result<$ty, Error> {
                let at = parser.error(ErrorKind::NumberOutOfRange);
                let value = read_integer(parser, "an integer")?;
                <$ty>::try_from(value).map_err(|_| at)
            }

            fn is_json_default(&self) -> bool {
                *self == 0
            }
        }

        impl JsonKey for $ty {
            fn put_key(&self, out: &mut Vec<u8>) {
                out.push(b'"');
                self.put_decimal(out);
                out.push(b'"');
            }

            fn get_key(text: &str) -> Option<$ty> {
                integer(text).and_then(|v| <$ty>::try_from(v).ok())
            }
        }
    )*};
}

macro_rules! large_int {
    ($($ty:ty),*) => {$(
        /// 64-bit integers are strings, since JavaScript numbers cannot
        /// hold all of them.
        impl JsonValue for $ty {
            fn put_json(&self, out: &mut Vec<u8>) {
                out.push(b'"');
                self.put_decimal(out);
                out.push(b'"');
            }

            fn get_json(parser: &mut Parser<'_>) -> Result<$ty, Error> {
                let at = parser.error(ErrorKind::NumberOutOfRange);
                let value = read_integer(parser, "an integer")?;
                <$ty>::try_from(value).map_err(|_| at)
            }

            fn is_json_default(&self) -> bool {
                *self == 0
            }
        }

        impl JsonKey for $ty {
            fn put_key(&self, out: &mut Vec<u8>) {
                self.put_json(out);
            }

            fn get_key(text: &str) -> Option<$ty> {
                integer(text).and_then(|v| <$ty>::try_from(v).ok())
            }
        }
    )*};
}

small_int!(i32, u32);
large_int!(i64, u64);

/// Write a finite float the way JavaScript would read it back exactly:
/// the shortest digits that round-trip, with an exponent only for very
/// large or small magnitudes.
fn put_float(out: &mut Vec<u8>, value: f64, shortest: impl std::fmt::Display + std::fmt::LowerExp) {
    if value.is_nan() {
        out.extend_from_slice(b"\"NaN\"");
    } else if value == f64::INFINITY {
        out.extend_from_slice(b"\"Infinity\"");
    } else if value == f64::NEG_INFINITY {
        out.extend_from_slice(b"\"-Infinity\"");
    } else if value != 0.0 && !(1e-6..1e21).contains(&value.abs()) {
        use std::io::Write;
        let _ = write!(out, "{shortest:e}");
    } else {
        put_display(out, shortest);
    }
}

fn read_float(parser: &mut Parser<'_>) -> Result<f64, Error> {
    let at = parser.error(ErrorKind::InvalidNumber);
    if parser.peek()? == b'"' {
        let text = parser.parse_str()?;
        return match &*text {
            "NaN" => Ok(f64::NAN),
            "Infinity" => Ok(f64::INFINITY),
            "-Infinity" => Ok(f64::NEG_INFINITY),
            // A number in a string must still be JSON number syntax.
            other => Parser::new(other.as_bytes())
                .parse_f64()
                .ok()
                .filter(|_| !other.starts_with(' '))
                .ok_or(at),
        };
    }
    parser.parse_f64()
}

impl JsonValue for f64 {
    fn put_json(&self, out: &mut Vec<u8>) {
        put_float(out, *self, *self);
    }

    fn get_json(parser: &mut Parser<'_>) -> Result<f64, Error> {
        read_float(parser)
    }

    fn is_json_default(&self) -> bool {
        self.to_bits() == 0
    }
}

impl JsonValue for f32 {
    fn put_json(&self, out: &mut Vec<u8>) {
        put_float(out, f64::from(*self), *self);
    }

    fn get_json(parser: &mut Parser<'_>) -> Result<f32, Error> {
        let at = parser.error(ErrorKind::NumberOutOfRange);
        let value = read_float(parser)?;
        if value.is_finite() && value.abs() > f64::from(f32::MAX) {
            return Err(at);
        }
        Ok(value as f32)
    }

    fn is_json_default(&self) -> bool {
        self.to_bits() == 0
    }
}

impl JsonValue for bool {
    fn put_json(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(if *self { b"true" } else { b"false" });
    }

    fn get_json(parser: &mut Parser<'_>) -> Result<bool, Error> {
        parser.parse_bool()
    }

    fn is_json_default(&self) -> bool {
        !*self
    }
}

impl JsonKey for bool {
    fn put_key(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(if *self { b"\"true\"" } else { b"\"false\"" });
    }

    fn get_key(text: &str) -> Option<bool> {
        match text {
            "true" => Some(true),
            "false" => Some(false),
            _ => None,
        }
    }
}

impl JsonValue for String {
    fn put_json(&self, out: &mut Vec<u8>) {
        write_str(out, self);
    }

    fn get_json(parser: &mut Parser<'_>) -> Result<String, Error> {
        parser.parse_str().map(std::borrow::Cow::into_owned)
    }

    fn merge_json_value(&mut self, parser: &mut Parser<'_>) -> Result<(), Error> {
        // Reuse the string's buffer.
        let text = parser.parse_str()?;
        self.clear();
        self.push_str(&text);
        Ok(())
    }

    fn is_json_default(&self) -> bool {
        self.is_empty()
    }
}

impl JsonKey for String {
    fn put_key(&self, out: &mut Vec<u8>) {
        write_str(out, self);
    }

    fn get_key(text: &str) -> Option<String> {
        Some(text.to_owned())
    }
}

const BASE64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Append `bytes` as padded standard base64, in quotes.
pub fn put_base64(out: &mut Vec<u8>, bytes: &[u8]) {
    let symbol = |n: u32| BASE64.get((n & 63) as usize).copied().unwrap_or(b'=');
    out.reserve(bytes.len().div_ceil(3) * 4 + 2);
    out.push(b'"');
    for chunk in bytes.chunks(3) {
        let [a, b, c] = [0, 1, 2].map(|i| chunk.get(i).copied().map_or(0, u32::from));
        let n = a << 16 | b << 8 | c;
        out.push(symbol(n >> 18));
        out.push(symbol(n >> 12));
        out.push(if chunk.len() > 1 {
            symbol(n >> 6)
        } else {
            b'='
        });
        out.push(if chunk.len() > 2 { symbol(n) } else { b'=' });
    }
    out.push(b'"');
}

fn base64_value(symbol: u8) -> Option<u32> {
    Some(u32::from(match symbol {
        b'A'..=b'Z' => symbol - b'A',
        b'a'..=b'z' => symbol - b'a' + 26,
        b'0'..=b'9' => symbol - b'0' + 52,
        b'+' | b'-' => 62,
        b'/' | b'_' => 63,
        _ => return None,
    }))
}

/// Decode base64 in either alphabet, padded or not, appending to `out`.
/// Returns false, having appended part of it, if `text` is not base64.
#[must_use]
pub fn decode_base64(text: &[u8], out: &mut Vec<u8>) -> bool {
    decode_base64_inner(text, out).is_some()
}

fn decode_base64_inner(text: &[u8], out: &mut Vec<u8>) -> Option<()> {
    let text = text
        .strip_suffix(b"==")
        .or_else(|| text.strip_suffix(b"="))
        .unwrap_or(text);
    if text.len() % 4 == 1 {
        return None;
    }
    out.reserve(text.len() / 4 * 3 + 2);
    let mut n = 0u32;
    let mut bits = 0u32;
    for &symbol in text {
        n = n << 6 | base64_value(symbol)?;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((n >> bits) as u8);
        }
    }
    Some(())
}

impl JsonValue for Vec<u8> {
    fn put_json(&self, out: &mut Vec<u8>) {
        put_base64(out, self);
    }

    fn get_json(parser: &mut Parser<'_>) -> Result<Vec<u8>, Error> {
        let mut bytes = Vec::new();
        bytes.merge_json_value(parser)?;
        Ok(bytes)
    }

    fn merge_json_value(&mut self, parser: &mut Parser<'_>) -> Result<(), Error> {
        let at = parser.error(ErrorKind::WrongType("base64"));
        let text = parser.parse_str()?;
        self.clear();
        if decode_base64(text.as_bytes(), self) {
            Ok(())
        } else {
            Err(at)
        }
    }

    fn is_json_default(&self) -> bool {
        self.is_empty()
    }
}

/// Messages, through their [`Message`] implementation.
impl<M: Message> JsonValue for M {
    const NULLABLE: bool = M::JSON_NULLABLE;

    fn put_json(&self, out: &mut Vec<u8>) {
        self.encode_json(out);
    }

    fn get_json(parser: &mut Parser<'_>) -> Result<M, Error> {
        let mut message = M::default();
        message.merge_json(parser)?;
        Ok(message)
    }

    fn merge_json_value(&mut self, parser: &mut Parser<'_>) -> Result<(), Error> {
        self.merge_json(parser)
    }

    /// A message field is written whenever it is set.
    fn is_json_default(&self) -> bool {
        false
    }
}

/// Writes the members of a message's JSON object. Used by derived code.
#[derive(Debug)]
pub struct ObjectOut<'a> {
    out: &'a mut Vec<u8>,
    first: bool,
}

impl<'a> ObjectOut<'a> {
    /// Open an object in `out`.
    pub fn new(out: &'a mut Vec<u8>) -> ObjectOut<'a> {
        out.push(b'{');
        ObjectOut { out, first: true }
    }

    /// Start the member `name`; write its value into the buffer returned.
    pub fn key(&mut self, name: &str) -> &mut Vec<u8> {
        if !self.first {
            self.out.push(b',');
        }
        self.first = false;
        write_str(self.out, name);
        self.out.push(b':');
        self.out
    }

    /// Close the object.
    pub fn end(self) {
        self.out.push(b'}');
    }
}

/// Write a field without presence: left out when it holds the default.
pub fn put_single<T: JsonValue>(object: &mut ObjectOut<'_>, name: &str, value: &T) {
    if !value.is_json_default() {
        value.put_json(object.key(name));
    }
}

/// Write a field with presence: written whenever it is set.
pub fn put_optional<T: JsonValue>(object: &mut ObjectOut<'_>, name: &str, value: &Option<T>) {
    if let Some(value) = value {
        value.put_json(object.key(name));
    }
}

/// Write a value whatever it is: the form `oneof` members take.
pub fn put_always<T: JsonValue>(object: &mut ObjectOut<'_>, name: &str, value: &T) {
    value.put_json(object.key(name));
}

/// Append `values` as a JSON array.
pub fn put_array<T: JsonValue>(out: &mut Vec<u8>, values: &[T]) {
    out.push(b'[');
    for (i, value) in values.iter().enumerate() {
        if i > 0 {
            out.push(b',');
        }
        value.put_json(out);
    }
    out.push(b']');
}

/// Write a repeated field: left out when empty.
pub fn put_repeated<T: JsonValue>(object: &mut ObjectOut<'_>, name: &str, values: &[T]) {
    if !values.is_empty() {
        put_array(object.key(name), values);
    }
}

/// Append map entries as a JSON object.
pub fn put_entries<'a, K, V>(out: &mut Vec<u8>, entries: impl Iterator<Item = (&'a K, &'a V)>)
where
    K: JsonKey + 'a,
    V: JsonValue + 'a,
{
    out.push(b'{');
    for (i, (key, value)) in entries.enumerate() {
        if i > 0 {
            out.push(b',');
        }
        key.put_key(out);
        out.push(b':');
        value.put_json(out);
    }
    out.push(b'}');
}

/// Write a map field: left out when empty.
pub fn put_map<'a, K, V>(
    object: &mut ObjectOut<'_>,
    name: &str,
    len: usize,
    entries: impl Iterator<Item = (&'a K, &'a V)>,
) where
    K: JsonKey + 'a,
    V: JsonValue + 'a,
{
    if len > 0 {
        put_entries(object.key(name), entries);
    }
}

/// Read a field without presence. `null` resets it to the default.
///
/// # Errors
/// If the value does not fit the field.
pub fn merge_single<T: JsonValue>(slot: &mut T, parser: &mut Parser<'_>) -> Result<(), Error> {
    if !T::NULLABLE && parser.parse_null()? {
        *slot = T::default();
        return Ok(());
    }
    slot.merge_json_value(parser)
}

/// Read a field with presence. `null` unsets it.
///
/// # Errors
/// If the value does not fit the field.
pub fn merge_optional<T: JsonValue>(
    slot: &mut Option<T>,
    parser: &mut Parser<'_>,
) -> Result<(), Error> {
    if !T::NULLABLE && parser.parse_null()? {
        *slot = None;
        return Ok(());
    }
    match slot {
        Some(value) => value.merge_json_value(parser),
        None => {
            *slot = Some(T::get_json(parser)?);
            Ok(())
        }
    }
}

/// Read one value of a `oneof` member or a list.
///
/// # Errors
/// If the value does not fit.
pub fn get<T: JsonValue>(parser: &mut Parser<'_>) -> Result<T, Error> {
    T::get_json(parser)
}

/// Read the value of a `oneof` member: `None` for `null`, which leaves the
/// oneof as it was (unless `null` is a value of the type).
///
/// # Errors
/// If the value does not fit.
pub fn get_member<T: JsonValue>(parser: &mut Parser<'_>) -> Result<Option<T>, Error> {
    if !T::NULLABLE && parser.parse_null()? {
        return Ok(None);
    }
    T::get_json(parser).map(Some)
}

/// Read an array into `values`, replacing what was there.
///
/// # Errors
/// If the value is not an array of the element type.
pub fn read_array<T: JsonValue>(values: &mut Vec<T>, parser: &mut Parser<'_>) -> Result<(), Error> {
    values.clear();
    let mut array = parser.array()?;
    while array.next(parser)? {
        parser.claim::<T>()?;
        values.push(T::get_json(parser)?);
    }
    Ok(())
}

/// Read a repeated field. `null` empties it.
///
/// # Errors
/// If the value is not an array of the element type.
pub fn merge_repeated<T: JsonValue>(
    values: &mut Vec<T>,
    parser: &mut Parser<'_>,
) -> Result<(), Error> {
    if parser.parse_null()? {
        values.clear();
        return Ok(());
    }
    read_array(values, parser)
}

/// A map type a map field can be: `HashMap` or `BTreeMap`.
pub trait JsonMap<K, V> {
    /// Remove every entry.
    fn clear_entries(&mut self);
    /// Add or replace an entry.
    fn insert_entry(&mut self, key: K, value: V);
}

impl<K: Eq + Hash, V, S: BuildHasher> JsonMap<K, V> for HashMap<K, V, S> {
    fn clear_entries(&mut self) {
        self.clear();
    }

    fn insert_entry(&mut self, key: K, value: V) {
        self.insert(key, value);
    }
}

impl<K: Ord, V> JsonMap<K, V> for BTreeMap<K, V> {
    fn clear_entries(&mut self) {
        self.clear();
    }

    fn insert_entry(&mut self, key: K, value: V) {
        self.insert(key, value);
    }
}

/// Read a JSON object into a map, replacing what was there.
///
/// # Errors
/// If the value is not an object, or a key or value does not fit.
pub fn read_entries<K, V, M>(map: &mut M, parser: &mut Parser<'_>) -> Result<(), Error>
where
    K: JsonKey,
    V: JsonValue,
    M: JsonMap<K, V>,
{
    map.clear_entries();
    let mut object = parser.object()?;
    while let Some(name) = object.next_key(parser)? {
        parser.claim::<(K, V)>()?;
        let key = K::get_key(&name).ok_or_else(|| invalid(parser, "a map key of the key type"))?;
        let value = if !V::NULLABLE && parser.parse_null()? {
            V::default()
        } else {
            V::get_json(parser)?
        };
        map.insert_entry(key, value);
    }
    Ok(())
}

/// Read a map field. `null` empties it.
///
/// # Errors
/// If the value is not an object, or a key or value does not fit.
pub fn merge_map<K, V, M>(map: &mut M, parser: &mut Parser<'_>) -> Result<(), Error>
where
    K: JsonKey,
    V: JsonValue,
    M: JsonMap<K, V>,
{
    if parser.parse_null()? {
        map.clear_entries();
        return Ok(());
    }
    read_entries(map, parser)
}

/// The error for a type that has no JSON form.
#[must_use]
pub fn unsupported(parser: &Parser<'_>) -> Error {
    invalid(parser, "a message type with a JSON mapping")
}

/// The error for a value a type does not accept.
#[must_use]
pub fn invalid_value(parser: &Parser<'_>, what: &'static str) -> Error {
    invalid(parser, what)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn put<T: JsonValue>(value: T) -> String {
        let mut out = Vec::new();
        value.put_json(&mut out);
        String::from_utf8(out).unwrap()
    }

    fn get<T: JsonValue>(text: &str) -> Result<T, Error> {
        let mut parser = Parser::new(text.as_bytes());
        let value = T::get_json(&mut parser)?;
        parser.finish()?;
        Ok(value)
    }

    #[test]
    fn integers() {
        assert_eq!(put(-5i32), "-5");
        assert_eq!(put(u32::MAX), "4294967295");
        assert_eq!(put(i64::MIN), "\"-9223372036854775808\"");
        assert_eq!(put(u64::MAX), "\"18446744073709551615\"");
        assert_eq!(get::<i32>("12"), Ok(12));
        assert_eq!(get::<i32>("\"-12\""), Ok(-12));
        assert_eq!(get::<i32>("1e2"), Ok(100));
        assert_eq!(get::<i32>("5.0"), Ok(5));
        assert!(get::<i32>("5.5").is_err());
        assert!(get::<i32>("2147483648").is_err());
        assert!(get::<u32>("-1").is_err());
        assert_eq!(get::<i64>("\"9223372036854775807\""), Ok(i64::MAX));
        assert_eq!(get::<u64>("18446744073709551615"), Ok(u64::MAX));
        assert!(get::<u64>("18446744073709551616").is_err());
        assert!(get::<i64>("\" 1\"").is_err());
        assert!(get::<i64>("true").is_err());
        assert!(get::<i64>("\"\"").is_err());
    }

    #[test]
    fn floats() {
        assert_eq!(put(1.5f64), "1.5");
        assert_eq!(put(1.0f64), "1");
        assert_eq!(put(0.1f32), "0.1");
        assert_eq!(put(1e300f64), "1e300");
        assert_eq!(put(-2.5e-9f64), "-2.5e-9");
        assert_eq!(put(f64::NAN), "\"NaN\"");
        assert_eq!(put(f32::NEG_INFINITY), "\"-Infinity\"");
        assert_eq!(get::<f64>("\"Infinity\""), Ok(f64::INFINITY));
        assert!(get::<f64>("\"NaN\"").unwrap().is_nan());
        assert_eq!(get::<f64>("\"1.25\""), Ok(1.25));
        assert_eq!(get::<f32>("3"), Ok(3.0));
        assert!(get::<f32>("1e39").is_err());
        assert!(get::<f64>("\"abc\"").is_err());
        assert!(put(-0.0f64) == "-0");
        assert!(!(-0.0f64).is_json_default());
    }

    #[test]
    fn bytes() {
        assert_eq!(put(b"hello".to_vec()), "\"aGVsbG8=\"");
        assert_eq!(put(Vec::<u8>::new()), "\"\"");
        assert_eq!(get::<Vec<u8>>("\"aGVsbG8=\""), Ok(b"hello".to_vec()));
        assert_eq!(get::<Vec<u8>>("\"aGVsbG8\""), Ok(b"hello".to_vec()));
        assert_eq!(get::<Vec<u8>>("\"-_8\""), Ok(vec![0xfb, 0xff]));
        assert_eq!(get::<Vec<u8>>("\"+/8=\""), Ok(vec![0xfb, 0xff]));
        assert!(get::<Vec<u8>>("\"a\"").is_err());
        assert!(get::<Vec<u8>>("\"a*bc\"").is_err());
        for len in 0..40 {
            let data: Vec<u8> = (0..len).map(|i| (i * 37) as u8).collect();
            let text = put(data.clone());
            assert_eq!(get::<Vec<u8>>(&text), Ok(data));
        }
    }

    #[test]
    fn keys() {
        let mut out = Vec::new();
        7i32.put_key(&mut out);
        true.put_key(&mut out);
        5u64.put_key(&mut out);
        assert_eq!(out, b"\"7\"\"true\"\"5\"");
        assert_eq!(i32::get_key("-3"), Some(-3));
        assert_eq!(bool::get_key("false"), Some(false));
        assert_eq!(u32::get_key("x"), None);
    }

    #[test]
    fn fields() {
        let mut out = Vec::new();
        let mut object = ObjectOut::new(&mut out);
        put_single(&mut object, "a", &0i32);
        put_single(&mut object, "b", &3i32);
        put_optional(&mut object, "c", &Some(0i32));
        put_repeated::<i32>(&mut object, "d", &[]);
        put_repeated(&mut object, "e", &[1u64, 2]);
        let mut map = BTreeMap::new();
        map.insert("k".to_owned(), true);
        put_map(&mut object, "f", map.len(), map.iter());
        object.end();
        assert_eq!(out, br#"{"b":3,"c":0,"e":["1","2"],"f":{"k":true}}"#);

        let mut parser = Parser::new(b"[1,\"2\"]");
        let mut values: Vec<u64> = vec![9];
        merge_repeated(&mut values, &mut parser).unwrap();
        assert_eq!(values, [1, 2]);
        let mut parser = Parser::new(br#"{"1":"a","2":null}"#);
        let mut map: HashMap<i32, String> = HashMap::new();
        merge_map(&mut map, &mut parser).unwrap();
        assert_eq!(map.get(&1).map(String::as_str), Some("a"));
        assert_eq!(map.get(&2).map(String::as_str), Some(""));
        let mut parser = Parser::new(br#"{"x":1}"#);
        assert!(merge_map(&mut map, &mut parser).is_err());
        let mut slot = Some(5i32);
        merge_optional(&mut slot, &mut Parser::new(b"null")).unwrap();
        assert_eq!(slot, None);
    }
}
