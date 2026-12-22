//! `google.protobuf.Any` in JSON, and the registry of message types it
//! needs.
//!
//! protojson writes an `Any` as the message it holds, with an `@type`
//! member naming it: `{"@type": "type.googleapis.com/foo.Bar", "id": 1}`.
//! A well-known type with a JSON form of its own is nested under
//! `value` instead: `{"@type": ".../google.protobuf.Duration", "value":
//! "1s"}`. Doing either needs the type behind the URL, so message types
//! are registered here: [`register`] one at a time, or every type a
//! `.proto` compilation produced with the `register_types` function that
//! kinetio-http-build generates.
//!
//! An `Any` holding a type that is not registered keeps its bytes:
//! `{"@type": url, "value": base64}`. That is not protojson, which would
//! refuse it, but it loses nothing and reads back here.

use std::sync::RwLock;

use super::{put_base64, write_str, Error, Parser};
use crate::Message;

/// How to translate one registered type between its binary form and JSON.
#[derive(Clone, Copy)]
struct Entry {
    name: &'static str,
    /// A well-known type with a JSON form of its own, which an `Any`
    /// nests under `value`.
    custom: bool,
    /// Decode the binary form and append its JSON; false if malformed.
    to_json: fn(&[u8], &mut Vec<u8>) -> bool,
    /// Read the JSON form and append its binary encoding.
    from_json: fn(&mut Parser<'_>, &mut Vec<u8>) -> Result<(), Error>,
}

/// Registered types, sorted by name.
static TYPES: RwLock<Vec<Entry>> = RwLock::new(Vec::new());

/// The well-known types whose JSON is not an object of their fields.
const CUSTOM: &[&str] = &[
    "google.protobuf.Any",
    "google.protobuf.BoolValue",
    "google.protobuf.BytesValue",
    "google.protobuf.DoubleValue",
    "google.protobuf.Duration",
    "google.protobuf.FieldMask",
    "google.protobuf.FloatValue",
    "google.protobuf.Int32Value",
    "google.protobuf.Int64Value",
    "google.protobuf.ListValue",
    "google.protobuf.StringValue",
    "google.protobuf.Struct",
    "google.protobuf.Timestamp",
    "google.protobuf.UInt32Value",
    "google.protobuf.UInt64Value",
    "google.protobuf.Value",
];

fn to_json<T: Message>(bytes: &[u8], out: &mut Vec<u8>) -> bool {
    match T::decode(bytes) {
        Ok(message) => {
            message.encode_json(out);
            true
        }
        Err(_) => false,
    }
}

fn from_json<T: Message>(parser: &mut Parser<'_>, out: &mut Vec<u8>) -> Result<(), Error> {
    let mut message = T::default();
    message.merge_json(parser)?;
    message.encode(out);
    Ok(())
}

/// Make `T` known to `Any`'s JSON form, under [`Message::TYPE_NAME`].
/// Types without a name or a JSON mapping are ignored; registering a
/// name again replaces the earlier type. Registration is process-wide.
pub fn register<T: Message>() {
    let name = T::TYPE_NAME;
    if name.is_empty() || !T::HAS_JSON {
        return;
    }
    let entry = Entry {
        name,
        custom: CUSTOM.contains(&name),
        to_json: to_json::<T>,
        from_json: from_json::<T>,
    };
    let mut types = TYPES
        .write()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    match types.binary_search_by(|e| e.name.cmp(name)) {
        Ok(i) => {
            if let Some(slot) = types.get_mut(i) {
                *slot = entry;
            }
        }
        Err(i) => types.insert(i, entry),
    }
}

/// Whether a type named `name` is registered.
#[must_use]
pub fn is_registered(name: &str) -> bool {
    lookup(name).is_some()
}

/// The entry for the type a type URL names: whatever follows its last `/`.
fn lookup(type_url: &str) -> Option<Entry> {
    let name = type_url.rsplit('/').next().unwrap_or(type_url);
    let types = TYPES
        .read()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    types
        .binary_search_by(|e| e.name.cmp(name))
        .ok()
        .and_then(|i| types.get(i).copied())
}

/// Append an `Any` holding `value`, of the type `type_url` names. Used by
/// derived code.
pub fn put_any(out: &mut Vec<u8>, type_url: &str, value: &[u8]) {
    if type_url.is_empty() && value.is_empty() {
        out.extend_from_slice(b"{}");
        return;
    }
    if let Some(entry) = lookup(type_url) {
        let mut json = Vec::new();
        if (entry.to_json)(value, &mut json) {
            out.extend_from_slice(b"{\"@type\":");
            write_str(out, type_url);
            if entry.custom {
                out.extend_from_slice(b",\"value\":");
                out.extend_from_slice(&json);
                out.push(b'}');
            } else {
                // `json` is the message's object: splice its members in.
                match json.get(1..) {
                    Some(b"}") | None => out.push(b'}'),
                    Some(members) => {
                        out.push(b',');
                        out.extend_from_slice(members);
                    }
                }
            }
            return;
        }
    }
    out.extend_from_slice(b"{\"@type\":");
    write_str(out, type_url);
    if !value.is_empty() {
        out.extend_from_slice(b",\"value\":");
        put_base64(out, value);
    }
    out.push(b'}');
}

/// Read an `Any` into `type_url` and `value`. `@type` may come anywhere
/// in the object. Used by derived code.
///
/// # Errors
/// If the JSON is malformed, has members but no `@type`, or does not fit
/// the type it names.
pub fn merge_any(
    parser: &mut Parser<'_>,
    type_url: &mut String,
    value: &mut Vec<u8>,
) -> Result<(), Error> {
    // Find `@type` first, on a copy of the parser.
    let mut probe = parser.clone();
    let mut url = None;
    let mut members = false;
    let mut object = probe.object()?;
    while let Some(key) = object.next_key(&mut probe)? {
        members = true;
        if key == "@type" {
            if url.is_some() {
                return Err(super::invalid_value(&probe, "one @type"));
            }
            url = Some(probe.parse_str()?.into_owned());
        } else {
            probe.skip_value()?;
        }
    }
    let Some(url) = url else {
        if members {
            return Err(super::invalid_value(parser, "an Any with an @type"));
        }
        *parser = probe;
        type_url.clear();
        value.clear();
        return Ok(());
    };
    if url.is_empty() {
        return Err(super::invalid_value(parser, "a non-empty @type"));
    }
    let mut bytes = Vec::new();
    match lookup(&url) {
        // The message's own fields, beside `@type`, which it skips as
        // unknown.
        Some(entry) if !entry.custom => (entry.from_json)(parser, &mut bytes)?,
        found => {
            let mut object = parser.object()?;
            while let Some(key) = object.next_key(parser)? {
                match (&*key, found) {
                    ("value", Some(entry)) => (entry.from_json)(parser, &mut bytes)?,
                    ("value", None) => {
                        let text = parser.parse_str()?;
                        if !super::decode_base64(text.as_bytes(), &mut bytes) {
                            return Err(super::invalid_value(parser, "base64"));
                        }
                    }
                    _ => parser.skip_value()?,
                }
            }
        }
    }
    *type_url = url;
    *value = bytes;
    Ok(())
}
