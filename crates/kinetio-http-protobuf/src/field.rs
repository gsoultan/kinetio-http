//! Field-level encoding, by shape: singular, optional, repeated and map.
//! The derive macros generate calls to these functions; hand-written
//! [`Message`](crate::Message) implementations can use them too.
//!
//! The first type parameter is always the mode: [`Plain`](crate::Plain),
//! [`Sint`](crate::Sint) or [`Fixed`](crate::Fixed).

use crate::wire::{put_key, put_len_prefixed, DecodeError, Reader, WireType};
use crate::Codec;

/// Write a field without presence: skipped when it holds its default.
pub fn encode_single<M: Codec<T>, T>(tag: u32, value: &T, out: &mut Vec<u8>) {
    if !M::is_default(value) {
        put_key(out, tag, M::WIRE);
        M::put(value, out);
    }
}

/// Read a field without presence.
///
/// # Errors
/// If the field is malformed.
pub fn merge_single<M: Codec<T>, T>(
    value: &mut T,
    wire: WireType,
    reader: &mut Reader<'_>,
) -> Result<(), DecodeError> {
    M::merge(value, wire, reader)
}

/// Write an optional field: written whenever it is `Some`.
pub fn encode_optional<M: Codec<T>, T>(tag: u32, value: &Option<T>, out: &mut Vec<u8>) {
    if let Some(value) = value {
        put_key(out, tag, M::WIRE);
        M::put(value, out);
    }
}

/// Read an optional field.
///
/// # Errors
/// If the field is malformed.
pub fn merge_optional<M: Codec<T>, T>(
    value: &mut Option<T>,
    wire: WireType,
    reader: &mut Reader<'_>,
) -> Result<(), DecodeError> {
    match value {
        Some(value) => M::merge(value, wire, reader),
        None => {
            *value = Some(M::get(wire, reader)?);
            Ok(())
        }
    }
}

/// Write a repeated field: packed for numeric types, one key per element
/// otherwise.
pub fn encode_repeated<M: Codec<T>, T>(tag: u32, values: &[T], out: &mut Vec<u8>) {
    if M::PACKED {
        if !values.is_empty() {
            put_key(out, tag, WireType::Len);
            put_len_prefixed(out, |out| values.iter().for_each(|v| M::put(v, out)));
        }
    } else {
        for value in values {
            put_key(out, tag, M::WIRE);
            M::put(value, out);
        }
    }
}

/// Read one occurrence of a repeated field, packed or not: decoders must
/// accept both.
///
/// # Errors
/// If the field is malformed.
pub fn merge_repeated<M: Codec<T>, T>(
    values: &mut Vec<T>,
    wire: WireType,
    reader: &mut Reader<'_>,
) -> Result<(), DecodeError> {
    if M::PACKED && wire == WireType::Len {
        let mut packed = reader.nested()?;
        // One allocation, of no more than they take, instead of a dozen as
        // the list grows.
        values.reserve(packed.packed(M::WIRE));
        while !packed.is_empty() {
            values.push(M::get(M::WIRE, &mut packed)?);
        }
    } else {
        reader.claim::<T>()?;
        values.push(M::get(wire, reader)?);
    }
    Ok(())
}

/// Write a map field: one entry message per pair, key as field 1 and
/// value as field 2.
pub fn encode_map<'a, MK, MV, K, V>(
    tag: u32,
    entries: impl Iterator<Item = (&'a K, &'a V)>,
    out: &mut Vec<u8>,
) where
    MK: Codec<K>,
    MV: Codec<V>,
    K: 'a,
    V: 'a,
{
    for (key, value) in entries {
        put_key(out, tag, WireType::Len);
        put_len_prefixed(out, |out| {
            put_key(out, 1, MK::WIRE);
            MK::put(key, out);
            put_key(out, 2, MV::WIRE);
            MV::put(value, out);
        });
    }
}

/// Read one entry of a map field. A missing key or value is its default.
///
/// # Errors
/// If the entry is malformed.
pub fn merge_map_entry<MK, MV, K, V>(
    wire: WireType,
    reader: &mut Reader<'_>,
) -> Result<(K, V), DecodeError>
where
    MK: Codec<K>,
    MV: Codec<V>,
    K: Default,
    V: Default,
{
    if wire != WireType::Len {
        return Err(DecodeError::WireType);
    }
    reader.claim::<(K, V)>()?;
    reader.within(|entry| {
        let (mut key, mut value) = (K::default(), V::default());
        while !entry.is_empty() {
            match entry.key()? {
                (1, wire) => MK::merge(&mut key, wire, entry)?,
                (2, wire) => MV::merge(&mut value, wire, entry)?,
                (_, wire) => entry.skip(wire)?,
            }
        }
        Ok((key, value))
    })
}

/// Write a field whatever its value: the form `oneof` members take.
pub fn encode_always<M: Codec<T>, T>(tag: u32, value: &T, out: &mut Vec<u8>) {
    put_key(out, tag, M::WIRE);
    M::put(value, out);
}

/// Read one value.
///
/// # Errors
/// If the value is malformed.
pub fn get<M: Codec<T>, T>(wire: WireType, reader: &mut Reader<'_>) -> Result<T, DecodeError> {
    M::get(wire, reader)
}
