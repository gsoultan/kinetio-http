//! The Protocol Buffers wire format (proto3), written from scratch.
//!
//! A message type implements [`Message`], usually through
//! `#[derive(Message)]` from the `kinetio-http` crate. Each field is encoded by
//! a [`Codec`], chosen by the field's Rust type and an optional mode:
//! [`Plain`] (the default), [`Sint`] (zigzag) or [`Fixed`] (fixed width).
//!
//! Decoding is strict about structure (truncated input, bad wire types,
//! invalid UTF-8 and over-deep nesting are errors) and lenient about
//! content, as the format requires: unknown fields are skipped. The memory
//! that a message's lists and maps take is bounded (see [`Reader`]).

#![forbid(unsafe_code)]

pub mod field;
pub mod json;
mod wire;

pub use wire::{put_key, put_len_prefixed, put_varint, DecodeError, Reader, WireType};

/// A protobuf message.
pub trait Message: Default {
    /// Append the encoding of this message to `out`.
    fn encode(&self, out: &mut Vec<u8>);

    /// Decode one field, whose key has just been read, into `self`.
    /// Unknown tags must be skipped with [`Reader::skip`].
    ///
    /// # Errors
    /// If the field is malformed.
    fn merge_field(
        &mut self,
        tag: u32,
        wire: WireType,
        reader: &mut Reader<'_>,
    ) -> Result<(), DecodeError>;

    /// Decode every remaining field of `reader` into `self`.
    ///
    /// # Errors
    /// If the input is malformed.
    fn merge(&mut self, reader: &mut Reader<'_>) -> Result<(), DecodeError> {
        while !reader.is_empty() {
            let (tag, wire) = reader.key()?;
            self.merge_field(tag, wire, reader)?;
        }
        Ok(())
    }

    /// Decode a message from `bytes`.
    ///
    /// # Errors
    /// If the input is malformed, or its lists and maps would take more
    /// memory than a [`Reader`] allows.
    fn decode(bytes: &[u8]) -> Result<Self, DecodeError> {
        let mut message = Self::default();
        message.merge(&mut Reader::new(bytes))?;
        Ok(message)
    }

    /// Encode this message into a new buffer.
    fn encode_to_vec(&self) -> Vec<u8> {
        let mut out = Vec::new();
        self.encode(&mut out);
        out
    }

    /// The message's full name in the `.proto` files, such as
    /// `"google.protobuf.Duration"`: what follows the `/` in an `Any`'s
    /// type URL. Empty for types that have none. kinetio-http-build sets
    /// it, through `#[proto(name = "...")]` on the struct.
    const TYPE_NAME: &'static str = "";

    /// Whether JSON `null` is a value of this message rather than "not
    /// set". True only for `google.protobuf.Value`.
    const JSON_NULLABLE: bool = false;

    /// Whether this type has a JSON mapping. `#[derive(Message)]` gives
    /// every message one; hand-written implementations that do not
    /// override [`Message::encode_json`] and [`Message::merge_json`] have
    /// none.
    const HAS_JSON: bool = false;

    /// Append this message in protobuf's canonical JSON mapping
    /// (see [`json`]). The default, for types without a mapping, writes `{}`.
    fn encode_json(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(b"{}");
    }

    /// Read one JSON value into `self`, merging as the binary format does.
    ///
    /// # Errors
    /// If the JSON does not fit the message, or the type has no mapping.
    fn merge_json(&mut self, parser: &mut json::Parser<'_>) -> Result<(), json::Error> {
        Err(json::unsupported(parser))
    }

    /// Decode a message from a complete JSON document.
    ///
    /// # Errors
    /// If the input is not one JSON value that fits the message, or its
    /// lists and maps would take more memory than a [`json::Parser`] allows.
    fn decode_json(bytes: &[u8]) -> Result<Self, json::Error> {
        let mut message = Self::default();
        let mut parser = json::Parser::new(bytes);
        message.merge_json(&mut parser)?;
        parser.finish()?;
        Ok(message)
    }

    /// Encode this message as JSON into a new buffer.
    fn encode_json_to_vec(&self) -> Vec<u8> {
        let mut out = Vec::new();
        self.encode_json(&mut out);
        out
    }
}

/// A `oneof`: an enum whose variants are alternative fields of a message.
/// Usually implemented by `#[derive(Oneof)]`.
pub trait Oneof: Sized {
    /// Append the field that is set.
    fn encode(&self, out: &mut Vec<u8>);

    /// If `tag` is one of this oneof's fields, decode it into `slot` and
    /// return true; otherwise read nothing and return false.
    ///
    /// # Errors
    /// If the field is malformed.
    fn merge(
        slot: &mut Option<Self>,
        tag: u32,
        wire: WireType,
        reader: &mut Reader<'_>,
    ) -> Result<bool, DecodeError>;

    /// Write the member that is set into a message's JSON object.
    fn encode_json(&self, object: &mut json::ObjectOut<'_>) {
        let _ = object;
    }

    /// If `key` names one of this oneof's fields, read its value into
    /// `slot` and return true; otherwise read nothing and return false.
    ///
    /// # Errors
    /// If the value does not fit the field.
    fn merge_json(
        slot: &mut Option<Self>,
        key: &str,
        parser: &mut json::Parser<'_>,
    ) -> Result<bool, json::Error> {
        let _ = (slot, key, parser);
        Ok(false)
    }

    /// For `google.protobuf.Value`'s `kind`: write the member's value
    /// alone, as the JSON value it stands for.
    fn encode_json_value(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(b"null");
    }

    /// For `google.protobuf.Value`'s `kind`: the member a JSON value
    /// stands for.
    ///
    /// # Errors
    /// If the type is not such a oneof.
    fn get_json_value(parser: &mut json::Parser<'_>) -> Result<Self, json::Error> {
        Err(json::unsupported(parser))
    }
}

/// How values of type `T` are written in a given mode.
pub trait Codec<T> {
    /// The wire type of one value.
    const WIRE: WireType;
    /// Whether repeated values are packed into one length-delimited field
    /// (numeric types are, strings and messages are not).
    const PACKED: bool;

    /// Append one value, without a key.
    fn put(value: &T, out: &mut Vec<u8>);

    /// Read one value, whose key carried `wire`.
    ///
    /// # Errors
    /// If `wire` is not this codec's wire type or the value is malformed.
    fn get(wire: WireType, reader: &mut Reader<'_>) -> Result<T, DecodeError>;

    /// Read one value into an existing one. Scalars are replaced; messages
    /// are merged field by field, as the format specifies.
    ///
    /// # Errors
    /// As for [`Codec::get`].
    fn merge(value: &mut T, wire: WireType, reader: &mut Reader<'_>) -> Result<(), DecodeError> {
        *value = Self::get(wire, reader)?;
        Ok(())
    }

    /// Whether `value` is the type's default, which proto3 does not write
    /// for fields without explicit presence.
    fn is_default(value: &T) -> bool;
}

/// The default encoding: varints for integers and booleans, fixed width
/// for floats, length-delimited for strings, bytes and messages.
#[derive(Clone, Copy, Debug)]
pub struct Plain;

/// Zigzag varints (`sint32`, `sint64`): compact for negative numbers.
#[derive(Clone, Copy, Debug)]
pub struct Sint;

/// Fixed width integers (`fixed32`, `fixed64`, `sfixed32`, `sfixed64`).
#[derive(Clone, Copy, Debug)]
pub struct Fixed;

fn expect(wire: WireType, wanted: WireType) -> Result<(), DecodeError> {
    if wire == wanted {
        Ok(())
    } else {
        Err(DecodeError::WireType)
    }
}

macro_rules! varint_codec {
    ($mode:ty, $ty:ty, |$v:ident| $to:expr, |$raw:ident| $from:expr) => {
        impl Codec<$ty> for $mode {
            const WIRE: WireType = WireType::Varint;
            const PACKED: bool = true;

            fn put(value: &$ty, out: &mut Vec<u8>) {
                let $v = *value;
                put_varint(out, $to);
            }

            fn get(wire: WireType, reader: &mut Reader<'_>) -> Result<$ty, DecodeError> {
                expect(wire, WireType::Varint)?;
                let $raw = reader.varint()?;
                Ok($from)
            }

            fn is_default(value: &$ty) -> bool {
                *value == <$ty>::default()
            }
        }
    };
}

// Truncating casts are how the format defines narrowing: a 32-bit field
// keeps the low bits of a longer varint.
varint_codec!(Plain, u64, |v| v, |raw| raw);
varint_codec!(Plain, u32, |v| u64::from(v), |raw| raw as u32);
varint_codec!(Plain, i64, |v| v as u64, |raw| raw as i64);
// Negative int32 values are sign-extended to ten bytes.
varint_codec!(Plain, i32, |v| i64::from(v) as u64, |raw| raw as i32);
varint_codec!(Plain, bool, |v| u64::from(v), |raw| raw != 0);
varint_codec!(
    Sint,
    i64,
    |v| ((v << 1) ^ (v >> 63)) as u64,
    |raw| (raw >> 1) as i64 ^ -((raw & 1) as i64)
);
varint_codec!(
    Sint,
    i32,
    |v| u64::from(((v << 1) ^ (v >> 31)) as u32),
    |raw| ((raw as u32) >> 1) as i32 ^ -((raw as u32 & 1) as i32)
);

macro_rules! fixed_codec {
    ($mode:ty, $ty:ty, $wire:ident, $read:ident) => {
        impl Codec<$ty> for $mode {
            const WIRE: WireType = WireType::$wire;
            const PACKED: bool = true;

            fn put(value: &$ty, out: &mut Vec<u8>) {
                out.extend_from_slice(&value.to_le_bytes());
            }

            fn get(wire: WireType, reader: &mut Reader<'_>) -> Result<$ty, DecodeError> {
                expect(wire, WireType::$wire)?;
                Ok(<$ty>::from_le_bytes(reader.$read()?))
            }

            fn is_default(value: &$ty) -> bool {
                // Negative zero is not the default: it has to be written
                // to survive a round trip.
                value.to_le_bytes().iter().all(|&b| b == 0)
            }
        }
    };
}

fixed_codec!(Plain, f32, Fixed32, fixed32);
fixed_codec!(Plain, f64, Fixed64, fixed64);
fixed_codec!(Fixed, u32, Fixed32, fixed32);
fixed_codec!(Fixed, i32, Fixed32, fixed32);
fixed_codec!(Fixed, u64, Fixed64, fixed64);
fixed_codec!(Fixed, i64, Fixed64, fixed64);

impl Codec<String> for Plain {
    const WIRE: WireType = WireType::Len;
    const PACKED: bool = false;

    fn put(value: &String, out: &mut Vec<u8>) {
        put_varint(out, value.len() as u64);
        out.extend_from_slice(value.as_bytes());
    }

    fn get(wire: WireType, reader: &mut Reader<'_>) -> Result<String, DecodeError> {
        expect(wire, WireType::Len)?;
        std::str::from_utf8(reader.bytes()?)
            .map(str::to_owned)
            .map_err(|_| DecodeError::Utf8)
    }

    fn is_default(value: &String) -> bool {
        value.is_empty()
    }
}

impl Codec<Vec<u8>> for Plain {
    const WIRE: WireType = WireType::Len;
    const PACKED: bool = false;

    fn put(value: &Vec<u8>, out: &mut Vec<u8>) {
        put_varint(out, value.len() as u64);
        out.extend_from_slice(value);
    }

    fn get(wire: WireType, reader: &mut Reader<'_>) -> Result<Vec<u8>, DecodeError> {
        expect(wire, WireType::Len)?;
        reader.bytes().map(<[u8]>::to_vec)
    }

    fn is_default(value: &Vec<u8>) -> bool {
        value.is_empty()
    }
}

impl<M: Message> Codec<M> for Plain {
    const WIRE: WireType = WireType::Len;
    const PACKED: bool = false;

    fn put(value: &M, out: &mut Vec<u8>) {
        put_len_prefixed(out, |out| value.encode(out));
    }

    fn get(wire: WireType, reader: &mut Reader<'_>) -> Result<M, DecodeError> {
        let mut message = M::default();
        <Plain as Codec<M>>::merge(&mut message, wire, reader)?;
        Ok(message)
    }

    fn merge(value: &mut M, wire: WireType, reader: &mut Reader<'_>) -> Result<(), DecodeError> {
        expect(wire, WireType::Len)?;
        reader.within(|inner| value.merge(inner))
    }

    /// A message field is always written: an empty message is still a
    /// message that is present.
    fn is_default(_: &M) -> bool {
        false
    }
}

/// Boxed messages, for types that contain themselves.
impl<M: Message> Message for Box<M> {
    fn encode(&self, out: &mut Vec<u8>) {
        (**self).encode(out);
    }

    fn merge_field(
        &mut self,
        tag: u32,
        wire: WireType,
        reader: &mut Reader<'_>,
    ) -> Result<(), DecodeError> {
        (**self).merge_field(tag, wire, reader)
    }

    fn merge(&mut self, reader: &mut Reader<'_>) -> Result<(), DecodeError> {
        reader.claim::<M>()?;
        (**self).merge(reader)
    }

    const JSON_NULLABLE: bool = M::JSON_NULLABLE;
    const HAS_JSON: bool = M::HAS_JSON;

    fn encode_json(&self, out: &mut Vec<u8>) {
        (**self).encode_json(out);
    }

    fn merge_json(&mut self, parser: &mut json::Parser<'_>) -> Result<(), json::Error> {
        parser.claim::<M>()?;
        (**self).merge_json(parser)
    }
}

/// The empty message (`google.protobuf.Empty`).
impl Message for () {
    fn encode(&self, _: &mut Vec<u8>) {}

    fn merge_field(
        &mut self,
        _: u32,
        wire: WireType,
        reader: &mut Reader<'_>,
    ) -> Result<(), DecodeError> {
        reader.skip(wire)
    }

    const HAS_JSON: bool = true;

    fn merge_json(&mut self, parser: &mut json::Parser<'_>) -> Result<(), json::Error> {
        let mut object = parser.object()?;
        while object.next_key(parser)?.is_some() {
            parser.skip_value()?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn put<M: Codec<T>, T>(value: T) -> Vec<u8> {
        let mut out = Vec::new();
        M::put(&value, &mut out);
        out
    }

    fn round_trip<M: Codec<T>, T: PartialEq + std::fmt::Debug>(value: T) {
        let bytes = put::<M, T>(value);
        let mut out = Vec::new();
        field::encode_repeated::<M, T>(1, &[], &mut out);
        assert!(out.is_empty());
        let mut reader = Reader::new(&bytes);
        let back = M::get(M::WIRE, &mut reader).unwrap();
        assert!(reader.is_empty());
        let again = put::<M, T>(back);
        assert_eq!(again, bytes);
    }

    /// The examples from the protobuf encoding guide.
    #[test]
    fn documented_encodings() {
        assert_eq!(put::<Plain, i32>(150), [0x96, 0x01]);
        assert_eq!(put::<Plain, u64>(1), [0x01]);
        assert_eq!(
            put::<Plain, i32>(-2),
            [0xfe, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01]
        );
        assert_eq!(put::<Sint, i32>(0), [0]);
        assert_eq!(put::<Sint, i32>(-1), [1]);
        assert_eq!(put::<Sint, i32>(1), [2]);
        assert_eq!(put::<Sint, i32>(-2), [3]);
        assert_eq!(put::<Sint, i32>(i32::MAX), [0xfe, 0xff, 0xff, 0xff, 0x0f]);
        assert_eq!(put::<Sint, i32>(i32::MIN), [0xff, 0xff, 0xff, 0xff, 0x0f]);
        assert_eq!(
            put::<Sint, i64>(i64::MIN),
            [0xff; 9].iter().copied().chain([1]).collect::<Vec<_>>()
        );
        assert_eq!(put::<Plain, String>("testing".into()), b"\x07testing");
        assert_eq!(put::<Fixed, u32>(1), [1, 0, 0, 0]);
        assert_eq!(put::<Fixed, i64>(-1), [0xff; 8]);
        assert_eq!(put::<Plain, f32>(1.0), [0, 0, 0x80, 0x3f]);
        assert_eq!(put::<Plain, bool>(true), [1]);

        let mut out = Vec::new();
        field::encode_single::<Plain, i32>(1, &150, &mut out);
        assert_eq!(out, [0x08, 0x96, 0x01]);
        out.clear();
        field::encode_single::<Plain, String>(2, &"testing".to_owned(), &mut out);
        assert_eq!(out, b"\x12\x07testing");
        out.clear();
        field::encode_repeated::<Plain, i32>(4, &[3, 270, 86942], &mut out);
        assert_eq!(out, [0x22, 0x06, 0x03, 0x8e, 0x02, 0x9e, 0xa7, 0x05]);
        out.clear();
        field::encode_repeated::<Plain, String>(1, &["a".to_owned(), "b".to_owned()], &mut out);
        assert_eq!(out, b"\x0a\x01a\x0a\x01b");
        // Defaults are not written; optional values always are.
        out.clear();
        field::encode_single::<Plain, i32>(1, &0, &mut out);
        field::encode_single::<Plain, String>(1, &String::new(), &mut out);
        field::encode_single::<Plain, f64>(1, &0.0, &mut out);
        assert!(out.is_empty());
        field::encode_single::<Plain, f64>(1, &-0.0, &mut out);
        assert_eq!(out.len(), 9);
        out.clear();
        field::encode_optional::<Plain, i32>(1, &Some(0), &mut out);
        assert_eq!(out, [0x08, 0x00]);
    }

    #[test]
    fn round_trips() {
        for v in [0, 1, -1, 127, 128, i32::MAX, i32::MIN] {
            round_trip::<Plain, i32>(v);
            round_trip::<Sint, i32>(v);
            round_trip::<Fixed, i32>(v);
            round_trip::<Plain, i64>(i64::from(v) << 20);
            round_trip::<Sint, i64>(i64::from(v) << 31);
        }
        for v in [0, 1, u64::MAX, 1 << 63, (1 << 56) - 1] {
            round_trip::<Plain, u64>(v);
            round_trip::<Fixed, u64>(v);
            round_trip::<Plain, u32>(v as u32);
        }
        assert_eq!(
            Sint::get(WireType::Varint, &mut Reader::new(&[3])),
            Ok(-2i32)
        );
        assert_eq!(
            Sint::get(WireType::Varint, &mut Reader::new(&[3])),
            Ok(-2i64)
        );
        round_trip::<Plain, f64>(f64::MIN_POSITIVE);
        round_trip::<Plain, f32>(f32::NAN);
        round_trip::<Plain, String>("h\u{e9}llo \u{1f600}".to_owned());
        round_trip::<Plain, Vec<u8>>(vec![0, 255, 128]);
    }

    #[test]
    fn length_prefixes_of_every_size() {
        for len in [0usize, 1, 127, 128, 129, 16_383, 16_384, 70_000] {
            let mut out = vec![0xaa];
            put_len_prefixed(&mut out, |out| out.resize(out.len() + len, 7));
            let mut reader = Reader::new(&out[1..]);
            let content = reader.bytes().unwrap();
            assert_eq!(content.len(), len);
            assert!(content.iter().all(|&b| b == 7));
            assert!(reader.is_empty());
        }
    }

    /// The numbers of a packed list are read into one allocation that holds
    /// no more than them.
    #[test]
    fn packed_numbers_are_made_room_for_at_once() {
        fn read<M: Codec<T>, T>(values: &[T]) {
            let mut out = Vec::new();
            field::encode_repeated::<M, T>(1, values, &mut out);
            // Another field after them, whose bytes are not theirs.
            field::encode_repeated::<M, T>(2, values, &mut out);
            let mut reader = Reader::new(&out);
            let mut read = Vec::new();
            let (tag, wire) = reader.key().unwrap();
            assert_eq!(tag, 1);
            field::merge_repeated::<M, T>(&mut read, wire, &mut reader).unwrap();
            assert_eq!(read.len(), values.len());
            assert_eq!(read.capacity(), values.len());
        }
        let whole: Vec<i64> = (0..1000).map(|i| i * i * i * 7_919 - 5).collect();
        read::<Plain, i64>(&whole);
        read::<Sint, i64>(&whole);
        read::<Fixed, i64>(&whole);
        let real: Vec<f32> = (0..784u16).map(|i| f32::from(i) / 783.0).collect();
        read::<Plain, f32>(&real);
        let real: Vec<f64> = real.into_iter().map(f64::from).collect();
        read::<Plain, f64>(&real);
        read::<Plain, bool>(&[true, false, true, true, false, true, false, true]);
    }

    #[test]
    fn repeated_accepts_packed_and_unpacked() {
        let mut values: Vec<i32> = Vec::new();
        let bytes = [0x22, 0x02, 0x03, 0x04, 0x20, 0x05];
        let mut reader = Reader::new(&bytes);
        while !reader.is_empty() {
            let (tag, wire) = reader.key().unwrap();
            assert_eq!(tag, 4);
            field::merge_repeated::<Plain, i32>(&mut values, wire, &mut reader).unwrap();
        }
        assert_eq!(values, [3, 4, 5]);
    }

    #[test]
    fn malformed_input() {
        let varint = |bytes: &[u8]| Reader::new(bytes).varint();
        assert_eq!(varint(&[]), Err(DecodeError::Truncated));
        assert_eq!(varint(&[0x80]), Err(DecodeError::Truncated));
        assert_eq!(varint(&[0xff; 9]), Err(DecodeError::Truncated));
        assert_eq!(varint(&[0xff; 10]), Err(DecodeError::Varint));
        assert_eq!(
            varint(&[0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x02]),
            Err(DecodeError::Varint)
        );
        assert_eq!(
            varint(&[0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01]),
            Ok(u64::MAX)
        );
        assert_eq!(Reader::new(&[0x00]).key(), Err(DecodeError::Key));
        assert_eq!(Reader::new(&[0x0e]).key(), Err(DecodeError::Key));
        assert_eq!(Reader::new(&[0x0f]).key(), Err(DecodeError::Key));
        assert_eq!(
            Reader::new(&[0x05, b'a']).bytes(),
            Err(DecodeError::Truncated)
        );
        assert_eq!(
            Reader::new(&[0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01]).bytes(),
            Err(DecodeError::Truncated)
        );
        assert_eq!(
            Reader::new(&[1, 2, 3]).fixed32(),
            Err(DecodeError::Truncated)
        );
        assert_eq!(
            <Plain as Codec<String>>::get(WireType::Len, &mut Reader::new(&[1, 0xff])),
            Err(DecodeError::Utf8)
        );
        assert_eq!(
            <Plain as Codec<i32>>::get(WireType::Len, &mut Reader::new(&[1, 1])),
            Err(DecodeError::WireType)
        );
        assert_eq!(
            <Plain as Codec<String>>::get(WireType::Varint, &mut Reader::new(&[1])),
            Err(DecodeError::WireType)
        );
    }

    #[test]
    fn skipping() {
        // varint, fixed64, len, group{varint, group{}}, fixed32
        let bytes = [
            0x08, 0x96, 0x01, 0x11, 1, 2, 3, 4, 5, 6, 7, 8, 0x1a, 0x02, b'h', b'i', 0x23, 0x08,
            0x01, 0x2b, 0x2c, 0x24, 0x2d, 1, 2, 3, 4,
        ];
        let mut reader = Reader::new(&bytes);
        let mut tags = Vec::new();
        while !reader.is_empty() {
            let (tag, wire) = reader.key().unwrap();
            tags.push(tag);
            reader.skip(wire).unwrap();
        }
        assert_eq!(tags, [1, 2, 3, 4, 5]);
        assert_eq!(<()>::decode(&bytes), Ok(()));
        assert_eq!(<()>::decode(&[0x24]), Err(DecodeError::Group));
        assert_eq!(<()>::decode(&[0x23, 0x08]), Err(DecodeError::Truncated));
    }

    /// A message that contains itself, to test the depth limit.
    #[derive(Default, Debug, PartialEq)]
    struct Nest {
        inner: Option<Box<Nest>>,
    }

    impl Message for Nest {
        fn encode(&self, out: &mut Vec<u8>) {
            field::encode_optional::<Plain, _>(1, &self.inner, out);
        }

        fn merge_field(
            &mut self,
            tag: u32,
            wire: WireType,
            r: &mut Reader<'_>,
        ) -> Result<(), DecodeError> {
            match tag {
                1 => field::merge_optional::<Plain, _>(&mut self.inner, wire, r),
                _ => r.skip(wire),
            }
        }
    }

    #[test]
    fn nesting_is_bounded() {
        fn nested(depth: usize) -> Vec<u8> {
            let mut bytes = Vec::new();
            for _ in 0..depth {
                let mut outer = vec![0x0a];
                put_varint(&mut outer, bytes.len() as u64);
                outer.extend_from_slice(&bytes);
                bytes = outer;
            }
            bytes
        }
        let ok = Nest::decode(&nested(100)).unwrap();
        assert_eq!(ok.encode_to_vec(), nested(100));
        assert_eq!(Nest::decode(&nested(101)), Err(DecodeError::Depth));
        assert_eq!(Nest::decode(&nested(5000)), Err(DecodeError::Depth));
    }

    #[test]
    fn maps() {
        let mut map = std::collections::BTreeMap::new();
        map.insert("a".to_owned(), 1i32);
        map.insert("b".to_owned(), 0i32);
        let mut out = Vec::new();
        field::encode_map::<Plain, Plain, _, _>(7, map.iter(), &mut out);
        assert_eq!(out, b"\x3a\x05\x0a\x01a\x10\x01\x3a\x05\x0a\x01b\x10\x00");
        let mut reader = Reader::new(&out);
        let mut back = std::collections::BTreeMap::new();
        while !reader.is_empty() {
            let (_, wire) = reader.key().unwrap();
            let (k, v): (String, i32) =
                field::merge_map_entry::<Plain, Plain, _, _>(wire, &mut reader).unwrap();
            back.insert(k, v);
        }
        assert_eq!(back, map);
        // An entry with nothing in it is the default pair.
        let (k, v): (String, i32) =
            field::merge_map_entry::<Plain, Plain, _, _>(WireType::Len, &mut Reader::new(&[0]))
                .unwrap();
        assert_eq!((k.as_str(), v), ("", 0));
    }
}
