//! [`ToJson`] and [`FromJson`] for standard types.

use std::borrow::Cow;
use std::collections::{BTreeMap, HashMap};
use std::hash::{BuildHasher, Hash};
use std::rc::Rc;
use std::sync::Arc;

use crate::de::{Error, ErrorKind, Parser};
use crate::ser::{write_display, write_f64, write_str};
use crate::{FromJson, ToJson};

impl ToJson for bool {
    fn write_json(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(if *self { b"true" } else { b"false" });
    }
}

impl FromJson for bool {
    fn from_json(parser: &mut Parser<'_>) -> Result<Self, Error> {
        parser.parse_bool()
    }
}

macro_rules! integers {
    ($parse:ident: $($ty:ty),*) => {$(
        impl ToJson for $ty {
            fn write_json(&self, out: &mut Vec<u8>) {
                write_display(out, self);
            }
        }

        impl FromJson for $ty {
            fn from_json(parser: &mut Parser<'_>) -> Result<Self, Error> {
                let at = parser.error(ErrorKind::NumberOutOfRange);
                <$ty>::try_from(parser.$parse()?).map_err(|_| at)
            }
        }
    )*};
}

integers!(parse_i64: i8, i16, i32, i64, isize);
integers!(parse_u64: u8, u16, u32, u64, usize);

impl ToJson for f64 {
    fn write_json(&self, out: &mut Vec<u8>) {
        write_f64(out, *self);
    }
}

impl FromJson for f64 {
    fn from_json(parser: &mut Parser<'_>) -> Result<Self, Error> {
        parser.parse_f64()
    }
}

impl ToJson for f32 {
    fn write_json(&self, out: &mut Vec<u8>) {
        if self.is_finite() {
            write_display(out, self);
        } else {
            out.extend_from_slice(b"null");
        }
    }
}

impl FromJson for f32 {
    fn from_json(parser: &mut Parser<'_>) -> Result<Self, Error> {
        let at = parser.error(ErrorKind::NumberOutOfRange);
        let value = parser.parse_f64()? as f32;
        if value.is_finite() {
            Ok(value)
        } else {
            Err(at)
        }
    }
}

impl ToJson for str {
    fn write_json(&self, out: &mut Vec<u8>) {
        write_str(out, self);
    }
}

impl ToJson for String {
    fn write_json(&self, out: &mut Vec<u8>) {
        write_str(out, self);
    }
}

impl FromJson for String {
    fn from_json(parser: &mut Parser<'_>) -> Result<Self, Error> {
        parser.parse_str().map(Cow::into_owned)
    }
}

impl ToJson for Cow<'_, str> {
    fn write_json(&self, out: &mut Vec<u8>) {
        write_str(out, self);
    }
}

impl ToJson for char {
    fn write_json(&self, out: &mut Vec<u8>) {
        write_str(out, self.encode_utf8(&mut [0; 4]));
    }
}

impl ToJson for () {
    fn write_json(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(b"null");
    }
}

impl<T: ToJson + ?Sized> ToJson for &T {
    fn write_json(&self, out: &mut Vec<u8>) {
        (**self).write_json(out);
    }
}

macro_rules! pointers {
    ($($ptr:ident),*) => {$(
        impl<T: ToJson + ?Sized> ToJson for $ptr<T> {
            fn write_json(&self, out: &mut Vec<u8>) {
                (**self).write_json(out);
            }
        }

        impl<T: FromJson> FromJson for $ptr<T> {
            fn from_json(parser: &mut Parser<'_>) -> Result<Self, Error> {
                parser.claim::<T>()?;
                T::from_json(parser).map($ptr::new)
            }
        }
    )*};
}

pointers!(Box, Rc, Arc);

impl<T: ToJson> ToJson for Option<T> {
    fn write_json(&self, out: &mut Vec<u8>) {
        match self {
            Some(value) => value.write_json(out),
            None => out.extend_from_slice(b"null"),
        }
    }
}

impl<T: FromJson> FromJson for Option<T> {
    fn from_json(parser: &mut Parser<'_>) -> Result<Self, Error> {
        if parser.parse_null()? {
            Ok(None)
        } else {
            T::from_json(parser).map(Some)
        }
    }

    fn missing() -> Option<Self> {
        Some(None)
    }
}

fn write_seq<'a, T: ToJson + 'a>(out: &mut Vec<u8>, items: impl Iterator<Item = &'a T>) {
    out.push(b'[');
    for (i, item) in items.enumerate() {
        if i > 0 {
            out.push(b',');
        }
        item.write_json(out);
    }
    out.push(b']');
}

impl<T: ToJson> ToJson for [T] {
    fn write_json(&self, out: &mut Vec<u8>) {
        write_seq(out, self.iter());
    }
}

impl<T: ToJson> ToJson for Vec<T> {
    fn write_json(&self, out: &mut Vec<u8>) {
        write_seq(out, self.iter());
    }
}

impl<T: ToJson, const N: usize> ToJson for [T; N] {
    fn write_json(&self, out: &mut Vec<u8>) {
        write_seq(out, self.iter());
    }
}

impl<T: FromJson> FromJson for Vec<T> {
    fn from_json(parser: &mut Parser<'_>) -> Result<Self, Error> {
        let mut items = Vec::new();
        let mut array = parser.array()?;
        while array.next(parser)? {
            parser.claim::<T>()?;
            items.push(T::from_json(parser)?);
        }
        Ok(items)
    }
}

fn write_map<'a, K, V>(out: &mut Vec<u8>, members: impl Iterator<Item = (&'a K, &'a V)>)
where
    K: AsRef<str> + 'a,
    V: ToJson + 'a,
{
    out.push(b'{');
    for (i, (key, value)) in members.enumerate() {
        if i > 0 {
            out.push(b',');
        }
        write_str(out, key.as_ref());
        out.push(b':');
        value.write_json(out);
    }
    out.push(b'}');
}

impl<K: AsRef<str>, V: ToJson> ToJson for BTreeMap<K, V> {
    fn write_json(&self, out: &mut Vec<u8>) {
        write_map(out, self.iter());
    }
}

impl<K: AsRef<str>, V: ToJson, S> ToJson for HashMap<K, V, S> {
    fn write_json(&self, out: &mut Vec<u8>) {
        write_map(out, self.iter());
    }
}

impl<V: FromJson> FromJson for BTreeMap<String, V> {
    fn from_json(parser: &mut Parser<'_>) -> Result<Self, Error> {
        let mut map = BTreeMap::new();
        let mut object = parser.object()?;
        while let Some(key) = object.next_key(parser)? {
            parser.claim::<(String, V)>()?;
            map.insert(key.into_owned(), V::from_json(parser)?);
        }
        Ok(map)
    }
}

impl<V: FromJson, S: BuildHasher + Default> FromJson for HashMap<String, V, S>
where
    String: Hash,
{
    fn from_json(parser: &mut Parser<'_>) -> Result<Self, Error> {
        let mut map = HashMap::default();
        let mut object = parser.object()?;
        while let Some(key) = object.next_key(parser)? {
            parser.claim::<(String, V)>()?;
            map.insert(key.into_owned(), V::from_json(parser)?);
        }
        Ok(map)
    }
}

macro_rules! tuples {
    ($(($($name:ident $idx:tt),+))*) => {$(
        impl<$($name: ToJson),+> ToJson for ($($name,)+) {
            fn write_json(&self, out: &mut Vec<u8>) {
                out.push(b'[');
                $(
                    if $idx > 0 {
                        out.push(b',');
                    }
                    self.$idx.write_json(out);
                )+
                out.push(b']');
            }
        }
    )*};
}

tuples! {
    (A 0)
    (A 0, B 1)
    (A 0, B 1, C 2)
    (A 0, B 1, C 2, D 3)
}
