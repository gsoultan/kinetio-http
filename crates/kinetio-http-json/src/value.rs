use crate::de::{Error, Parser};
use crate::ser::{write_display, write_f64, write_str};
use crate::{FromJson, ToJson};

/// A JSON number. Integers that fit 64 bits are kept exact.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Number {
    /// A negative integer.
    Int(i64),
    /// A non-negative integer.
    UInt(u64),
    /// Anything with a fraction or exponent, or too large for 64 bits.
    Float(f64),
}

impl Number {
    /// The number as `f64` (large integers lose precision).
    #[must_use]
    pub fn as_f64(self) -> f64 {
        match self {
            Number::Int(n) => n as f64,
            Number::UInt(n) => n as f64,
            Number::Float(n) => n,
        }
    }

    /// The number as `i64`, if it is an integer in range.
    #[must_use]
    pub fn as_i64(self) -> Option<i64> {
        match self {
            Number::Int(n) => Some(n),
            Number::UInt(n) => i64::try_from(n).ok(),
            Number::Float(_) => None,
        }
    }

    /// The number as `u64`, if it is a non-negative integer.
    #[must_use]
    pub fn as_u64(self) -> Option<u64> {
        match self {
            Number::UInt(n) => Some(n),
            Number::Int(n) => u64::try_from(n).ok(),
            Number::Float(_) => None,
        }
    }
}

/// Any JSON value. Objects keep their members in input order.
#[derive(Clone, Debug, PartialEq, Default)]
pub enum Value {
    /// `null`
    #[default]
    Null,
    /// `true` or `false`
    Bool(bool),
    /// A number.
    Number(Number),
    /// A string.
    String(String),
    /// An array.
    Array(Vec<Value>),
    /// An object, as `(key, value)` pairs in input order.
    Object(Vec<(String, Value)>),
}

impl Value {
    /// The member `key` of an object (the last one, if repeated).
    #[must_use]
    pub fn get(&self, key: &str) -> Option<&Value> {
        match self {
            Value::Object(members) => members.iter().rev().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }

    /// The string, if this is one.
    #[must_use]
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Value::String(s) => Some(s),
            _ => None,
        }
    }

    /// The boolean, if this is one.
    #[must_use]
    pub const fn as_bool(&self) -> Option<bool> {
        match self {
            Value::Bool(b) => Some(*b),
            _ => None,
        }
    }

    /// The number, if this is one.
    #[must_use]
    pub const fn as_number(&self) -> Option<Number> {
        match self {
            Value::Number(n) => Some(*n),
            _ => None,
        }
    }

    /// The elements, if this is an array.
    #[must_use]
    pub fn as_array(&self) -> Option<&[Value]> {
        match self {
            Value::Array(items) => Some(items),
            _ => None,
        }
    }

    /// Whether this is `null`.
    #[must_use]
    pub const fn is_null(&self) -> bool {
        matches!(self, Value::Null)
    }
}

impl ToJson for Value {
    fn write_json(&self, out: &mut Vec<u8>) {
        // Iterative, so a deep tree built in code cannot overflow the stack.
        enum Step<'v> {
            Value(&'v Value),
            Key(&'v str),
            Byte(u8),
        }
        let mut stack = vec![Step::Value(self)];
        while let Some(step) = stack.pop() {
            match step {
                Step::Byte(b) => out.push(b),
                Step::Key(key) => {
                    write_str(out, key);
                    out.push(b':');
                }
                Step::Value(Value::Null) => out.extend_from_slice(b"null"),
                Step::Value(Value::Bool(true)) => out.extend_from_slice(b"true"),
                Step::Value(Value::Bool(false)) => out.extend_from_slice(b"false"),
                Step::Value(Value::Number(Number::Int(n))) => write_display(out, n),
                Step::Value(Value::Number(Number::UInt(n))) => write_display(out, n),
                Step::Value(Value::Number(Number::Float(n))) => write_f64(out, *n),
                Step::Value(Value::String(s)) => write_str(out, s),
                Step::Value(Value::Array(items)) => {
                    out.push(b'[');
                    stack.push(Step::Byte(b']'));
                    for (i, item) in items.iter().enumerate().rev() {
                        stack.push(Step::Value(item));
                        if i > 0 {
                            stack.push(Step::Byte(b','));
                        }
                    }
                }
                Step::Value(Value::Object(members)) => {
                    out.push(b'{');
                    stack.push(Step::Byte(b'}'));
                    for (i, (key, value)) in members.iter().enumerate().rev() {
                        stack.push(Step::Value(value));
                        stack.push(Step::Key(key));
                        if i > 0 {
                            stack.push(Step::Byte(b','));
                        }
                    }
                }
            }
        }
    }
}

impl FromJson for Value {
    fn from_json(parser: &mut Parser<'_>) -> Result<Self, Error> {
        // Recursion is bounded by the parser's depth limit.
        Ok(match parser.peek()? {
            b'n' => {
                parser.parse_null()?;
                Value::Null
            }
            b't' | b'f' => Value::Bool(parser.parse_bool()?),
            b'"' => Value::String(parser.parse_str()?.into_owned()),
            b'[' => {
                let mut items = Vec::new();
                let mut array = parser.array()?;
                while array.next(parser)? {
                    parser.claim::<Value>()?;
                    items.push(Value::from_json(parser)?);
                }
                Value::Array(items)
            }
            b'{' => {
                let mut members = Vec::new();
                let mut object = parser.object()?;
                while let Some(key) = object.next_key(parser)? {
                    parser.claim::<(String, Value)>()?;
                    members.push((key.into_owned(), Value::from_json(parser)?));
                }
                Value::Object(members)
            }
            _ => Value::Number(parser.parse_number()?),
        })
    }

    fn missing() -> Option<Self> {
        Some(Value::Null)
    }
}
