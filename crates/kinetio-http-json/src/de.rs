use std::borrow::Cow;

/// Deepest nesting of arrays and objects the parser accepts.
pub const MAX_DEPTH: usize = 128;

/// The memory that the lists and maps of any document may take, however
/// short it is.
const MEMORY: usize = 16 << 20;

/// The memory that every byte of a document adds to [`MEMORY`]. Ordinary
/// documents need far less: a list of empty strings, for example, takes
/// eight times as much memory as text.
const MEMORY_PER_BYTE: usize = 64;

/// What went wrong while reading JSON.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ErrorKind {
    /// The input ended inside a value.
    UnexpectedEnd,
    /// A byte that cannot appear at this position.
    UnexpectedByte(u8),
    /// A number with invalid syntax.
    InvalidNumber,
    /// A number that does not fit the requested type.
    NumberOutOfRange,
    /// A bad escape sequence or lone surrogate in a string.
    InvalidEscape,
    /// A string containing invalid UTF-8 or an unescaped control character.
    InvalidString,
    /// Arrays and objects nested deeper than [`MAX_DEPTH`].
    TooDeep,
    /// Non-whitespace input after the value.
    TrailingData,
    /// The value has a different JSON type than the one requested.
    WrongType(&'static str),
    /// A required object field is absent.
    MissingField(&'static str),
    /// An object field appears twice.
    DuplicateField(&'static str),
    /// A string that is not one of an enum's variants.
    UnknownVariant,
    /// Lists and maps that take more memory than the [`Parser`] allows.
    Memory,
}

/// A JSON reading error and the byte offset where it was detected.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Error {
    kind: ErrorKind,
    offset: usize,
}

impl Error {
    /// Build an error.
    #[must_use]
    pub const fn new(kind: ErrorKind, offset: usize) -> Error {
        Error { kind, offset }
    }

    /// What went wrong.
    #[must_use]
    pub const fn kind(&self) -> ErrorKind {
        self.kind
    }

    /// Byte offset into the input.
    #[must_use]
    pub const fn offset(&self) -> usize {
        self.offset
    }
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.kind {
            ErrorKind::UnexpectedEnd => f.write_str("unexpected end of JSON input")?,
            ErrorKind::UnexpectedByte(b) => write!(f, "unexpected byte 0x{b:02x}")?,
            ErrorKind::InvalidNumber => f.write_str("invalid number")?,
            ErrorKind::NumberOutOfRange => f.write_str("number out of range")?,
            ErrorKind::InvalidEscape => f.write_str("invalid string escape")?,
            ErrorKind::InvalidString => f.write_str("invalid string")?,
            ErrorKind::TooDeep => f.write_str("JSON nested too deeply")?,
            ErrorKind::TrailingData => f.write_str("trailing data after JSON value")?,
            ErrorKind::WrongType(expected) => write!(f, "expected {expected}")?,
            ErrorKind::MissingField(name) => return write!(f, "missing field `{name}`"),
            ErrorKind::DuplicateField(name) => write!(f, "duplicate field `{name}`")?,
            ErrorKind::UnknownVariant => f.write_str("unknown variant")?,
            ErrorKind::Memory => f.write_str("arrays and objects take too much memory")?,
        }
        write!(f, " at byte {}", self.offset)
    }
}

impl std::error::Error for Error {}

/// A pull parser over JSON bytes.
///
/// [`crate::FromJson`] implementations call the `parse_*` methods for the
/// value they expect; nothing is read ahead and no tree is built.
///
/// An empty element of a list is three bytes of text but a whole struct in
/// memory, so the parser also bounds what the lists and maps read from it
/// take: 16 MiB plus 64 times the length of the input, or what
/// [`with_memory`](Parser::with_memory) sets. Past that, reading fails with
/// [`ErrorKind::Memory`].
#[derive(Debug, Clone)]
pub struct Parser<'a> {
    input: &'a [u8],
    pos: usize,
    depth: usize,
    /// The memory that lists and maps may still take.
    memory: usize,
}

impl<'a> Parser<'a> {
    /// Start parsing `input`.
    #[must_use]
    pub const fn new(input: &'a [u8]) -> Parser<'a> {
        Parser {
            input,
            pos: 0,
            depth: 0,
            memory: input
                .len()
                .saturating_mul(MEMORY_PER_BYTE)
                .saturating_add(MEMORY),
        }
    }

    /// Let the lists and maps read from here take up to `bytes` of memory,
    /// whatever the length of the input. Numbers and the text of strings
    /// are not counted: the length of the input bounds those.
    #[must_use]
    pub const fn with_memory(mut self, bytes: usize) -> Parser<'a> {
        self.memory = bytes;
        self
    }

    /// Count one `T` that goes into a list, a map or a box. The types here
    /// do this themselves; call it for each element before reading it when
    /// you collect them on your own.
    ///
    /// # Errors
    /// [`ErrorKind::Memory`] if lists and maps would now take more memory
    /// than they may.
    pub fn claim<T>(&mut self) -> Result<(), Error> {
        let size = size_of::<T>();
        // Numbers are free: they take at most eight bytes here and at least
        // one in the input.
        if size > size_of::<u64>() {
            self.memory = self
                .memory
                .checked_sub(size)
                .ok_or(self.error(ErrorKind::Memory))?;
        }
        Ok(())
    }

    /// An error of `kind` at the current position.
    #[must_use]
    pub const fn error(&self, kind: ErrorKind) -> Error {
        Error::new(kind, self.pos)
    }

    /// Check that only whitespace remains.
    ///
    /// # Errors
    /// [`ErrorKind::TrailingData`] otherwise.
    pub fn finish(&mut self) -> Result<(), Error> {
        self.skip_ws();
        match self.input.get(self.pos) {
            None => Ok(()),
            Some(_) => Err(self.error(ErrorKind::TrailingData)),
        }
    }

    fn skip_ws(&mut self) {
        while let Some(b' ' | b'\t' | b'\n' | b'\r') = self.input.get(self.pos) {
            self.pos += 1;
        }
    }

    /// The next non-whitespace byte, without consuming it.
    ///
    /// # Errors
    /// [`ErrorKind::UnexpectedEnd`] at the end of input.
    pub fn peek(&mut self) -> Result<u8, Error> {
        self.skip_ws();
        self.input
            .get(self.pos)
            .copied()
            .ok_or(self.error(ErrorKind::UnexpectedEnd))
    }

    fn unexpected(&mut self) -> Error {
        match self.peek() {
            Ok(b) => self.error(ErrorKind::UnexpectedByte(b)),
            Err(e) => e,
        }
    }

    fn wrong_type(&mut self, expected: &'static str) -> Error {
        match self.peek() {
            Ok(_) => self.error(ErrorKind::WrongType(expected)),
            Err(e) => e,
        }
    }

    fn eat_literal(&mut self, literal: &[u8]) -> bool {
        let end = self.pos + literal.len();
        if self.input.get(self.pos..end) == Some(literal) {
            self.pos = end;
            true
        } else {
            false
        }
    }

    /// Consume `null` if it is next. Returns whether it was.
    ///
    /// # Errors
    /// At the end of input.
    pub fn parse_null(&mut self) -> Result<bool, Error> {
        if self.peek()? == b'n' {
            if self.eat_literal(b"null") {
                return Ok(true);
            }
            return Err(self.unexpected());
        }
        Ok(false)
    }

    /// Read `true` or `false`.
    ///
    /// # Errors
    /// If the next value is not a boolean.
    pub fn parse_bool(&mut self) -> Result<bool, Error> {
        self.skip_ws();
        if self.eat_literal(b"true") {
            Ok(true)
        } else if self.eat_literal(b"false") {
            Ok(false)
        } else {
            Err(self.wrong_type("a boolean"))
        }
    }

    /// Scan one number token, checking the RFC 8259 grammar. Returns its
    /// text and whether it is an integer (no fraction or exponent).
    fn scan_number(&mut self) -> Result<(&'a [u8], bool), Error> {
        self.skip_ws();
        let start = self.pos;
        let at = |p: usize| self.input.get(p).copied();
        let mut p = start;
        if at(p) == Some(b'-') {
            p += 1;
        }
        match at(p) {
            Some(b'0') => p += 1,
            Some(b'1'..=b'9') => {
                while at(p).is_some_and(|b| b.is_ascii_digit()) {
                    p += 1;
                }
            }
            _ if p == start => return Err(self.wrong_type("a number")),
            _ => return Err(Error::new(ErrorKind::InvalidNumber, p)),
        }
        let mut integer = true;
        if at(p) == Some(b'.') {
            integer = false;
            p += 1;
            if !at(p).is_some_and(|b| b.is_ascii_digit()) {
                return Err(Error::new(ErrorKind::InvalidNumber, p));
            }
            while at(p).is_some_and(|b| b.is_ascii_digit()) {
                p += 1;
            }
        }
        if let Some(b'e' | b'E') = at(p) {
            integer = false;
            p += 1;
            if let Some(b'+' | b'-') = at(p) {
                p += 1;
            }
            if !at(p).is_some_and(|b| b.is_ascii_digit()) {
                return Err(Error::new(ErrorKind::InvalidNumber, p));
            }
            while at(p).is_some_and(|b| b.is_ascii_digit()) {
                p += 1;
            }
        }
        // A digit here means a leading zero such as `012`.
        if at(p).is_some_and(|b| b.is_ascii_digit()) {
            return Err(Error::new(ErrorKind::InvalidNumber, p));
        }
        let text = self.input.get(start..p).unwrap_or(&[]);
        self.pos = p;
        Ok((text, integer))
    }

    /// Read an integer that fits `i64`. Fractions and exponents are
    /// rejected rather than rounded.
    ///
    /// # Errors
    /// If the next value is not such a number.
    pub fn parse_i64(&mut self) -> Result<i64, Error> {
        let start = self.pos;
        let (text, integer) = self.scan_number()?;
        let out_of_range = Error::new(ErrorKind::NumberOutOfRange, start);
        if !integer {
            return Err(out_of_range);
        }
        let (negative, digits) = match text.split_first() {
            Some((b'-', rest)) => (true, rest),
            _ => (false, text),
        };
        // Accumulate negatively so that i64::MIN parses.
        let mut n: i64 = 0;
        for &d in digits {
            n = n
                .checked_mul(10)
                .and_then(|n| n.checked_sub(i64::from(d - b'0')))
                .ok_or(out_of_range)?;
        }
        if negative {
            Ok(n)
        } else {
            n.checked_neg().ok_or(out_of_range)
        }
    }

    /// Read a non-negative integer that fits `u64`.
    ///
    /// # Errors
    /// If the next value is not such a number.
    pub fn parse_u64(&mut self) -> Result<u64, Error> {
        let start = self.pos;
        let (text, integer) = self.scan_number()?;
        let out_of_range = Error::new(ErrorKind::NumberOutOfRange, start);
        if !integer || text.first() == Some(&b'-') {
            return Err(out_of_range);
        }
        let mut n: u64 = 0;
        for &d in text {
            n = n
                .checked_mul(10)
                .and_then(|n| n.checked_add(u64::from(d - b'0')))
                .ok_or(out_of_range)?;
        }
        Ok(n)
    }

    /// Read any number as `f64`.
    ///
    /// # Errors
    /// If the next value is not a number, or is too large for `f64`.
    pub fn parse_f64(&mut self) -> Result<f64, Error> {
        let start = self.pos;
        let (text, _) = self.scan_number()?;
        let value = std::str::from_utf8(text)
            .ok()
            .and_then(|t| t.parse::<f64>().ok())
            .filter(|v| v.is_finite());
        value.ok_or(Error::new(ErrorKind::NumberOutOfRange, start))
    }

    /// Read one number token and return its text as written, for callers
    /// with their own number rules (protobuf's JSON mapping accepts `1e2`
    /// for an integer field, for example).
    ///
    /// # Errors
    /// If the next value is not a number.
    pub fn parse_number_text(&mut self) -> Result<&'a str, Error> {
        let start = self.pos;
        let (text, _) = self.scan_number()?;
        // The grammar admits ASCII only.
        std::str::from_utf8(text).map_err(|_| Error::new(ErrorKind::InvalidNumber, start))
    }

    /// Read a number, keeping integers exact.
    pub(crate) fn parse_number(&mut self) -> Result<crate::Number, Error> {
        let start = self.pos;
        let (text, integer) = {
            let saved = self.pos;
            let scanned = self.scan_number()?;
            self.pos = saved;
            scanned
        };
        if integer {
            let negative = text.first() == Some(&b'-');
            if negative {
                if let Ok(n) = self.parse_i64() {
                    return Ok(crate::Number::Int(n));
                }
            } else if let Ok(n) = self.parse_u64() {
                return Ok(crate::Number::UInt(n));
            }
            self.pos = start;
        }
        self.parse_f64().map(crate::Number::Float)
    }

    /// Read a string. Borrows from the input when it has no escapes.
    ///
    /// # Errors
    /// If the next value is not a valid string.
    pub fn parse_str(&mut self) -> Result<Cow<'a, str>, Error> {
        if self.peek()? != b'"' {
            return Err(self.wrong_type("a string"));
        }
        self.pos += 1;
        let start = self.pos;
        let mut owned: Option<String> = None;
        let mut run_start = start;
        loop {
            let byte = self
                .input
                .get(self.pos)
                .copied()
                .ok_or(self.error(ErrorKind::UnexpectedEnd))?;
            match byte {
                b'"' => {
                    let run = self.run(run_start)?;
                    self.pos += 1;
                    return Ok(match owned {
                        Some(mut s) => {
                            s.push_str(run);
                            Cow::Owned(s)
                        }
                        None => Cow::Borrowed(run),
                    });
                }
                b'\\' => {
                    let run = self.run(run_start)?;
                    let s = owned.get_or_insert_with(String::new);
                    s.push_str(run);
                    self.pos += 1;
                    let c = self.parse_escape()?;
                    s.push(c);
                    run_start = self.pos;
                }
                0x00..=0x1f => return Err(self.error(ErrorKind::InvalidString)),
                _ => self.pos += 1,
            }
        }
    }

    /// The unescaped text from `from` to the current position.
    fn run(&self, from: usize) -> Result<&'a str, Error> {
        self.input
            .get(from..self.pos)
            .and_then(|bytes| std::str::from_utf8(bytes).ok())
            .ok_or(Error::new(ErrorKind::InvalidString, from))
    }

    /// Decode the escape after a backslash.
    fn parse_escape(&mut self) -> Result<char, Error> {
        let bad = self.error(ErrorKind::InvalidEscape);
        let byte = self.input.get(self.pos).copied().ok_or(bad)?;
        self.pos += 1;
        Ok(match byte {
            b'"' => '"',
            b'\\' => '\\',
            b'/' => '/',
            b'b' => '\u{08}',
            b'f' => '\u{0c}',
            b'n' => '\n',
            b'r' => '\r',
            b't' => '\t',
            b'u' => {
                let first = self.parse_hex4().ok_or(bad)?;
                let code = match first {
                    0xD800..=0xDBFF => {
                        // A high surrogate must be followed by `\uDC00..DFFF`.
                        if !self.eat_literal(b"\\u") {
                            return Err(bad);
                        }
                        let second = self.parse_hex4().ok_or(bad)?;
                        if !(0xDC00..=0xDFFF).contains(&second) {
                            return Err(bad);
                        }
                        0x10000 + ((first - 0xD800) << 10) + (second - 0xDC00)
                    }
                    0xDC00..=0xDFFF => return Err(bad),
                    other => other,
                };
                char::from_u32(code).ok_or(bad)?
            }
            _ => return Err(bad),
        })
    }

    fn parse_hex4(&mut self) -> Option<u32> {
        let digits = self.input.get(self.pos..self.pos + 4)?;
        let mut value = 0u32;
        for &d in digits {
            value = (value << 4) | (d as char).to_digit(16)?;
        }
        self.pos += 4;
        Some(value)
    }

    fn descend(&mut self) -> Result<(), Error> {
        if self.depth >= MAX_DEPTH {
            return Err(self.error(ErrorKind::TooDeep));
        }
        self.depth += 1;
        Ok(())
    }

    /// Begin reading an array.
    ///
    /// # Errors
    /// If the next value is not an array or nesting is too deep.
    pub fn array(&mut self) -> Result<ArrayReader, Error> {
        if self.peek()? != b'[' {
            return Err(self.wrong_type("an array"));
        }
        self.descend()?;
        self.pos += 1;
        Ok(ArrayReader { first: true })
    }

    /// Begin reading an object.
    ///
    /// # Errors
    /// If the next value is not an object or nesting is too deep.
    pub fn object(&mut self) -> Result<ObjectReader, Error> {
        if self.peek()? != b'{' {
            return Err(self.wrong_type("an object"));
        }
        self.descend()?;
        self.pos += 1;
        Ok(ObjectReader { first: true })
    }

    /// Step to the next member of an array or object: consume the closing
    /// byte (returning `false`) or the separating comma (returning `true`).
    fn next_member(&mut self, first: &mut bool, close: u8) -> Result<bool, Error> {
        let byte = self.peek()?;
        if byte == close {
            self.pos += 1;
            self.depth = self.depth.saturating_sub(1);
            return Ok(false);
        }
        if *first {
            *first = false;
            return Ok(true);
        }
        if byte != b',' {
            return Err(self.unexpected());
        }
        self.pos += 1;
        // A closing byte right after a comma is a trailing comma.
        if self.peek()? == close {
            return Err(self.unexpected());
        }
        Ok(true)
    }

    /// Skip one value of any type, validating it.
    ///
    /// # Errors
    /// If the value is not valid JSON.
    pub fn skip_value(&mut self) -> Result<(), Error> {
        match self.peek()? {
            b'"' => self.parse_str().map(drop),
            b't' | b'f' => self.parse_bool().map(drop),
            b'n' => self.parse_null().map(drop),
            b'-' | b'0'..=b'9' => self.scan_number().map(drop),
            b'[' => {
                let mut array = self.array()?;
                while array.next(self)? {
                    self.skip_value()?;
                }
                Ok(())
            }
            b'{' => {
                let mut object = self.object()?;
                while object.next_key(self)?.is_some() {
                    self.skip_value()?;
                }
                Ok(())
            }
            _ => Err(self.unexpected()),
        }
    }
}

/// Iterates the elements of an array; see [`Parser::array`].
#[derive(Debug)]
pub struct ArrayReader {
    first: bool,
}

impl ArrayReader {
    /// Whether another element follows. When `true`, read it from `parser`
    /// before calling this again.
    ///
    /// # Errors
    /// If the array is malformed.
    pub fn next(&mut self, parser: &mut Parser<'_>) -> Result<bool, Error> {
        parser.next_member(&mut self.first, b']')
    }
}

/// Iterates the members of an object; see [`Parser::object`].
#[derive(Debug)]
pub struct ObjectReader {
    first: bool,
}

impl ObjectReader {
    /// The next key, or `None` at the end of the object. After a key, read
    /// its value from `parser` before calling this again.
    ///
    /// # Errors
    /// If the object is malformed.
    pub fn next_key<'a>(&mut self, parser: &mut Parser<'a>) -> Result<Option<Cow<'a, str>>, Error> {
        if !parser.next_member(&mut self.first, b'}')? {
            return Ok(None);
        }
        let key = parser.parse_str()?;
        if parser.peek()? != b':' {
            return Err(parser.unexpected());
        }
        parser.pos += 1;
        Ok(Some(key))
    }
}
