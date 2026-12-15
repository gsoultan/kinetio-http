//! A reader for the small part of DER (X.690) that keys and signatures
//! use.

/// The input is not the DER that was expected.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DerError;

impl std::fmt::Display for DerError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("malformed DER")
    }
}

impl std::error::Error for DerError {}

/// Tags of the types read here.
pub mod tag {
    #![allow(missing_docs)]
    pub const INTEGER: u8 = 0x02;
    pub const BIT_STRING: u8 = 0x03;
    pub const OCTET_STRING: u8 = 0x04;
    pub const OID: u8 = 0x06;
    pub const SEQUENCE: u8 = 0x30;
}

/// A cursor over DER-encoded values.
#[derive(Clone, Copy, Debug)]
pub struct Reader<'a> {
    rest: &'a [u8],
}

impl<'a> Reader<'a> {
    /// Read from `data`.
    #[must_use]
    pub fn new(data: &'a [u8]) -> Reader<'a> {
        Reader { rest: data }
    }

    /// Whether everything has been read.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.rest.is_empty()
    }

    /// The tag of the next value, without consuming it.
    #[must_use]
    pub fn peek_tag(&self) -> Option<u8> {
        self.rest.first().copied()
    }

    /// The next value: its tag and contents.
    ///
    /// # Errors
    /// If the input ends early or a length is not in its shortest form.
    pub fn any(&mut self) -> Result<(u8, &'a [u8]), DerError> {
        let (&[tag, first], rest) = self.rest.split_first_chunk::<2>().ok_or(DerError)?;
        // Multi-byte tags do not occur in what we read.
        if tag & 0x1f == 0x1f {
            return Err(DerError);
        }
        let (len, rest) = if first < 0x80 {
            (usize::from(first), rest)
        } else {
            let count = usize::from(first & 0x7f);
            if count == 0 || count > 4 {
                return Err(DerError);
            }
            let (digits, rest) = rest.split_at_checked(count).ok_or(DerError)?;
            let len = digits
                .iter()
                .fold(0usize, |acc, &b| (acc << 8) | usize::from(b));
            // DER demands the shortest encoding of a length.
            if len < 0x80 || digits.first() == Some(&0) {
                return Err(DerError);
            }
            (len, rest)
        };
        let (value, rest) = rest.split_at_checked(len).ok_or(DerError)?;
        self.rest = rest;
        Ok((tag, value))
    }

    /// The next value, which must have tag `tag`.
    ///
    /// # Errors
    /// If it does not.
    pub fn expect(&mut self, tag: u8) -> Result<&'a [u8], DerError> {
        match self.any()? {
            (found, value) if found == tag => Ok(value),
            _ => Err(DerError),
        }
    }

    /// The next value, a SEQUENCE, as a reader over its contents.
    ///
    /// # Errors
    /// If the next value is not a SEQUENCE.
    pub fn sequence(&mut self) -> Result<Reader<'a>, DerError> {
        self.expect(tag::SEQUENCE).map(Reader::new)
    }

    /// The next value, a non-negative INTEGER, as big-endian digits with
    /// no leading zeros.
    ///
    /// # Errors
    /// If the next value is not a minimally encoded non-negative INTEGER.
    pub fn unsigned_integer(&mut self) -> Result<&'a [u8], DerError> {
        match self.expect(tag::INTEGER)? {
            [] => Err(DerError),
            [first, ..] if first & 0x80 != 0 => Err(DerError),
            [0] => Ok(&[]),
            [0, rest @ ..] => match rest.first() {
                Some(next) if next & 0x80 != 0 => Ok(rest),
                _ => Err(DerError),
            },
            digits => Ok(digits),
        }
    }
}
