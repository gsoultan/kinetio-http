//! Reading and writing TLS's length-prefixed structures.

/// A cursor over a TLS structure. Every method returns `None` when the
/// input is too short.
#[derive(Clone, Copy)]
pub(crate) struct Parser<'a> {
    rest: &'a [u8],
}

impl<'a> Parser<'a> {
    pub(crate) fn new(data: &'a [u8]) -> Parser<'a> {
        Parser { rest: data }
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.rest.is_empty()
    }

    pub(crate) fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let (head, rest) = self.rest.split_at_checked(n)?;
        self.rest = rest;
        Some(head)
    }

    pub(crate) fn u8(&mut self) -> Option<u8> {
        self.take(1)?.first().copied()
    }

    pub(crate) fn u16(&mut self) -> Option<u16> {
        let (bytes, rest) = self.rest.split_first_chunk::<2>()?;
        self.rest = rest;
        Some(u16::from_be_bytes(*bytes))
    }

    /// A vector with a one-byte length.
    pub(crate) fn vec8(&mut self) -> Option<Parser<'a>> {
        let len = usize::from(self.u8()?);
        self.take(len).map(Parser::new)
    }

    /// A vector with a two-byte length.
    pub(crate) fn vec16(&mut self) -> Option<Parser<'a>> {
        let len = usize::from(self.u16()?);
        self.take(len).map(Parser::new)
    }

    pub(crate) fn rest(self) -> &'a [u8] {
        self.rest
    }
}

/// Append a vector with a length prefix of `width` bytes, its contents
/// written by `fill`.
pub(crate) fn with_len(out: &mut Vec<u8>, width: usize, fill: impl FnOnce(&mut Vec<u8>)) {
    let at = out.len();
    out.resize(at + width, 0);
    fill(out);
    let len = (out.len() - at - width).to_be_bytes();
    let digits = len.get(len.len() - width..).unwrap_or(&[]);
    if let Some(slot) = out.get_mut(at..at + width) {
        slot.copy_from_slice(digits);
    }
}
