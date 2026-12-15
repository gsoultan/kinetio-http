//! Bits in the order DEFLATE packs them: least significant first.

/// Appends bits to a byte vector.
pub(crate) struct BitWriter<'a> {
    out: &'a mut Vec<u8>,
    hold: u64,
    held: u32,
}

impl<'a> BitWriter<'a> {
    pub(crate) fn new(out: &'a mut Vec<u8>) -> BitWriter<'a> {
        BitWriter {
            out,
            hold: 0,
            held: 0,
        }
    }

    /// Append the low `count` bits of `value`; `count` is at most 32.
    #[inline]
    pub(crate) fn put(&mut self, value: u32, count: u32) {
        self.hold |= u64::from(value) << self.held;
        self.held += count;
        if self.held >= 32 {
            self.out
                .extend_from_slice(&(self.hold as u32).to_le_bytes());
            self.hold >>= 32;
            self.held -= 32;
        }
    }

    /// Pad with zero bits to the next whole byte.
    pub(crate) fn align(&mut self) {
        while self.held >= 8 {
            self.out.push(self.hold as u8);
            self.hold >>= 8;
            self.held -= 8;
        }
        if self.held > 0 {
            self.out.push(self.hold as u8);
            self.hold = 0;
            self.held = 0;
        }
    }

    /// Append whole bytes; the writer must be aligned.
    pub(crate) fn bytes(&mut self, bytes: &[u8]) {
        self.out.extend_from_slice(bytes);
    }
}

/// Reads bits from a byte slice. Reading past the end yields zeros and
/// sets [`BitReader::overrun`], which the caller checks once it has a
/// whole symbol.
pub(crate) struct BitReader<'a> {
    input: &'a [u8],
    at: usize,
    hold: u64,
    held: u32,
    /// Bits handed out that the input did not contain.
    missing: u32,
}

impl<'a> BitReader<'a> {
    pub(crate) fn new(input: &'a [u8]) -> BitReader<'a> {
        BitReader {
            input,
            at: 0,
            hold: 0,
            held: 0,
            missing: 0,
        }
    }

    #[inline]
    fn refill(&mut self) {
        while self.held <= 56 {
            match self.input.get(self.at) {
                Some(&byte) => {
                    self.hold |= u64::from(byte) << self.held;
                    self.at += 1;
                }
                None => self.missing += 8,
            }
            self.held += 8;
        }
    }

    /// Look at the next `count` bits (at most 32) without taking them.
    #[inline]
    pub(crate) fn peek(&mut self, count: u32) -> u32 {
        if self.held < count {
            self.refill();
        }
        (self.hold & ((1u64 << count) - 1)) as u32
    }

    /// Take `count` bits that were looked at.
    #[inline]
    pub(crate) fn skip(&mut self, count: u32) {
        self.hold >>= count;
        self.held = self.held.saturating_sub(count);
    }

    /// Take the next `count` bits (at most 32).
    #[inline]
    pub(crate) fn take(&mut self, count: u32) -> u32 {
        let value = self.peek(count);
        self.skip(count);
        value
    }

    /// Whether bits were taken that the input did not contain.
    pub(crate) fn overrun(&self) -> bool {
        self.missing > self.held
    }

    /// Drop the bits up to the next byte boundary.
    pub(crate) fn align(&mut self) {
        self.skip(self.held % 8);
    }

    /// Take `count` whole bytes; the reader must be aligned.
    pub(crate) fn bytes(&mut self, count: usize) -> Option<&'a [u8]> {
        let start = self.consumed();
        let bytes = self.input.get(start..start.checked_add(count)?)?;
        self.at = start + count;
        self.hold = 0;
        self.held = 0;
        self.missing = 0;
        Some(bytes)
    }

    /// Bytes of input used so far, counting a partly used byte as used.
    pub(crate) fn consumed(&self) -> usize {
        let unread = (self.held.saturating_sub(self.missing) / 8) as usize;
        self.at - unread.min(self.at)
    }
}
