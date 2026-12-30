//! Varints, keys and the reader.

/// How deep messages may nest before decoding gives up, so hostile input
/// cannot overflow the stack.
const MAX_DEPTH: u32 = 100;

/// The memory that the lists and maps of any message may take, however
/// short it is.
const MEMORY: usize = 16 << 20;

/// The memory that every byte of a message adds to [`MEMORY`]. Ordinary
/// messages need far less: a list of empty strings, for example, takes
/// twelve times as much memory as bytes on the wire.
const MEMORY_PER_BYTE: usize = 64;

/// The wire type in a field key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WireType {
    /// A varint.
    Varint = 0,
    /// Eight little-endian bytes.
    Fixed64 = 1,
    /// A varint length, then that many bytes.
    Len = 2,
    /// The start of a group (a deprecated proto2 feature; only skipped).
    StartGroup = 3,
    /// The end of a group.
    EndGroup = 4,
    /// Four little-endian bytes.
    Fixed32 = 5,
}

/// Why a message could not be decoded.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum DecodeError {
    /// The input ends inside a field.
    Truncated,
    /// A varint longer than ten bytes or overflowing 64 bits.
    Varint,
    /// A field key with tag zero or an undefined wire type.
    Key,
    /// A field arrived with a wire type its declared type cannot have.
    WireType,
    /// A string field that is not UTF-8.
    Utf8,
    /// Messages nested more than 100 deep.
    Depth,
    /// An end-group key without its start.
    Group,
    /// Lists and maps that take more memory than the [`Reader`] allows.
    Memory,
}

impl std::fmt::Display for DecodeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            DecodeError::Truncated => "truncated protobuf message",
            DecodeError::Varint => "invalid varint",
            DecodeError::Key => "invalid field key",
            DecodeError::WireType => "unexpected wire type",
            DecodeError::Utf8 => "string field is not UTF-8",
            DecodeError::Depth => "message nesting too deep",
            DecodeError::Group => "unbalanced group",
            DecodeError::Memory => "lists and maps take too much memory",
        })
    }
}

impl std::error::Error for DecodeError {}

/// Append `value` as a varint.
pub fn put_varint(out: &mut Vec<u8>, mut value: u64) {
    while value >= 0x80 {
        out.push(value as u8 | 0x80);
        value >>= 7;
    }
    out.push(value as u8);
}

/// Append the key of field `tag`.
pub fn put_key(out: &mut Vec<u8>, tag: u32, wire: WireType) {
    put_varint(out, u64::from(tag) << 3 | wire as u64);
}

/// Append what `write` produces, preceded by its length as a varint.
///
/// The length is not known until the content is written, so one byte is
/// set aside for it (enough below 128 bytes) and the content is shifted if
/// it needs more.
pub fn put_len_prefixed(out: &mut Vec<u8>, write: impl FnOnce(&mut Vec<u8>)) {
    let at = out.len();
    out.push(0);
    write(out);
    let len = out.len() - at - 1;
    if let (true, Some(slot)) = (len < 0x80, out.get_mut(at)) {
        *slot = len as u8;
        return;
    }
    let mut prefix = Vec::with_capacity(5);
    put_varint(&mut prefix, len as u64);
    out.splice(at..=at, prefix);
}

/// Reads fields from a buffer.
///
/// An empty element of a list is two bytes of a message but a whole struct
/// in memory, so the reader also bounds what the lists and maps read from
/// it take: 16 MiB plus 64 times the length of the message, or what
/// [`with_memory`](Reader::with_memory) sets. Past that, reading fails with
/// [`DecodeError::Memory`].
#[derive(Clone, Debug)]
pub struct Reader<'a> {
    buf: &'a [u8],
    depth: u32,
    /// The memory that lists and maps may still take.
    memory: usize,
}

impl<'a> Reader<'a> {
    /// A reader over a whole message.
    #[must_use]
    pub fn new(buf: &'a [u8]) -> Reader<'a> {
        Reader {
            buf,
            depth: 0,
            memory: buf
                .len()
                .saturating_mul(MEMORY_PER_BYTE)
                .saturating_add(MEMORY),
        }
    }

    /// Let the lists and maps read from here take up to `bytes` of memory,
    /// whatever the length of the message. Packed numbers, text and bytes
    /// are not counted: the length of the message bounds those.
    #[must_use]
    pub fn with_memory(mut self, bytes: usize) -> Reader<'a> {
        self.memory = bytes;
        self
    }

    /// Count one `T` that goes into a list, a map or a box. The functions
    /// in [`field`](crate::field) do this themselves; call it for each
    /// element before reading it when you collect them on your own.
    ///
    /// # Errors
    /// [`DecodeError::Memory`] if lists and maps would now take more memory
    /// than they may.
    pub fn claim<T>(&mut self) -> Result<(), DecodeError> {
        let size = size_of::<T>();
        // Numbers are free: they take at most eight bytes here and at least
        // one in the message.
        if size > size_of::<u64>() {
            self.memory = self.memory.checked_sub(size).ok_or(DecodeError::Memory)?;
        }
        Ok(())
    }

    /// Whether everything has been read.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }

    /// What has not been read yet.
    #[must_use]
    pub fn rest(&self) -> &'a [u8] {
        self.buf
    }

    /// How many numbers of a wire type are packed in what has not been
    /// read yet.
    pub(crate) fn packed(&self, wire: WireType) -> usize {
        match wire {
            // Only the last byte of a varint has its high bit off.
            WireType::Varint => self.buf.iter().filter(|&&byte| byte < 0x80).count(),
            WireType::Fixed64 => self.buf.len() / 8,
            WireType::Fixed32 => self.buf.len() / 4,
            WireType::Len | WireType::StartGroup | WireType::EndGroup => 0,
        }
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8], DecodeError> {
        let (head, rest) = self.buf.split_at_checked(n).ok_or(DecodeError::Truncated)?;
        self.buf = rest;
        Ok(head)
    }

    /// Read a varint.
    ///
    /// # Errors
    /// If it is truncated or does not fit in 64 bits.
    pub fn varint(&mut self) -> Result<u64, DecodeError> {
        let mut value = 0u64;
        for (i, &byte) in self.buf.iter().enumerate().take(10) {
            // The tenth byte holds the 64th bit and nothing else.
            if i == 9 && byte > 1 {
                return Err(DecodeError::Varint);
            }
            value |= u64::from(byte & 0x7f) << (7 * i);
            if byte & 0x80 == 0 {
                self.buf = self.buf.get(i + 1..).unwrap_or(&[]);
                return Ok(value);
            }
        }
        Err(if self.buf.len() >= 10 {
            DecodeError::Varint
        } else {
            DecodeError::Truncated
        })
    }

    /// Read a field key: its tag and wire type.
    ///
    /// # Errors
    /// If the key is malformed.
    pub fn key(&mut self) -> Result<(u32, WireType), DecodeError> {
        let key = self.varint()?;
        let tag = u32::try_from(key >> 3).map_err(|_| DecodeError::Key)?;
        let wire = match key & 7 {
            0 => WireType::Varint,
            1 => WireType::Fixed64,
            2 => WireType::Len,
            3 => WireType::StartGroup,
            4 => WireType::EndGroup,
            5 => WireType::Fixed32,
            _ => return Err(DecodeError::Key),
        };
        if tag == 0 {
            return Err(DecodeError::Key);
        }
        Ok((tag, wire))
    }

    /// Read four bytes.
    ///
    /// # Errors
    /// If fewer remain.
    pub fn fixed32(&mut self) -> Result<[u8; 4], DecodeError> {
        self.take(4)?.try_into().map_err(|_| DecodeError::Truncated)
    }

    /// Read eight bytes.
    ///
    /// # Errors
    /// If fewer remain.
    pub fn fixed64(&mut self) -> Result<[u8; 8], DecodeError> {
        self.take(8)?.try_into().map_err(|_| DecodeError::Truncated)
    }

    /// Read a length-delimited value.
    ///
    /// # Errors
    /// If the length is malformed or runs past the end.
    pub fn bytes(&mut self) -> Result<&'a [u8], DecodeError> {
        let len = usize::try_from(self.varint()?).map_err(|_| DecodeError::Truncated)?;
        self.take(len)
    }

    /// Read a length-delimited value as a reader over its content, one
    /// level deeper. The memory that lists and maps in it take is not
    /// counted here: use [`within`](Reader::within) for a value that may
    /// hold some.
    ///
    /// # Errors
    /// If the value is malformed or nesting is too deep.
    pub fn nested(&mut self) -> Result<Reader<'a>, DecodeError> {
        if self.depth >= MAX_DEPTH {
            return Err(DecodeError::Depth);
        }
        Ok(Reader {
            buf: self.bytes()?,
            depth: self.depth + 1,
            memory: self.memory,
        })
    }

    /// Read a length-delimited value with `read`, one level deeper. The
    /// memory that its lists and maps take counts here too.
    ///
    /// # Errors
    /// If the value is malformed, nesting is too deep, or `read` fails.
    pub fn within<T>(
        &mut self,
        read: impl FnOnce(&mut Reader<'a>) -> Result<T, DecodeError>,
    ) -> Result<T, DecodeError> {
        let mut inner = self.nested()?;
        let value = read(&mut inner)?;
        self.memory = inner.memory;
        Ok(value)
    }

    /// Skip the value of a field with wire type `wire`.
    ///
    /// # Errors
    /// If the value is malformed.
    pub fn skip(&mut self, wire: WireType) -> Result<(), DecodeError> {
        match wire {
            WireType::Varint => self.varint().map(drop),
            WireType::Fixed64 => self.take(8).map(drop),
            WireType::Len => self.bytes().map(drop),
            WireType::Fixed32 => self.take(4).map(drop),
            WireType::StartGroup => {
                // Skip to the matching end, however many groups open and
                // close in between.
                let mut open = 1u32;
                while open > 0 {
                    match self.key()?.1 {
                        WireType::StartGroup if open >= MAX_DEPTH => {
                            return Err(DecodeError::Depth)
                        }
                        WireType::StartGroup => open += 1,
                        WireType::EndGroup => open -= 1,
                        other => self.skip(other)?,
                    }
                }
                Ok(())
            }
            WireType::EndGroup => Err(DecodeError::Group),
        }
    }
}
