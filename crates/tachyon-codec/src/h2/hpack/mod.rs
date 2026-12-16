//! HPACK header compression (RFC 7541).
//!
//! The [`Decoder`] implements all of HPACK, since a peer may use any of it.
//! The [`Encoder`] uses the static table and Huffman coding but never the
//! dynamic table: that keeps it stateless, and every block it writes is
//! valid whatever table size the peer allows. The [`IndexingEncoder`] also
//! adds fields to the dynamic table, so a field repeated on later
//! responses of the connection costs a byte or two.

mod huffman;
mod tables;

use std::collections::VecDeque;

use tables::STATIC_TABLE;

pub use crate::request::ENTRY_OVERHEAD;

/// Why a header block could not be decoded. Any of these is a connection
/// error of type `COMPRESSION_ERROR`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum HpackError {
    /// The block ends inside a field.
    Truncated,
    /// An integer is too large.
    IntegerOverflow,
    /// An index that is zero or beyond both tables.
    InvalidIndex,
    /// Invalid Huffman coding or padding.
    InvalidHuffman,
    /// A dynamic table size update that is misplaced or above the limit.
    InvalidTableSize,
    /// The consumer of the decoded fields asked to stop.
    Rejected,
}

impl std::fmt::Display for HpackError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            HpackError::Truncated => "truncated header block",
            HpackError::IntegerOverflow => "integer overflow in header block",
            HpackError::InvalidIndex => "invalid header table index",
            HpackError::InvalidHuffman => "invalid Huffman coding",
            HpackError::InvalidTableSize => "invalid dynamic table size update",
            HpackError::Rejected => "header block rejected",
        })
    }
}

impl std::error::Error for HpackError {}

/// Read an integer with an `prefix_bits`-bit prefix (RFC 7541 section 5.1).
/// Returns the value and the bytes used. QPACK uses the same encoding.
///
/// # Errors
/// If the input ends early or the integer is too large.
pub fn decode_int(input: &[u8], prefix_bits: u8) -> Result<(usize, usize), HpackError> {
    let mask = (1usize << prefix_bits) - 1;
    let first = usize::from(*input.first().ok_or(HpackError::Truncated)?) & mask;
    if first < mask {
        return Ok((first, 1));
    }
    let mut value = mask;
    // Four continuation bytes carry 28 bits: enough for any size this
    // implementation accepts, and too few to overflow.
    for (i, &byte) in input.iter().enumerate().skip(1).take(4) {
        value += usize::from(byte & 0x7f) << (7 * (i - 1));
        if byte & 0x80 == 0 {
            return Ok((value, i + 1));
        }
    }
    if input.len() > 5 {
        Err(HpackError::IntegerOverflow)
    } else {
        Err(HpackError::Truncated)
    }
}

/// Write an integer with a `prefix_bits`-bit prefix; `flags` fills the
/// bits above the prefix in the first byte.
pub fn encode_int(out: &mut Vec<u8>, flags: u8, prefix_bits: u8, mut value: usize) {
    let mask = (1usize << prefix_bits) - 1;
    if value < mask {
        out.push(flags | value as u8);
        return;
    }
    out.push(flags | mask as u8);
    value -= mask;
    while value >= 0x80 {
        out.push((value & 0x7f) as u8 | 0x80);
        value >>= 7;
    }
    out.push(value as u8);
}

/// One dynamic table entry: name and value stored back to back.
struct Entry {
    bytes: Vec<u8>,
    name_len: usize,
}

impl Entry {
    fn size(&self) -> usize {
        self.bytes.len() + ENTRY_OVERHEAD
    }

    fn parts(&self) -> (&[u8], &[u8]) {
        self.bytes.split_at(self.name_len.min(self.bytes.len()))
    }
}

/// Decodes header blocks. One per connection: it carries the dynamic table.
pub struct Decoder {
    /// Newest entry first.
    entries: VecDeque<Entry>,
    size: usize,
    max_size: usize,
    /// The limit we advertised in SETTINGS_HEADER_TABLE_SIZE.
    max_size_limit: usize,
    /// Evicted entry buffers, reused for new entries.
    spare: Vec<Vec<u8>>,
    name: Vec<u8>,
    value: Vec<u8>,
}

impl std::fmt::Debug for Decoder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Decoder")
            .field("entries", &self.entries.len())
            .field("size", &self.size)
            .field("max_size", &self.max_size)
            .finish()
    }
}

impl Decoder {
    /// A decoder whose dynamic table may grow to `max_table_size` bytes,
    /// the value advertised to the peer.
    #[must_use]
    pub fn new(max_table_size: usize) -> Decoder {
        Decoder {
            entries: VecDeque::new(),
            size: 0,
            max_size: max_table_size,
            max_size_limit: max_table_size,
            spare: Vec::new(),
            name: Vec::new(),
            value: Vec::new(),
        }
    }

    /// Decode one complete header block, passing each field to `emit` in
    /// order. `emit` may return `false` to abort.
    ///
    /// The block must always be decoded in full, even when its headers are
    /// not wanted, because it may update the dynamic table.
    ///
    /// # Errors
    /// See [`HpackError`]. After an error the decoder's table is out of
    /// sync with the peer and the connection must be closed.
    pub fn decode(
        &mut self,
        mut block: &[u8],
        mut emit: impl FnMut(&[u8], &[u8]) -> bool,
    ) -> Result<(), HpackError> {
        let mut size_update_allowed = true;
        while let Some(&first) = block.first() {
            if first & 0x80 != 0 {
                // Indexed field.
                let (index, used) = decode_int(block, 7)?;
                block = block.get(used..).unwrap_or(&[]);
                let (name, value) = self.lookup(index)?;
                if !emit(name, value) {
                    return Err(HpackError::Rejected);
                }
            } else if first & 0xe0 == 0x20 {
                // Dynamic table size update: only at the start of a block.
                let (size, used) = decode_int(block, 5)?;
                block = block.get(used..).unwrap_or(&[]);
                if !size_update_allowed || size > self.max_size_limit {
                    return Err(HpackError::InvalidTableSize);
                }
                self.max_size = size;
                self.evict(0);
                continue;
            } else {
                // Literal: with indexing (01), without (0000), never (0001).
                let (prefix, indexed) = if first & 0x40 != 0 {
                    (6, true)
                } else {
                    (4, false)
                };
                let (name_index, used) = decode_int(block, prefix)?;
                block = block.get(used..).unwrap_or(&[]);

                let mut name = std::mem::take(&mut self.name);
                let mut value = std::mem::take(&mut self.value);
                name.clear();
                value.clear();
                let result = (|| {
                    if name_index == 0 {
                        block = read_string(block, &mut name)?;
                    } else {
                        name.extend_from_slice(self.lookup(name_index)?.0);
                    }
                    block = read_string(block, &mut value)?;
                    Ok(())
                })();
                let accepted = result.is_ok() && emit(&name, &value);
                if accepted && indexed {
                    self.insert(&name, &value);
                }
                self.name = name;
                self.value = value;
                result?;
                if !accepted {
                    return Err(HpackError::Rejected);
                }
            }
            size_update_allowed = false;
        }
        Ok(())
    }

    fn lookup(&self, index: usize) -> Result<(&[u8], &[u8]), HpackError> {
        let index = index.checked_sub(1).ok_or(HpackError::InvalidIndex)?;
        if let Some((name, value)) = STATIC_TABLE.get(index) {
            return Ok((name.as_bytes(), value.as_bytes()));
        }
        self.entries
            .get(index - STATIC_TABLE.len())
            .map(Entry::parts)
            .ok_or(HpackError::InvalidIndex)
    }

    /// Evict oldest entries until `incoming` more bytes fit.
    fn evict(&mut self, incoming: usize) {
        while self.size + incoming > self.max_size {
            let Some(entry) = self.entries.pop_back() else {
                break;
            };
            self.size -= entry.size();
            if self.spare.len() < 16 {
                self.spare.push(entry.bytes);
            }
        }
    }

    fn insert(&mut self, name: &[u8], value: &[u8]) {
        let size = name.len() + value.len() + ENTRY_OVERHEAD;
        self.evict(size);
        // An entry larger than the whole table just empties it.
        if size > self.max_size {
            return;
        }
        let mut bytes = self.spare.pop().unwrap_or_default();
        bytes.clear();
        bytes.extend_from_slice(name);
        bytes.extend_from_slice(value);
        self.entries.push_front(Entry {
            bytes,
            name_len: name.len(),
        });
        self.size += size;
    }
}

/// Decode a Huffman-coded string (RFC 7541, appendix B), appending it to
/// `out`. QPACK uses the same code.
///
/// # Errors
/// If the input is not a valid encoding.
pub fn huffman_decode(input: &[u8], out: &mut Vec<u8>) -> Result<(), HpackError> {
    huffman::decode(input, out)
}

/// Read a string literal into `out`, returning the rest of the block.
fn read_string<'b>(block: &'b [u8], out: &mut Vec<u8>) -> Result<&'b [u8], HpackError> {
    let huffman = block.first().ok_or(HpackError::Truncated)? & 0x80 != 0;
    let (len, used) = decode_int(block, 7)?;
    let end = used.checked_add(len).ok_or(HpackError::IntegerOverflow)?;
    let data = block.get(used..end).ok_or(HpackError::Truncated)?;
    if huffman {
        huffman::decode(data, out)?;
    } else {
        out.extend_from_slice(data);
    }
    Ok(block.get(end..).unwrap_or(&[]))
}

/// Encodes header blocks. Stateless: it never adds to the dynamic table.
#[derive(Clone, Copy, Debug, Default)]
pub struct Encoder;

impl Encoder {
    /// Append one header field to `out`. `name` must already be lowercase.
    ///
    /// A `sensitive` field (a credential or cookie) is marked never-indexed
    /// so intermediaries do not put it in a compression table either.
    pub fn field(out: &mut Vec<u8>, name: &[u8], value: &[u8], sensitive: bool) {
        let mut name_index = 0;
        for (i, (n, v)) in STATIC_TABLE.iter().enumerate() {
            if n.as_bytes() == name {
                if v.as_bytes() == value && !sensitive {
                    encode_int(out, 0x80, 7, i + 1);
                    return;
                }
                if name_index == 0 {
                    name_index = i + 1;
                }
            }
        }
        let flags = if sensitive { 0x10 } else { 0x00 };
        encode_int(out, flags, 4, name_index);
        if name_index == 0 {
            write_string(out, name);
        }
        write_string(out, value);
    }
}

/// The dynamic table size an [`IndexingEncoder`] uses at most, whatever
/// larger size the peer allows: the default, which is plenty for the
/// handful of fields a server repeats.
pub const ENCODER_TABLE_SIZE: usize = 4096;

/// Encodes header blocks, adding fields to the dynamic table (RFC 7541
/// section 2.3.2). One per connection, and the blocks it writes must
/// reach the peer in the order they were written.
pub struct IndexingEncoder {
    /// Newest entry first.
    entries: VecDeque<Entry>,
    size: usize,
    max_size: usize,
    /// The smallest size the table was set to since the last block, to be
    /// announced at the start of the next one.
    pending_update: Option<usize>,
    /// Evicted entry buffers, reused for new entries.
    spare: Vec<Vec<u8>>,
}

impl std::fmt::Debug for IndexingEncoder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IndexingEncoder")
            .field("entries", &self.entries.len())
            .field("size", &self.size)
            .field("max_size", &self.max_size)
            .finish_non_exhaustive()
    }
}

impl Default for IndexingEncoder {
    fn default() -> IndexingEncoder {
        IndexingEncoder::new()
    }
}

impl IndexingEncoder {
    /// An empty table of the protocol's default size, 4096 bytes.
    #[must_use]
    pub fn new() -> IndexingEncoder {
        IndexingEncoder {
            entries: VecDeque::new(),
            size: 0,
            max_size: ENCODER_TABLE_SIZE,
            pending_update: None,
            spare: Vec::new(),
        }
    }

    /// The peer's SETTINGS_HEADER_TABLE_SIZE changed to `limit`. The table
    /// shrinks at once if it must; the change is announced at the start of
    /// the next block.
    pub fn set_limit(&mut self, limit: usize) {
        let size = limit.min(ENCODER_TABLE_SIZE);
        if size == self.max_size {
            return;
        }
        self.max_size = size;
        self.evict(0);
        self.pending_update = Some(self.pending_update.map_or(size, |p| p.min(size)));
    }

    /// Start a header block: announce any table size change.
    pub fn begin(&mut self, out: &mut Vec<u8>) {
        if let Some(smallest) = self.pending_update.take() {
            encode_int(out, 0x20, 5, smallest);
            if smallest != self.max_size {
                encode_int(out, 0x20, 5, self.max_size);
            }
        }
    }

    /// Append one header field to `out`. `name` must already be lowercase.
    ///
    /// A `sensitive` field is never indexed, here or by intermediaries.
    /// Other fields are added to the table when `index` is set; leave it
    /// unset for values that rarely repeat, so they do not push out the
    /// ones that do.
    pub fn field(
        &mut self,
        out: &mut Vec<u8>,
        name: &[u8],
        value: &[u8],
        sensitive: bool,
        index: bool,
    ) {
        let mut name_index = 0;
        for (i, (n, v)) in STATIC_TABLE.iter().enumerate() {
            if n.as_bytes() == name {
                if v.as_bytes() == value && !sensitive {
                    encode_int(out, 0x80, 7, i + 1);
                    return;
                }
                if name_index == 0 {
                    name_index = i + 1;
                }
            }
        }
        for (i, entry) in self.entries.iter().enumerate() {
            let (n, v) = entry.parts();
            if n == name {
                if v == value && !sensitive {
                    encode_int(out, 0x80, 7, STATIC_TABLE.len() + 1 + i);
                    return;
                }
                if name_index == 0 {
                    name_index = STATIC_TABLE.len() + 1 + i;
                }
            }
        }
        let size = name.len() + value.len() + ENTRY_OVERHEAD;
        if sensitive {
            encode_int(out, 0x10, 4, name_index);
        } else if index && size <= self.max_size / 2 {
            encode_int(out, 0x40, 6, name_index);
        } else {
            encode_int(out, 0x00, 4, name_index);
        }
        if name_index == 0 {
            write_string(out, name);
        }
        write_string(out, value);
        if !sensitive && index && size <= self.max_size / 2 {
            self.insert(name, value, size);
        }
    }

    fn evict(&mut self, incoming: usize) {
        while self.size + incoming > self.max_size {
            let Some(entry) = self.entries.pop_back() else {
                break;
            };
            self.size -= entry.size();
            if self.spare.len() < 8 {
                self.spare.push(entry.bytes);
            }
        }
    }

    /// Add an entry exactly as the peer's decoder will on reading the
    /// literal just written.
    fn insert(&mut self, name: &[u8], value: &[u8], size: usize) {
        self.evict(size);
        let mut bytes = self.spare.pop().unwrap_or_default();
        bytes.clear();
        bytes.extend_from_slice(name);
        bytes.extend_from_slice(value);
        self.entries.push_front(Entry {
            bytes,
            name_len: name.len(),
        });
        self.size += size;
    }
}

fn write_string(out: &mut Vec<u8>, bytes: &[u8]) {
    let coded = huffman::encoded_len(bytes);
    if coded < bytes.len() {
        encode_int(out, 0x80, 7, coded);
        huffman::encode(bytes, out);
    } else {
        encode_int(out, 0x00, 7, bytes.len());
        out.extend_from_slice(bytes);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(s: &str) -> Vec<u8> {
        let digits: Vec<u8> = s.bytes().filter(u8::is_ascii_hexdigit).collect();
        digits
            .chunks(2)
            .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
            .collect()
    }

    fn decode(decoder: &mut Decoder, block: &[u8]) -> Result<Vec<(String, String)>, HpackError> {
        let mut out = Vec::new();
        decoder.decode(block, |n, v| {
            out.push((
                String::from_utf8(n.to_vec()).unwrap(),
                String::from_utf8(v.to_vec()).unwrap(),
            ));
            true
        })?;
        Ok(out)
    }

    fn pairs(list: &[(&str, &str)]) -> Vec<(String, String)> {
        list.iter()
            .map(|(n, v)| ((*n).to_owned(), (*v).to_owned()))
            .collect()
    }

    #[test]
    fn integers_rfc_c1() {
        let mut out = Vec::new();
        encode_int(&mut out, 0, 5, 10);
        assert_eq!(out, [0x0a]);
        out.clear();
        encode_int(&mut out, 0, 5, 1337);
        assert_eq!(out, [0x1f, 0x9a, 0x0a]);
        out.clear();
        encode_int(&mut out, 0, 8, 42);
        assert_eq!(out, [0x2a]);
        assert_eq!(decode_int(&[0x1f, 0x9a, 0x0a], 5), Ok((1337, 3)));
        assert_eq!(decode_int(&[0xea], 5), Ok((10, 1)));
        assert_eq!(decode_int(&[0x1f, 0x9a], 5), Err(HpackError::Truncated));
        assert_eq!(decode_int(&[], 5), Err(HpackError::Truncated));
        assert_eq!(
            decode_int(&[0x1f, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01], 5),
            Err(HpackError::IntegerOverflow)
        );
        for value in [
            0,
            1,
            30,
            31,
            32,
            127,
            128,
            255,
            256,
            65_535,
            1 << 20,
            (1 << 28) - 1,
        ] {
            for prefix in 1..=8 {
                let mut out = Vec::new();
                encode_int(&mut out, 0, prefix, value);
                assert_eq!(
                    decode_int(&out, prefix),
                    Ok((value, out.len())),
                    "{value}/{prefix}"
                );
            }
        }
    }

    #[test]
    fn huffman_rfc_vectors() {
        let cases = [
            ("www.example.com", "f1e3 c2e5 f23a 6ba0 ab90 f4ff"),
            ("no-cache", "a8eb 1064 9cbf"),
            ("custom-key", "25a8 49e9 5ba9 7d7f"),
            ("custom-value", "25a8 49e9 5bb8 e8b4 bf"),
            ("302", "6402"),
            ("private", "aec3 771a 4b"),
            (
                "Mon, 21 Oct 2013 20:13:21 GMT",
                "d07a be94 1054 d444 a820 0595 040b 8166 e082 a62d 1bff",
            ),
            (
                "https://www.example.com",
                "9d29 ad17 1863 c78f 0b97 c8e9 ae82 ae43 d3",
            ),
        ];
        for (text, coded) in cases {
            let coded = hex(coded);
            let mut out = Vec::new();
            huffman::encode(text.as_bytes(), &mut out);
            assert_eq!(out, coded, "{text}");
            assert_eq!(huffman::encoded_len(text.as_bytes()), coded.len());
            let mut back = Vec::new();
            huffman::decode(&coded, &mut back).unwrap();
            assert_eq!(back, text.as_bytes());
        }
    }

    #[test]
    fn huffman_round_trips_every_byte() {
        let all: Vec<u8> = (0..=255).collect();
        for input in [&all[..], &all[200..], &[0u8; 7][..], b"", &[255, 255, 255]] {
            let mut coded = Vec::new();
            huffman::encode(input, &mut coded);
            let mut back = Vec::new();
            huffman::decode(&coded, &mut back).unwrap();
            assert_eq!(back, input);
        }
    }

    #[test]
    fn huffman_rejects_bad_padding_and_eos() {
        let mut out = Vec::new();
        // 'a' is 00011; padding must be ones, not zeros.
        assert_eq!(
            huffman::decode(&[0b0001_1000], &mut out),
            Err(HpackError::InvalidHuffman)
        );
        // A whole byte of padding is too much.
        assert_eq!(
            huffman::decode(&[0b0001_1111, 0xff], &mut out),
            Err(HpackError::InvalidHuffman)
        );
        // EOS in the stream.
        assert_eq!(
            huffman::decode(&[0xff, 0xff, 0xff, 0xff], &mut out),
            Err(HpackError::InvalidHuffman)
        );
        out.clear();
        assert_eq!(huffman::decode(&[0b0001_1111], &mut out), Ok(()));
        assert_eq!(out, b"a");
    }

    /// RFC 7541 Appendix C.3: three requests on one connection, no Huffman.
    #[test]
    fn requests_rfc_c3() {
        let mut d = Decoder::new(4096);
        let first = hex("8286 8441 0f77 7777 2e65 7861 6d70 6c65 2e63 6f6d");
        assert_eq!(
            decode(&mut d, &first).unwrap(),
            pairs(&[
                (":method", "GET"),
                (":scheme", "http"),
                (":path", "/"),
                (":authority", "www.example.com")
            ])
        );
        assert_eq!(d.size, 57);
        let second = hex("8286 84be 5808 6e6f 2d63 6163 6865");
        assert_eq!(
            decode(&mut d, &second).unwrap(),
            pairs(&[
                (":method", "GET"),
                (":scheme", "http"),
                (":path", "/"),
                (":authority", "www.example.com"),
                ("cache-control", "no-cache")
            ])
        );
        assert_eq!(d.size, 110);
        let third = hex("8287 85bf 400a 6375 7374 6f6d 2d6b 6579 0c63 7573 746f 6d2d 7661 6c75 65");
        assert_eq!(
            decode(&mut d, &third).unwrap(),
            pairs(&[
                (":method", "GET"),
                (":scheme", "https"),
                (":path", "/index.html"),
                (":authority", "www.example.com"),
                ("custom-key", "custom-value")
            ])
        );
        assert_eq!(d.size, 164);
    }

    /// RFC 7541 Appendix C.4: the same requests with Huffman coding.
    #[test]
    fn requests_rfc_c4() {
        let mut d = Decoder::new(4096);
        let first = hex("8286 8441 8cf1 e3c2 e5f2 3a6b a0ab 90f4 ff");
        assert_eq!(decode(&mut d, &first).unwrap().len(), 4);
        let second = hex("8286 84be 5886 a8eb 1064 9cbf");
        assert_eq!(
            decode(&mut d, &second).unwrap().last().unwrap(),
            &("cache-control".to_owned(), "no-cache".to_owned())
        );
        let third = hex("8287 85bf 4088 25a8 49e9 5ba9 7d7f 8925 a849 e95b b8e8 b4bf");
        assert_eq!(
            decode(&mut d, &third).unwrap().last().unwrap(),
            &("custom-key".to_owned(), "custom-value".to_owned())
        );
        assert_eq!(d.size, 164);
    }

    /// RFC 7541 Appendix C.6: responses with a 256-byte table, so entries
    /// are evicted.
    #[test]
    fn responses_with_eviction_rfc_c6() {
        let mut d = Decoder::new(256);
        let first = hex(
            "4882 6402 5885 aec3 771a 4b61 96d0 7abe 9410 54d4 44a8 2005 9504 0b81 66e0 82a6 2d1b ff6e 919d 29ad 1718 63c7 8f0b 97c8 e9ae 82ae 43d3",
        );
        assert_eq!(
            decode(&mut d, &first).unwrap(),
            pairs(&[
                (":status", "302"),
                ("cache-control", "private"),
                ("date", "Mon, 21 Oct 2013 20:13:21 GMT"),
                ("location", "https://www.example.com")
            ])
        );
        assert_eq!(d.size, 222);
        let second = hex("4883 640e ffc1 c0bf");
        assert_eq!(
            decode(&mut d, &second).unwrap(),
            pairs(&[
                (":status", "307"),
                ("cache-control", "private"),
                ("date", "Mon, 21 Oct 2013 20:13:21 GMT"),
                ("location", "https://www.example.com")
            ])
        );
        assert_eq!(d.size, 222);
        let third = hex(
            "88c1 6196 d07a be94 1054 d444 a820 0595 040b 8166 e084 a62d 1bff c05a 839b d9ab 77ad 94e7 821d d7f2 e6c7 b335 dfdf cd5b 3960 d5af 2708 7f36 72c1 ab27 0fb5 291f 9587 3160 65c0 03ed 4ee5 b106 3d50 07",
        );
        let fields = decode(&mut d, &third).unwrap();
        assert_eq!(fields.len(), 6);
        assert_eq!(
            fields[5],
            (
                "set-cookie".to_owned(),
                "foo=ASDJKHQKBZXOQWEOPIUAXQWEOIU; max-age=3600; version=1".to_owned()
            )
        );
        assert_eq!(
            fields[4],
            ("content-encoding".to_owned(), "gzip".to_owned())
        );
        assert_eq!(d.size, 215);
        assert_eq!(d.entries.len(), 3);
    }

    #[test]
    fn table_size_updates() {
        let mut d = Decoder::new(4096);
        decode(
            &mut d,
            &hex("400a 6375 7374 6f6d 2d6b 6579 0c63 7573 746f 6d2d 7661 6c75 65"),
        )
        .unwrap();
        assert_eq!(d.entries.len(), 1);
        // Shrinking to zero empties the table; the old index is then invalid.
        assert_eq!(decode(&mut d, &[0x20]).unwrap(), []);
        assert_eq!((d.entries.len(), d.size), (0, 0));
        assert_eq!(decode(&mut d, &[0xbe]), Err(HpackError::InvalidIndex));
        // An update above the advertised limit, or after a field.
        let mut over = Vec::new();
        encode_int(&mut over, 0x20, 5, 4097);
        assert_eq!(decode(&mut d, &over), Err(HpackError::InvalidTableSize));
        assert_eq!(
            decode(&mut d, &[0x82, 0x20]),
            Err(HpackError::InvalidTableSize)
        );
        // Two updates in a row at the start are fine.
        assert_eq!(
            decode(&mut d, &[0x20, 0x3f, 0xe1, 0x1f, 0x82])
                .unwrap()
                .len(),
            1
        );
        assert_eq!(d.max_size, 4096);
    }

    #[test]
    fn oversized_entry_empties_the_table() {
        let mut d = Decoder::new(64);
        decode(&mut d, &hex("4001 6101 62")).unwrap();
        assert_eq!(d.entries.len(), 1);
        let mut block = vec![0x40, 0x01, b'k'];
        encode_int(&mut block, 0, 7, 100);
        block.extend_from_slice(&[b'v'; 100]);
        assert_eq!(decode(&mut d, &block).unwrap()[0].1.len(), 100);
        assert_eq!((d.entries.len(), d.size), (0, 0));
    }

    #[test]
    fn malformed_blocks() {
        let mut d = Decoder::new(4096);
        assert_eq!(decode(&mut d, &[0x80]), Err(HpackError::InvalidIndex));
        assert_eq!(decode(&mut d, &[0xff, 0x00]), Err(HpackError::InvalidIndex));
        assert_eq!(decode(&mut d, &[0x40]), Err(HpackError::Truncated));
        assert_eq!(
            decode(&mut d, &[0x40, 0x05, b'a']),
            Err(HpackError::Truncated)
        );
        assert_eq!(
            decode(&mut d, &[0x00, 0x01, b'a', 0x7f]),
            Err(HpackError::Truncated)
        );
        assert_eq!(
            decode(&mut d, &[0x00, 0x81, 0x18, 0x00]),
            Err(HpackError::InvalidHuffman)
        );
        // A failed literal is not added to the table.
        assert_eq!(d.entries.len(), 0);
        // The consumer can abort.
        assert_eq!(
            d.decode(&[0x82, 0x84], |_, _| false),
            Err(HpackError::Rejected)
        );
    }

    #[test]
    fn encoder_output_decodes() {
        let fields: [(&str, &str, bool); 8] = [
            (":status", "200", false),
            (":status", "418", false),
            ("content-type", "application/json", false),
            ("content-length", "12345", false),
            ("x-custom", "Value With Caps", false),
            ("set-cookie", "id=secret", true),
            ("accept-encoding", "gzip, deflate", true),
            ("x-bin", "\u{1}\u{2}~~~~||||", false),
        ];
        let mut block = Vec::new();
        for (n, v, sensitive) in fields {
            Encoder::field(&mut block, n.as_bytes(), v.as_bytes(), sensitive);
        }
        // `:status: 200` is a single indexed byte.
        assert_eq!(block[0], 0x88);
        let mut d = Decoder::new(4096);
        let got = decode(&mut d, &block).unwrap();
        let want: Vec<_> = fields
            .iter()
            .map(|(n, v, _)| ((*n).to_owned(), (*v).to_owned()))
            .collect();
        assert_eq!(got, want);
        // Nothing the encoder writes touches the dynamic table.
        assert_eq!(d.entries.len(), 0);
    }

    #[test]
    fn indexing_encoder_repeats_cost_a_byte() {
        let fields: [(&str, &str, bool, bool); 6] = [
            (":status", "200", false, true),
            ("date", "Wed, 16 Dec 2026 15:55:29 GMT", false, true),
            ("content-type", "application/grpc", false, true),
            ("grpc-accept-encoding", "gzip", false, true),
            ("content-length", "12345", false, false),
            ("set-cookie", "id=secret", true, true),
        ];
        let mut e = IndexingEncoder::new();
        let mut d = Decoder::new(4096);
        let want: Vec<_> = fields
            .iter()
            .map(|(n, v, _, _)| ((*n).to_owned(), (*v).to_owned()))
            .collect();
        let mut sizes = Vec::new();
        for _ in 0..3 {
            let mut block = Vec::new();
            e.begin(&mut block);
            for (n, v, sensitive, index) in fields {
                e.field(&mut block, n.as_bytes(), v.as_bytes(), sensitive, index);
            }
            assert_eq!(decode(&mut d, &block).unwrap(), want);
            sizes.push(block.len());
        }
        // Three indexed fields, the static `:status`, and the two that are
        // never indexed written out again.
        assert!(sizes[1] < sizes[0] / 2, "{sizes:?}");
        assert_eq!(sizes[1], sizes[2]);
        assert_eq!(d.entries.len(), 3);
        assert_eq!(d.size, e.size);
    }

    #[test]
    fn indexing_encoder_follows_the_peers_table_size() {
        let mut e = IndexingEncoder::new();
        let mut d = Decoder::new(4096);
        let mut block = Vec::new();
        e.begin(&mut block);
        e.field(&mut block, b"x-a", b"1", false, true);
        e.field(&mut block, b"x-b", b"2", false, true);
        decode(&mut d, &block).unwrap();
        assert_eq!(d.entries.len(), 2);

        // The peer allows only room for one entry, then none, then more.
        e.set_limit(40);
        e.set_limit(0);
        e.set_limit(100);
        let mut block = Vec::new();
        e.begin(&mut block);
        // Two updates: down to the smallest, then up to the new size.
        assert_eq!(&block[..], &[0x20, 0x3f, 0x45]);
        e.field(&mut block, b"x-a", b"1", false, true);
        e.field(&mut block, b"x-a", b"1", false, true);
        let got = decode(&mut d, &block).unwrap();
        assert_eq!(got, pairs(&[("x-a", "1"), ("x-a", "1")]));
        assert_eq!(d.entries.len(), 1);
        assert_eq!(*block.last().unwrap(), 0x80 | 62);

        // Entries too large for half the table are never added.
        let mut block = Vec::new();
        e.begin(&mut block);
        e.field(&mut block, b"x-big", &[b'v'; 60], false, true);
        decode(&mut d, &block).unwrap();
        assert_eq!(d.entries.len(), 1);
    }
}
