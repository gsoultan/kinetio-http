//! The decompressor.

use crate::bits::BitReader;
use crate::huffman::Decoder;
use crate::tables::{
    fixed_litlen, CODE_LENGTH_ORDER, DIST, DISTANCES, END, LENGTHS, LITLEN, WINDOW,
};

/// Why a stream could not be decompressed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InflateError {
    /// The stream is not valid DEFLATE, or stops before its end.
    Corrupt,
    /// The stream holds more than the caller allowed. Compressed data
    /// can expand a thousandfold, so the limit is not optional.
    TooLarge,
}

impl std::fmt::Display for InflateError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            InflateError::Corrupt => "corrupt compressed data",
            InflateError::TooLarge => "decompressed data too large",
        })
    }
}

impl std::error::Error for InflateError {}

/// Decompress the DEFLATE stream at the front of `input`, appending at
/// most `limit` bytes to `out`. Returns how many bytes of `input` the
/// stream occupied.
///
/// # Errors
/// See [`InflateError`]. `out` may have been added to.
pub fn inflate(input: &[u8], out: &mut Vec<u8>, limit: usize) -> Result<usize, InflateError> {
    let start = out.len();
    let mut reader = BitReader::new(input);
    loop {
        let last = reader.take(1) == 1;
        match reader.take(2) {
            0 => {
                reader.align();
                let header = reader.bytes(4).ok_or(InflateError::Corrupt)?;
                let &[a, b, c, d] = header.first_chunk().ok_or(InflateError::Corrupt)?;
                let len = u16::from_le_bytes([a, b]);
                if len != !u16::from_le_bytes([c, d]) {
                    return Err(InflateError::Corrupt);
                }
                let bytes = reader
                    .bytes(usize::from(len))
                    .ok_or(InflateError::Corrupt)?;
                if out.len() - start + bytes.len() > limit {
                    return Err(InflateError::TooLarge);
                }
                out.extend_from_slice(bytes);
            }
            1 => {
                let litlen = Decoder::new(&fixed_litlen(), false);
                // The fixed distance code has 32 codes, two of which
                // stand for nothing.
                let dist = Decoder::new(&[5; 32], false);
                let (Ok(litlen), Ok(dist)) = (litlen, dist) else {
                    return Err(InflateError::Corrupt);
                };
                block(&mut reader, out, start, limit, &litlen, &dist)?;
            }
            2 => {
                let (litlen, dist) = dynamic_codes(&mut reader)?;
                block(&mut reader, out, start, limit, &litlen, &dist)?;
            }
            _ => return Err(InflateError::Corrupt),
        }
        if reader.overrun() {
            return Err(InflateError::Corrupt);
        }
        if last {
            return Ok(reader.consumed());
        }
    }
}

/// Read the two codes a dynamic block begins with.
fn dynamic_codes(reader: &mut BitReader<'_>) -> Result<(Decoder, Decoder), InflateError> {
    let bad = InflateError::Corrupt;
    let litlen_count = reader.take(5) as usize + 257;
    let dist_count = reader.take(5) as usize + 1;
    let order_count = reader.take(4) as usize + 4;
    if litlen_count > 286 || dist_count > DIST {
        return Err(bad);
    }
    let mut code_lens = [0u8; 19];
    for &symbol in CODE_LENGTH_ORDER.iter().take(order_count) {
        *code_lens.get_mut(usize::from(symbol)).ok_or(bad)? = reader.take(3) as u8;
    }
    let code = Decoder::new(&code_lens, false).map_err(|_| bad)?;

    let mut lens = [0u8; LITLEN + DIST];
    let total = litlen_count + dist_count;
    let mut at = 0;
    while at < total {
        let (symbol, used) = code.decode(reader.peek(15)).ok_or(bad)?;
        reader.skip(used);
        let (value, repeat) = match symbol {
            0..=15 => (symbol as u8, 1),
            16 => {
                let previous = at.checked_sub(1).and_then(|p| lens.get(p)).ok_or(bad)?;
                (*previous, 3 + reader.take(2) as usize)
            }
            17 => (0, 3 + reader.take(3) as usize),
            _ => (0, 11 + reader.take(7) as usize),
        };
        if reader.overrun() {
            return Err(bad);
        }
        lens.get_mut(at..at + repeat)
            .filter(|_| at + repeat <= total)
            .ok_or(bad)?
            .fill(value);
        at += repeat;
    }
    let (litlen_lens, dist_lens) = lens.split_at(litlen_count);
    // A block has to be able to end.
    if litlen_lens.get(END).copied().unwrap_or(0) == 0 {
        return Err(bad);
    }
    let litlen = Decoder::new(litlen_lens, true).map_err(|_| bad)?;
    let dist = Decoder::new(dist_lens.get(..dist_count).ok_or(bad)?, true).map_err(|_| bad)?;
    Ok((litlen, dist))
}

/// Decode the literals and matches of one block.
fn block(
    reader: &mut BitReader<'_>,
    out: &mut Vec<u8>,
    start: usize,
    limit: usize,
    litlen: &Decoder,
    dist: &Decoder,
) -> Result<(), InflateError> {
    let bad = InflateError::Corrupt;
    loop {
        let (symbol, used) = litlen.decode(reader.peek(15)).ok_or(bad)?;
        reader.skip(used);
        let symbol = usize::from(symbol);
        if symbol < END {
            if out.len() - start >= limit {
                return Err(InflateError::TooLarge);
            }
            out.push(symbol as u8);
            continue;
        }
        if reader.overrun() {
            return Err(bad);
        }
        if symbol == END {
            return Ok(());
        }
        let &(base, extra) = LENGTHS.get(symbol - 257).ok_or(bad)?;
        let len = usize::from(base) + reader.take(u32::from(extra)) as usize;
        let (symbol, used) = dist.decode(reader.peek(15)).ok_or(bad)?;
        reader.skip(used);
        let &(base, extra) = DISTANCES.get(usize::from(symbol)).ok_or(bad)?;
        let distance = usize::from(base) + reader.take(u32::from(extra)) as usize;
        if reader.overrun() {
            return Err(bad);
        }
        // A match reaches back into this stream's own output only.
        let produced = out.len() - start;
        if distance > produced || distance > WINDOW {
            return Err(bad);
        }
        if produced + len > limit {
            return Err(InflateError::TooLarge);
        }
        let from = out.len() - distance;
        if distance >= len {
            out.extend_from_within(from..from + len);
        } else {
            // The copy overlaps what it writes: a run repeating the
            // last `distance` bytes.
            out.reserve(len);
            for at in from..from + len {
                let byte = out.get(at).copied().unwrap_or(0);
                out.push(byte);
            }
        }
    }
}
