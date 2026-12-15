//! The HPACK Huffman code (RFC 7541 section 5.2 and Appendix B).

use super::tables::{
    HUFFMAN_COUNT, HUFFMAN_ENCODE, HUFFMAN_FIRST_CODE, HUFFMAN_OFFSET, HUFFMAN_SYMBOLS,
};
use super::HpackError;

/// The longest code, in bits.
const MAX_CODE_LEN: usize = 30;

/// Number of bytes `input` takes when Huffman-coded.
pub(crate) fn encoded_len(input: &[u8]) -> usize {
    let bits: usize = input
        .iter()
        .map(|&b| {
            HUFFMAN_ENCODE
                .get(usize::from(b))
                .map_or(0, |e| usize::from(e.1))
        })
        .sum();
    bits.div_ceil(8)
}

/// Append the Huffman coding of `input` to `out`.
pub(crate) fn encode(input: &[u8], out: &mut Vec<u8>) {
    let mut acc: u64 = 0;
    let mut bits: u32 = 0;
    for &b in input {
        let (code, len) = HUFFMAN_ENCODE
            .get(usize::from(b))
            .copied()
            .unwrap_or((0, 0));
        acc = (acc << len) | u64::from(code);
        bits += u32::from(len);
        while bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    if bits > 0 {
        // Pad with the most significant bits of EOS, which are all ones.
        let pad = 8 - bits;
        out.push(((acc << pad) as u8) | ((1u8 << pad) - 1));
    }
}

/// Decode Huffman-coded `input`, appending the bytes to `out`.
///
/// The code is canonical, so each bit either completes a code of the
/// current length or extends it; no tree is needed.
pub(crate) fn decode(input: &[u8], out: &mut Vec<u8>) -> Result<(), HpackError> {
    let mut code: u32 = 0;
    let mut len: usize = 0;
    for &byte in input {
        for shift in (0..8).rev() {
            code = (code << 1) | u32::from((byte >> shift) & 1);
            len += 1;
            if len > MAX_CODE_LEN {
                // Thirty one-bits is EOS, which must not be encoded.
                return Err(HpackError::InvalidHuffman);
            }
            let first = HUFFMAN_FIRST_CODE.get(len).copied().unwrap_or(0);
            let count = HUFFMAN_COUNT.get(len).copied().unwrap_or(0);
            if count > 0 && code >= first && code - first < count {
                let at = HUFFMAN_OFFSET.get(len).copied().unwrap_or(0) + (code - first);
                let symbol = HUFFMAN_SYMBOLS
                    .get(at as usize)
                    .ok_or(HpackError::InvalidHuffman)?;
                out.push(*symbol);
                code = 0;
                len = 0;
            }
        }
    }
    // What is left must be padding: fewer than 8 bits, all ones.
    if len >= 8 || code != (1u32 << len) - 1 {
        return Err(HpackError::InvalidHuffman);
    }
    Ok(())
}
