//! DEFLATE (RFC 1951) and gzip (RFC 1952), written here: a compressor
//! for response bodies and the matching decompressor.
//!
//! Both work on whole buffers. Nothing in this crate knows about HTTP.

#![forbid(unsafe_code)]

mod bits;
mod deflate;
mod huffman;
mod inflate;
mod tables;

pub use deflate::Deflater;
pub use inflate::{inflate, InflateError};

/// The gzip header written by [`gzip`]: deflate, no flags, no
/// modification time, unknown operating system.
const GZIP_HEADER: [u8; 10] = [0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 0xff];

/// The CRC-32 of `data` (the one gzip and zip use), continuing from
/// `crc`; start with zero.
#[must_use]
pub fn crc32(crc: u32, data: &[u8]) -> u32 {
    // Built at compile time, where an index out of bounds would be a
    // compile error.
    #[allow(clippy::indexing_slicing)]
    const TABLE: [u32; 256] = {
        let mut table = [0u32; 256];
        let mut n = 0;
        while n < 256 {
            let mut c = n as u32;
            let mut k = 0;
            while k < 8 {
                c = if c & 1 != 0 {
                    0xEDB8_8320 ^ (c >> 1)
                } else {
                    c >> 1
                };
                k += 1;
            }
            table[n] = c;
            n += 1;
        }
        table
    };
    let mut c = !crc;
    for &byte in data {
        let entry = TABLE.get(((c ^ u32::from(byte)) & 0xFF) as usize);
        c = entry.copied().unwrap_or(0) ^ (c >> 8);
    }
    !c
}

/// Append `input` to `out` as a gzip member.
pub fn gzip(deflater: &mut Deflater, input: &[u8], out: &mut Vec<u8>) {
    out.extend_from_slice(&GZIP_HEADER);
    deflater.compress(input, out);
    out.extend_from_slice(&crc32(0, input).to_le_bytes());
    // The length is recorded modulo 2^32.
    out.extend_from_slice(&(input.len() as u32).to_le_bytes());
}

/// Decompress one gzip member from the front of `input`, appending at
/// most `limit` bytes to `out`.
///
/// # Errors
/// If `input` is not a complete, intact gzip member, or holds more than
/// `limit` bytes.
pub fn gunzip(input: &[u8], out: &mut Vec<u8>, limit: usize) -> Result<(), InflateError> {
    let bad = InflateError::Corrupt;
    let (Some(&[0x1f, 0x8b, 8, flags]), Some(mut rest)) = (input.first_chunk(), input.get(10..))
    else {
        return Err(bad);
    };
    if flags & 0xE0 != 0 {
        return Err(bad);
    }
    // FEXTRA: a length, then that many bytes.
    if flags & 4 != 0 {
        let &[low, high] = rest.first_chunk().ok_or(bad)?;
        rest = rest
            .get(2 + usize::from(u16::from_le_bytes([low, high]))..)
            .ok_or(bad)?;
    }
    // FNAME and FCOMMENT: zero-terminated strings.
    for flag in [8, 16] {
        if flags & flag != 0 {
            let end = rest.iter().position(|&b| b == 0).ok_or(bad)?;
            rest = rest.get(end + 1..).ok_or(bad)?;
        }
    }
    // FHCRC: two bytes.
    if flags & 2 != 0 {
        rest = rest.get(2..).ok_or(bad)?;
    }
    let start = out.len();
    let used = inflate(rest, out, limit)?;
    let trailer: &[u8; 8] = rest.get(used..).and_then(<[u8]>::first_chunk).ok_or(bad)?;
    let (crc, size) = trailer.split_at(4);
    let body = out.get(start..).unwrap_or(&[]);
    if crc != crc32(0, body).to_le_bytes() || size != (body.len() as u32).to_le_bytes() {
        return Err(bad);
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    #[test]
    fn crc32_check_values() {
        assert_eq!(crc32(0, b""), 0);
        assert_eq!(crc32(0, b"123456789"), 0xCBF4_3926);
        assert_eq!(crc32(crc32(0, b"1234"), b"56789"), 0xCBF4_3926);
    }

    #[test]
    fn gzip_round_trip_and_damage() {
        let input = b"hello hello hello hello, gzip".repeat(40);
        let mut packed = Vec::new();
        gzip(&mut Deflater::new(), &input, &mut packed);
        assert!(packed.len() < input.len() / 4);
        let mut out = Vec::new();
        gunzip(&packed, &mut out, 1 << 20).unwrap();
        assert_eq!(out, input);

        // Too little room, a flipped bit in the checksum, a cut-off end.
        assert_eq!(
            gunzip(&packed, &mut Vec::new(), input.len() - 1),
            Err(InflateError::TooLarge)
        );
        let mut damaged = packed.clone();
        let at = damaged.len() - 6;
        damaged[at] ^= 1;
        assert_eq!(
            gunzip(&damaged, &mut Vec::new(), 1 << 20),
            Err(InflateError::Corrupt)
        );
        for cut in 0..packed.len() {
            assert!(
                gunzip(&packed[..cut], &mut Vec::new(), 1 << 20).is_err(),
                "cut {cut}"
            );
        }
    }

    #[test]
    fn gunzip_skips_optional_header_fields() {
        // Written by `gzip -c` with a file name: FNAME set.
        let mut member = vec![0x1f, 0x8b, 8, 8 | 4 | 16 | 2, 0, 0, 0, 0, 0, 3];
        member.extend_from_slice(&[3, 0, b'e', b'x', b't']);
        member.extend_from_slice(b"name.txt\0");
        member.extend_from_slice(b"a comment\0");
        member.extend_from_slice(&[0, 0]);
        Deflater::new().compress(b"payload", &mut member);
        member.extend_from_slice(&crc32(0, b"payload").to_le_bytes());
        member.extend_from_slice(&7u32.to_le_bytes());
        let mut out = Vec::new();
        gunzip(&member, &mut out, 100).unwrap();
        assert_eq!(out, b"payload");
    }
}
