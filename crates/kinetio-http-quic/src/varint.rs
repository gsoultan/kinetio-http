//! Variable-length integers (RFC 9000, section 16): 1, 2, 4 or 8 bytes,
//! the top two bits of the first giving the length.

/// The largest value a variable-length integer can hold.
pub const MAX: u64 = (1 << 62) - 1;

/// Read one integer from the front of `data`, returning it and the bytes
/// after it, or `None` if `data` is too short.
#[must_use]
pub fn read(data: &[u8]) -> Option<(u64, &[u8])> {
    let first = *data.first()?;
    let len = 1usize << (first >> 6);
    let (digits, rest) = data.split_at_checked(len)?;
    let mut value = 0u64;
    for &byte in digits {
        value = (value << 8) | u64::from(byte);
    }
    // Clear the two length bits, which sit at the top of the value.
    let mask = u64::MAX >> (64 - 8 * len as u32 + 2);
    Some((value & mask, rest))
}

/// The bytes `value` takes in its shortest encoding.
#[must_use]
pub fn len(value: u64) -> usize {
    match value {
        0..=0x3f => 1,
        0x40..=0x3fff => 2,
        0x4000..=0x3fff_ffff => 4,
        _ => 8,
    }
}

/// Append `value` in its shortest encoding. Values above [`MAX`] cannot
/// be represented and are clamped to it; nothing in this crate produces
/// one.
pub fn write(out: &mut Vec<u8>, value: u64) {
    let value = value.min(MAX);
    match len(value) {
        1 => out.push(value as u8),
        2 => out.extend_from_slice(&(value as u16 | 0x4000).to_be_bytes()),
        4 => out.extend_from_slice(&(value as u32 | 0x8000_0000).to_be_bytes()),
        _ => out.extend_from_slice(&(value | 0xc000_0000_0000_0000).to_be_bytes()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc_examples() {
        // RFC 9000, appendix A.1.
        let cases: [(&[u8], u64); 5] = [
            (
                &[0xc2, 0x19, 0x7c, 0x5e, 0xff, 0x14, 0xe8, 0x8c],
                151_288_809_941_952_652,
            ),
            (&[0x9d, 0x7f, 0x3e, 0x7d], 494_878_333),
            (&[0x7b, 0xbd], 15_293),
            (&[0x25], 37),
            (&[0x40, 0x25], 37),
        ];
        for (bytes, value) in cases {
            assert_eq!(read(bytes), Some((value, &[][..])));
        }
    }

    #[test]
    fn round_trips_at_every_boundary() {
        for value in [0, 1, 63, 64, 16_383, 16_384, (1 << 30) - 1, 1 << 30, MAX] {
            let mut out = vec![0xaa];
            write(&mut out, value);
            assert_eq!(out.len() - 1, len(value));
            out.push(0xbb);
            assert_eq!(
                read(out.get(1..).unwrap_or(&[])),
                Some((value, &[0xbb][..]))
            );
        }
        for cut in 0..8 {
            let mut out = Vec::new();
            write(&mut out, MAX);
            assert_eq!(read(out.get(..cut).unwrap_or(&[])), None);
        }
    }
}
