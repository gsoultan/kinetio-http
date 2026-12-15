//! Standard base64 (RFC 4648 section 4), for gRPC-Web's text mode.

const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Append `input` to `out` as padded base64.
pub(crate) fn encode(input: &[u8], out: &mut Vec<u8>) {
    let symbol = |n: u32| ALPHABET.get((n & 63) as usize).copied().unwrap_or(b'=');
    for chunk in input.chunks(3) {
        let [a, b, c] = [0, 1, 2].map(|i| chunk.get(i).copied().map_or(0, u32::from));
        let n = a << 16 | b << 8 | c;
        out.push(symbol(n >> 18));
        out.push(symbol(n >> 12));
        out.push(if chunk.len() > 1 {
            symbol(n >> 6)
        } else {
            b'='
        });
        out.push(if chunk.len() > 2 { symbol(n) } else { b'=' });
    }
}

fn value(symbol: u8) -> Option<u32> {
    Some(u32::from(match symbol {
        b'A'..=b'Z' => symbol - b'A',
        b'a'..=b'z' => symbol - b'a' + 26,
        b'0'..=b'9' => symbol - b'0' + 52,
        b'+' => 62,
        b'/' => 63,
        _ => return None,
    }))
}

/// Decode the whole groups of four at the front of `input`, appending
/// the bytes to `out`, and return how many symbols were used. Padding may
/// end any group, since gRPC-Web senders pad each chunk they send.
///
/// # Errors
/// If a symbol is not base64 or padding is misplaced.
pub(crate) fn decode(input: &[u8], out: &mut Vec<u8>) -> Result<usize, ()> {
    let mut used = 0;
    for group in input.chunks_exact(4) {
        let &[a, b, c, d] = group else {
            break;
        };
        let (a, b) = (value(a).ok_or(())?, value(b).ok_or(())?);
        let n = a << 18 | b << 12;
        match (c, d) {
            (b'=', b'=') => out.push((n >> 16) as u8),
            (c, b'=') => {
                let n = n | value(c).ok_or(())? << 6;
                out.extend_from_slice(&[(n >> 16) as u8, (n >> 8) as u8]);
            }
            (c, d) => {
                let n = n | value(c).ok_or(())? << 6 | value(d).ok_or(())?;
                out.extend_from_slice(&[(n >> 16) as u8, (n >> 8) as u8, n as u8]);
            }
        }
        used += 4;
    }
    Ok(used)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips() {
        for (plain, coded) in [
            (&b""[..], &b""[..]),
            (b"f", b"Zg=="),
            (b"fo", b"Zm8="),
            (b"foo", b"Zm9v"),
            (b"foob", b"Zm9vYg=="),
            (b"\xff\x00\xfe", b"/wD+"),
        ] {
            let mut out = Vec::new();
            encode(plain, &mut out);
            assert_eq!(out, coded);
            let mut back = Vec::new();
            assert_eq!(decode(coded, &mut back), Ok(coded.len()));
            assert_eq!(back, plain);
        }
        // Padded chunks one after another, and an unfinished group.
        let mut back = Vec::new();
        assert_eq!(decode(b"Zg==Zm8=Zm9vYg", &mut back), Ok(12));
        assert_eq!(back, b"ffofoo");
        assert_eq!(decode(b"Zm9!", &mut back), Err(()));
    }
}
