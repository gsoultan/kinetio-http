use tachyon_core::is_value_byte;

use super::{find_crlf, ParseError};

/// Longest accepted chunk-size line, including any chunk extension.
const MAX_CHUNK_LINE: usize = 128;

/// The result of decoding a complete chunked body.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Decoded {
    /// The decoded body now occupies `buf[..body_len]`.
    pub body_len: usize,
    /// Bytes of the original encoding, including trailers, that were used.
    pub consumed: usize,
}

/// Decode a chunked body in place.
///
/// `buf` starts at the first chunk-size line. Returns `Ok(None)`, leaving
/// `buf` untouched, until the whole body and its trailer section have
/// arrived. Trailer fields are validated and discarded.
///
/// # Errors
/// If the encoding is invalid or the decoded body exceeds `max_body`.
pub fn decode_chunked(buf: &mut [u8], max_body: usize) -> Result<Option<Decoded>, ParseError> {
    // Pass 1: validate everything and make sure the body is complete, so a
    // partial body is never modified.
    let mut pos = 0usize;
    let mut total = 0usize;
    let consumed = loop {
        let Some((size, data)) = chunk_header(buf, pos)? else {
            return Ok(None);
        };
        if size == 0 {
            match trailers_end(buf, data)? {
                Some(end) => break end,
                None => return Ok(None),
            }
        }
        total = total
            .checked_add(size)
            .filter(|&t| t <= max_body)
            .ok_or(ParseError::BodyTooLarge)?;
        let end = data.checked_add(size).ok_or(ParseError::BodyTooLarge)?;
        match buf.get(end..end.saturating_add(2)) {
            Some(b"\r\n") => pos = end + 2,
            Some(_) => return Err(ParseError::Malformed),
            None => {
                // At most one byte of the terminator is present.
                if buf.get(end).is_some_and(|&b| b != b'\r') {
                    return Err(ParseError::Malformed);
                }
                return Ok(None);
            }
        }
    };

    // Pass 2: move each chunk's data down over the framing.
    let mut read = 0usize;
    let mut write = 0usize;
    while let Ok(Some((size, data))) = chunk_header(buf, read) {
        if size == 0 {
            break;
        }
        buf.copy_within(data..data + size, write);
        write += size;
        read = data + size + 2;
    }
    Ok(Some(Decoded {
        body_len: write,
        consumed,
    }))
}

/// Parse the chunk-size line at `pos`. Returns the chunk size and the offset
/// where its data begins, or `None` if the line is incomplete.
fn chunk_header(buf: &[u8], pos: usize) -> Result<Option<(usize, usize)>, ParseError> {
    let Some(line_end) = find_crlf(buf, pos) else {
        return if buf.len().saturating_sub(pos) > MAX_CHUNK_LINE {
            Err(ParseError::Malformed)
        } else {
            Ok(None)
        };
    };
    let line = buf.get(pos..line_end).ok_or(ParseError::Malformed)?;
    if line.len() > MAX_CHUNK_LINE {
        return Err(ParseError::Malformed);
    }
    let digits = line.iter().position(|&b| b == b';').unwrap_or(line.len());
    let (hex, ext) = line.split_at(digits);
    if hex.is_empty() || hex.len() > 16 || !ext.iter().copied().all(is_value_byte) {
        return Err(ParseError::Malformed);
    }
    let mut size: u64 = 0;
    for &b in hex {
        let digit = (b as char).to_digit(16).ok_or(ParseError::Malformed)?;
        size = (size << 4) | u64::from(digit);
    }
    let size = usize::try_from(size).map_err(|_| ParseError::BodyTooLarge)?;
    Ok(Some((size, line_end + 2)))
}

/// Find the end of the trailer section starting at `pos`: the offset just
/// past the empty line that terminates it.
fn trailers_end(buf: &[u8], mut pos: usize) -> Result<Option<usize>, ParseError> {
    loop {
        let Some(end) = find_crlf(buf, pos) else {
            return Ok(None);
        };
        if end == pos {
            return Ok(Some(end + 2));
        }
        let line = buf.get(pos..end).ok_or(ParseError::Malformed)?;
        if !line.contains(&b':') || !line.iter().copied().all(is_value_byte) {
            return Err(ParseError::Malformed);
        }
        pos = end + 2;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn decode(input: &[u8]) -> Result<Option<(Vec<u8>, usize)>, ParseError> {
        let mut buf = input.to_vec();
        Ok(decode_chunked(&mut buf, 1024)?.map(|d| (buf[..d.body_len].to_vec(), d.consumed)))
    }

    #[test]
    fn decodes_chunks_and_reports_consumed() {
        let input = b"4\r\nWiki\r\n5;ext=1\r\npedia\r\nE\r\n in\r\n\r\nchunks.\r\n0\r\n\r\nNEXT";
        let (body, consumed) = decode(input).unwrap().unwrap();
        assert_eq!(body, b"Wikipedia in\r\n\r\nchunks.");
        assert_eq!(&input[consumed..], b"NEXT");
    }

    #[test]
    fn every_prefix_is_incomplete_and_untouched() {
        let input = b"3\r\nabc\r\n10\r\n0123456789abcdef\r\n0\r\nX-T: 1\r\n\r\n";
        for cut in 0..input.len() {
            let mut buf = input[..cut].to_vec();
            assert_eq!(decode_chunked(&mut buf, 1024), Ok(None), "cut at {cut}");
            assert_eq!(buf, &input[..cut]);
        }
        let (body, consumed) = decode(input).unwrap().unwrap();
        assert_eq!(body, b"abc0123456789abcdef");
        assert_eq!(consumed, input.len());
    }

    #[test]
    fn empty_body() {
        assert_eq!(decode(b"0\r\n\r\n").unwrap().unwrap(), (vec![], 5));
    }

    #[test]
    fn rejects_bad_framing() {
        assert_eq!(decode(b"zz\r\nab\r\n0\r\n\r\n"), Err(ParseError::Malformed));
        assert_eq!(decode(b"\r\nab\r\n0\r\n\r\n"), Err(ParseError::Malformed));
        assert_eq!(decode(b"2\r\nabXX0\r\n\r\n"), Err(ParseError::Malformed));
        assert_eq!(decode(b"2\r\nabX"), Err(ParseError::Malformed));
        assert_eq!(decode(b"+2\r\nab\r\n0\r\n\r\n"), Err(ParseError::Malformed));
        assert_eq!(
            decode(b"0\r\nnot a trailer\r\n\r\n"),
            Err(ParseError::Malformed)
        );
        assert_eq!(decode(b"11111111111111111\r\n"), Err(ParseError::Malformed));
        assert_eq!(decode(&[b'1'; 200]), Err(ParseError::Malformed));
    }

    #[test]
    fn enforces_body_limit() {
        let mut buf = b"5\r\nhello\r\n5\r\nworld\r\n0\r\n\r\n".to_vec();
        assert_eq!(decode_chunked(&mut buf, 9), Err(ParseError::BodyTooLarge));
        let mut buf = b"ffffffffffffffff\r\n".to_vec();
        assert_eq!(decode_chunked(&mut buf, 9), Err(ParseError::BodyTooLarge));
    }
}
