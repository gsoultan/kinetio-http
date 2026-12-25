use kinetio_http_core::is_value_byte;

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

/// Decodes a chunked body in place as it arrives, remembering how far it
/// got. However the body is cut into packets, each of its bytes is looked
/// at a fixed number of times.
#[derive(Clone, Copy, Debug, Default)]
pub struct ChunkedBody {
    decoder: ChunkDecoder,
    /// Encoded bytes used so far.
    read: usize,
    /// Decoded bytes so far, at the front of the buffer.
    written: usize,
}

impl ChunkedBody {
    /// Decode what has arrived. `buf` starts at the first chunk-size line
    /// and must hold what the previous call left in it, plus any new
    /// bytes. Returns `Ok(None)` until the whole body has arrived.
    ///
    /// # Errors
    /// If the encoding is invalid or the decoded body exceeds `max_body`.
    pub fn decode(
        &mut self,
        buf: &mut [u8],
        max_body: usize,
    ) -> Result<Option<Decoded>, ParseError> {
        loop {
            match self.decoder.stage {
                Stage::Size => {
                    let Some((size, data)) = chunk_header(buf, self.read)? else {
                        return Ok(None);
                    };
                    self.read = data;
                    self.decoder.stage = if size == 0 {
                        Stage::Trailers
                    } else {
                        if size > max_body.saturating_sub(self.written) {
                            return Err(ParseError::BodyTooLarge);
                        }
                        Stage::Data(size)
                    };
                }
                Stage::Data(left) => {
                    let n = left.min(buf.len().saturating_sub(self.read));
                    if n == 0 {
                        return Ok(None);
                    }
                    // In bounds: `written` never passes `read`, and `read + n`
                    // is at most the length.
                    buf.copy_within(self.read..self.read + n, self.written);
                    self.read += n;
                    self.written += n;
                    self.decoder.stage = if left == n {
                        Stage::DataEnd
                    } else {
                        Stage::Data(left - n)
                    };
                }
                Stage::DataEnd => match buf.get(self.read..).unwrap_or(&[]) {
                    [b'\r', b'\n', ..] => {
                        self.read += 2;
                        self.decoder.stage = Stage::Size;
                    }
                    [] | [b'\r'] => return Ok(None),
                    _ => return Err(ParseError::Malformed),
                },
                Stage::Trailers => match trailers_end(buf, self.read)? {
                    Some(end) => {
                        self.read = end;
                        self.decoder.stage = Stage::Done;
                    }
                    None if buf.len().saturating_sub(self.read) > MAX_TRAILERS => {
                        return Err(ParseError::Malformed);
                    }
                    None => return Ok(None),
                },
                Stage::Done => {
                    return Ok(Some(Decoded {
                        body_len: self.written,
                        consumed: self.read,
                    }))
                }
            }
        }
    }
}

/// Most bytes of trailer fields accepted after a chunked body that is
/// decoded as it arrives.
const MAX_TRAILERS: usize = 8 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Stage {
    /// At a chunk-size line.
    Size,
    /// Inside a chunk with this many bytes still to come.
    Data(usize),
    /// At the line ending after a chunk's data.
    DataEnd,
    /// After the last chunk, before the end of the trailer section.
    Trailers,
    Done,
}

/// Decodes a chunked body a piece at a time, for bodies that are read as
/// they arrive rather than buffered whole.
#[derive(Clone, Copy, Debug)]
pub struct ChunkDecoder {
    stage: Stage,
}

impl Default for ChunkDecoder {
    fn default() -> Self {
        ChunkDecoder::new()
    }
}

impl ChunkDecoder {
    /// A decoder at the first chunk-size line.
    #[must_use]
    pub const fn new() -> ChunkDecoder {
        ChunkDecoder { stage: Stage::Size }
    }

    /// Whether the body and its trailer section are complete.
    #[must_use]
    pub fn is_done(&self) -> bool {
        self.stage == Stage::Done
    }

    /// Decode from the front of `input`, appending at most `budget` body
    /// bytes to `out`. Returns how many bytes of `input` were used; the
    /// caller keeps the rest and offers it again with whatever arrives
    /// next. Trailer fields are validated and discarded.
    ///
    /// # Errors
    /// If the encoding is invalid.
    pub fn decode(
        &mut self,
        input: &[u8],
        out: &mut Vec<u8>,
        budget: usize,
    ) -> Result<usize, ParseError> {
        let mut pos = 0usize;
        let mut budget = budget;
        loop {
            match self.stage {
                Stage::Size => {
                    let Some((size, data)) = chunk_header(input, pos)? else {
                        break;
                    };
                    pos = data;
                    self.stage = if size == 0 {
                        Stage::Trailers
                    } else {
                        Stage::Data(size)
                    };
                }
                Stage::Data(left) => {
                    let available = input.get(pos..).unwrap_or(&[]);
                    let n = left.min(available.len()).min(budget);
                    if n == 0 {
                        break;
                    }
                    out.extend_from_slice(available.get(..n).unwrap_or(&[]));
                    pos += n;
                    budget -= n;
                    self.stage = if left == n {
                        Stage::DataEnd
                    } else {
                        Stage::Data(left - n)
                    };
                }
                Stage::DataEnd => match input.get(pos..).unwrap_or(&[]) {
                    [b'\r', b'\n', ..] => {
                        pos += 2;
                        self.stage = Stage::Size;
                    }
                    [] | [b'\r'] => break,
                    _ => return Err(ParseError::Malformed),
                },
                Stage::Trailers => match trailers_end(input, pos)? {
                    Some(end) => {
                        pos = end;
                        self.stage = Stage::Done;
                    }
                    None if input.len().saturating_sub(pos) > MAX_TRAILERS => {
                        return Err(ParseError::Malformed);
                    }
                    None => break,
                },
                Stage::Done => break,
            }
        }
        Ok(pos)
    }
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

    /// Feed `input` to a streaming decoder `step` bytes at a time.
    fn stream(input: &[u8], step: usize, budget: usize) -> Result<(Vec<u8>, usize), ParseError> {
        let mut decoder = ChunkDecoder::new();
        let (mut held, mut body, mut used) = (Vec::new(), Vec::new(), 0);
        let mut pieces = input.chunks(step);
        loop {
            let n = decoder.decode(&held, &mut body, budget)?;
            held.drain(..n);
            used += n;
            if decoder.is_done() {
                return Ok((body, used));
            }
            if n == 0 {
                match pieces.next() {
                    Some(piece) => held.extend_from_slice(piece),
                    None => return Ok((body, used)),
                }
            }
        }
    }

    #[test]
    fn streaming_decoder_matches_the_buffered_one() {
        let input =
            b"4\r\nWiki\r\n5;ext=1\r\npedia\r\nE\r\n in\r\n\r\nchunks.\r\n0\r\nX-T: 1\r\n\r\nNEXT";
        for step in 1..input.len() {
            for budget in [1, 3, 1024] {
                let (body, used) = stream(input, step, budget).unwrap();
                assert_eq!(body, b"Wikipedia in\r\n\r\nchunks.", "step {step}");
                assert_eq!(&input[used..], b"NEXT", "step {step}");
            }
        }
    }

    #[test]
    fn incremental_decoder_matches_the_one_shot_one() {
        let good =
            b"4\r\nWiki\r\n5;ext=1\r\npedia\r\nE\r\n in\r\n\r\nchunks.\r\n0\r\nX-T: 1\r\n\r\nNEXT";
        for step in 1..=good.len() {
            let mut body = ChunkedBody::default();
            let mut buf = Vec::new();
            let mut done = None;
            for piece in good.chunks(step) {
                buf.extend_from_slice(piece);
                done = body.decode(&mut buf, 1024).unwrap();
            }
            let done = done.unwrap();
            assert_eq!(&buf[..done.body_len], b"Wikipedia in\r\n\r\nchunks.");
            assert_eq!(&buf[done.consumed..], b"NEXT");
        }
        let one = |input: &[u8], max| ChunkedBody::default().decode(&mut input.to_vec(), max);
        assert_eq!(
            one(b"5\r\nhello\r\n5\r\n", 9),
            Err(ParseError::BodyTooLarge)
        );
        assert_eq!(
            one(b"ffffffffffffffff\r\n", 9),
            Err(ParseError::BodyTooLarge)
        );
        assert_eq!(one(b"2\r\nabX", 9), Err(ParseError::Malformed));
        let mut endless = b"0\r\n".to_vec();
        while endless.len() < 2 * MAX_TRAILERS {
            endless.extend_from_slice(b"x-filler: yes\r\n");
        }
        assert_eq!(one(&endless, 9), Err(ParseError::Malformed));
    }

    #[test]
    fn streaming_decoder_rejects_bad_framing() {
        for bad in [
            &b"zz\r\nab\r\n0\r\n\r\n"[..],
            b"2\r\nabXX0\r\n\r\n",
            b"2\r\nabX",
            b"0\r\nnot a trailer\r\n\r\n",
            b"11111111111111111\r\n",
        ] {
            assert_eq!(stream(bad, 1, 1024), Err(ParseError::Malformed), "{bad:?}");
        }
        let mut endless = b"0\r\n".to_vec();
        while endless.len() < 2 * MAX_TRAILERS {
            endless.extend_from_slice(b"x-filler: yes\r\n");
        }
        assert_eq!(stream(&endless, 4096, 1024), Err(ParseError::Malformed));
    }
}
