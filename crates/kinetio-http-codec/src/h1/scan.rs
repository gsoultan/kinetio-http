//! Searching message heads eight bytes at a time.
//!
//! Plain integer arithmetic on `u64`s, so x86-64 and ARM run the same code
//! and no `unsafe` is needed. Each `*_mask` function sets the top bit of
//! every byte that matches. A borrow can also set bits above a true match,
//! never below one, so the lowest set bit is always exact.

use kinetio_http_core::is_value_byte;

const LOW: u64 = 0x0101_0101_0101_0101;
const HIGH: u64 = 0x8080_8080_8080_8080;

/// Bytes equal to `b`.
#[inline]
const fn eq_mask(word: u64, b: u8) -> u64 {
    let x = word ^ (LOW * b as u64);
    x.wrapping_sub(LOW) & !x & HIGH
}

/// Bytes below `n`, which must be at most 128.
#[inline]
const fn below_mask(word: u64, n: u8) -> u64 {
    word.wrapping_sub(LOW * n as u64) & !word & HIGH
}

/// Position in `buf` of the first byte for which `mask` sets a bit, where
/// `is_match` says the same of a single byte.
#[inline]
fn find(buf: &[u8], mask: impl Fn(u64) -> u64, is_match: impl Fn(u8) -> bool) -> Option<usize> {
    let mut at = 0;
    let mut rest = buf;
    while let Some((word, tail)) = rest.split_first_chunk::<8>() {
        let found = mask(u64::from_le_bytes(*word));
        if found != 0 {
            return Some(at + (found.trailing_zeros() / 8) as usize);
        }
        at += 8;
        rest = tail;
    }
    rest.iter().position(|&b| is_match(b)).map(|p| at + p)
}

/// Position of the first `b` in `buf`.
#[inline]
pub(super) fn find_byte(buf: &[u8], b: u8) -> Option<usize> {
    find(buf, |w| eq_mask(w, b), |x| x == b)
}

/// Position of the first byte that may not appear in a header value: a
/// control character other than a tab.
#[inline]
pub(super) fn find_non_value(buf: &[u8]) -> Option<usize> {
    let mut from = 0;
    loop {
        let rest = buf.get(from..)?;
        let at = from
            + find(
                rest,
                |w| below_mask(w, 0x20) | eq_mask(w, 0x7f),
                |b| b < 0x20 || b == 0x7f,
            )?;
        if !buf.get(at).copied().is_some_and(is_value_byte) {
            return Some(at);
        }
        from = at + 1;
    }
}

/// Position of the first byte outside `!` to `~`, the visible ASCII
/// characters.
#[inline]
pub(super) fn find_non_visible(buf: &[u8]) -> Option<usize> {
    find(
        buf,
        |w| below_mask(w, 0x21) | eq_mask(w, 0x7f) | (w & HIGH),
        |b| !(0x21..=0x7e).contains(&b),
    )
}

/// Position of the first CRLF at or after `from`.
pub(super) fn find_crlf(buf: &[u8], from: usize) -> Option<usize> {
    let mut from = from;
    loop {
        let at = from + find_byte(buf.get(from..)?, b'\r')?;
        if buf.get(at + 1) == Some(&b'\n') {
            return Some(at);
        }
        from = at + 1;
    }
}

/// Position of the empty line that ends a message head, the first
/// `CR LF CR LF` at or after `from`.
///
/// When it is not there yet, a later search of the same bytes plus some
/// more need only start three bytes before the end of what was searched.
#[must_use]
pub fn find_head_end(buf: &[u8], from: usize) -> Option<usize> {
    let mut from = from;
    loop {
        let at = from + find_byte(buf.get(from..)?, b'\r')?;
        if buf.get(at..)?.starts_with(b"\r\n\r\n") {
            return Some(at);
        }
        from = at + 1;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every search agrees with the obvious one, for every byte value at
    /// every position, next to bytes that make the borrows go wrong.
    #[test]
    fn searches_match_the_bytewise_ones() {
        for filler in [b'a', b' ', b'!', b'~', 0x80, 0xff] {
            for len in 0..20 {
                for at in 0..len {
                    for b in 0..=255u8 {
                        let mut buf = vec![filler; len];
                        buf[at] = b;
                        if at + 1 < len {
                            buf[at + 1] = b.wrapping_add(1);
                        }
                        let naive = |f: &dyn Fn(u8) -> bool| buf.iter().position(|&x| f(x));
                        assert_eq!(find_byte(&buf, b), naive(&|x| x == b));
                        assert_eq!(find_byte(&buf, b'\r'), naive(&|x| x == b'\r'));
                        assert_eq!(find_non_value(&buf), naive(&|x| !is_value_byte(x)));
                        assert_eq!(
                            find_non_visible(&buf),
                            naive(&|x| !(0x21..=0x7e).contains(&x))
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn line_and_head_ends() {
        // Every string of CR, LF and a letter up to nine bytes long.
        for len in 0..10u32 {
            for mut n in 0..3u32.pow(len) {
                let mut buf = Vec::new();
                for _ in 0..len {
                    buf.push(b"\r\nx"[(n % 3) as usize]);
                    n /= 3;
                }
                let crlf = buf.windows(2).position(|w| w == b"\r\n");
                assert_eq!(find_crlf(&buf, 0), crlf, "{buf:?}");
                let end = buf.windows(4).position(|w| w == b"\r\n\r\n");
                assert_eq!(find_head_end(&buf, 0), end, "{buf:?}");
            }
        }
        assert_eq!(find_crlf(b"a\r\n", 9), None);
        assert_eq!(find_head_end(b"\r\n\r\n", 1), None);
    }
}
