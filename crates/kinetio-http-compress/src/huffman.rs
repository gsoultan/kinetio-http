//! Huffman codes as DEFLATE uses them: canonical, described by the
//! length of each symbol's code alone (RFC 1951 section 3.2.2).

/// Bits the decoder's lookup table resolves in one step.
const FAST_BITS: u32 = 10;

/// Reverse the low `len` bits of `code`. DEFLATE sends Huffman codes most
/// significant bit first into a stream that is otherwise least first.
const fn reverse(code: u16, len: u8) -> u16 {
    if len == 0 {
        0
    } else {
        code.reverse_bits() >> (16 - len as u32)
    }
}

/// Choose code lengths for `freqs` that are optimal subject to no code
/// being longer than `limit` bits. Symbols that never occur get length
/// zero. At least two symbols always get a code, as zlib does, because
/// some decoders refuse a code with a single symbol.
pub(crate) fn build_lengths(freqs: &[u32], limit: u8, lens: &mut [u8]) {
    lens.fill(0);
    // (frequency, symbol), least frequent first.
    let mut leaves: Vec<(u64, u16)> = freqs
        .iter()
        .enumerate()
        .filter(|(_, &f)| f > 0)
        .map(|(symbol, &f)| (u64::from(f), symbol as u16))
        .collect();
    for filler in 0..2u16 {
        if leaves.len() < 2 && !leaves.iter().any(|&(_, symbol)| symbol == filler) {
            leaves.push((1, filler));
        }
    }
    leaves.sort_unstable();
    let n = leaves.len();

    // Build the tree with two queues: the sorted leaves, and the inner
    // nodes, which are created in order of weight. Node `i < n` is leaf
    // `i`; node `n + j` is the `j`th inner node.
    let mut weight: Vec<u64> = leaves.iter().map(|&(f, _)| f).collect();
    let mut parent = vec![0usize; 2 * n - 1];
    let (mut leaf, mut inner) = (0, n);
    for node in n..2 * n - 1 {
        let mut total = 0;
        for _ in 0..2 {
            let leaf_weight = weight.get(leaf).filter(|_| leaf < n);
            let inner_weight = weight.get(inner).filter(|_| inner < node);
            let take_leaf = match (leaf_weight, inner_weight) {
                (Some(l), Some(i)) => l <= i,
                (Some(_), None) => true,
                _ => false,
            };
            let taken = if take_leaf { &mut leaf } else { &mut inner };
            total += weight.get(*taken).copied().unwrap_or(0);
            if let Some(slot) = parent.get_mut(*taken) {
                *slot = node;
            }
            *taken += 1;
        }
        weight.push(total);
    }
    // Depths, from the root (the last node) down.
    let mut depth = vec![0u32; 2 * n - 1];
    for node in (0..2 * n - 2).rev() {
        let above = parent.get(node).and_then(|&p| depth.get(p)).copied();
        if let Some(slot) = depth.get_mut(node) {
            *slot = above.unwrap_or(0) + 1;
        }
    }

    // How many codes there are of each length, with the too-long ones
    // moved up to the limit...
    let limit = usize::from(limit);
    let mut count = vec![0u32; limit + 1];
    for &d in depth.iter().take(n) {
        if let Some(slot) = count.get_mut((d as usize).min(limit)) {
            *slot += 1;
        }
    }
    // ...which over-fills the code space. Lengthen the cheapest codes
    // until it fits again (the method miniz uses).
    let mut total: u64 = (1..=limit)
        .map(|len| u64::from(count.get(len).copied().unwrap_or(0)) << (limit - len))
        .sum();
    while total > 1u64 << limit {
        if let Some(longest) = count.get_mut(limit) {
            *longest -= 1;
        }
        for len in (1..limit).rev() {
            if count.get(len).copied().unwrap_or(0) > 0 {
                if let Some(slot) = count.get_mut(len) {
                    *slot -= 1;
                }
                if let Some(slot) = count.get_mut(len + 1) {
                    *slot += 2;
                }
                break;
            }
        }
        total -= 1;
    }
    // The least frequent symbols get the longest codes.
    let mut symbols = leaves.iter().map(|&(_, symbol)| usize::from(symbol));
    for len in (1..=limit).rev() {
        for _ in 0..count.get(len).copied().unwrap_or(0) {
            if let Some(slot) = symbols.next().and_then(|symbol| lens.get_mut(symbol)) {
                *slot = len as u8;
            }
        }
    }
}

/// Fill `codes` with the canonical code of each symbol, already
/// bit-reversed for the writer.
pub(crate) fn assign_codes(lens: &[u8], codes: &mut [u16]) {
    let mut count = [0u16; 16];
    for &len in lens {
        if let Some(slot) = count.get_mut(usize::from(len)) {
            *slot += 1;
        }
    }
    count[0] = 0;
    let mut next = [0u16; 16];
    let mut code = 0u16;
    for len in 1..16 {
        code = (code + count.get(len - 1).copied().unwrap_or(0)) << 1;
        if let Some(slot) = next.get_mut(len) {
            *slot = code;
        }
    }
    for (&len, out) in lens.iter().zip(codes.iter_mut()) {
        *out = 0;
        if let Some(slot) = next.get_mut(usize::from(len)).filter(|_| len > 0) {
            *out = reverse(*slot, len);
            *slot += 1;
        }
    }
}

/// The code lengths do not describe a usable code.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct BadCode;

/// Decodes one canonical Huffman code.
pub(crate) struct Decoder {
    /// For every `FAST_BITS` bits of input that begin with a short
    /// enough code: `symbol << 4 | length`. Zero otherwise.
    fast: Vec<u16>,
    /// Number of codes of each length.
    count: [u16; 16],
    /// Symbols in order of code.
    symbols: Vec<u16>,
}

impl Decoder {
    /// Build a decoder. A code that leaves bit patterns unused is refused
    /// unless it has exactly one symbol and `allow_single` is set, which
    /// is how a block with no matches describes its distance code.
    pub(crate) fn new(lens: &[u8], allow_single: bool) -> Result<Decoder, BadCode> {
        let mut count = [0u16; 16];
        for &len in lens {
            *count.get_mut(usize::from(len)).ok_or(BadCode)? += 1;
        }
        count[0] = 0;
        let coded: u32 = count.iter().map(|&c| u32::from(c)).sum();
        // Bit patterns still free after each length.
        let mut left = 1i32;
        for &c in count.iter().skip(1) {
            left = (left << 1) - i32::from(c);
            if left < 0 {
                return Err(BadCode);
            }
        }
        if left > 0 && !(allow_single && coded <= 1) {
            return Err(BadCode);
        }

        // Where each length's symbols start in `symbols`.
        let mut offsets = [0u16; 16];
        let mut running = 0;
        for (offset, &c) in offsets.iter_mut().zip(&count) {
            *offset = running;
            running += c;
        }
        let mut symbols = vec![0u16; coded as usize];
        for (symbol, &len) in lens.iter().enumerate() {
            if len > 0 {
                let slot = offsets.get_mut(usize::from(len)).ok_or(BadCode)?;
                *symbols.get_mut(usize::from(*slot)).ok_or(BadCode)? = symbol as u16;
                *slot += 1;
            }
        }

        let mut fast = vec![0u16; 1 << FAST_BITS];
        let mut codes = vec![0u16; lens.len()];
        assign_codes(lens, &mut codes);
        for (symbol, (&len, &code)) in lens.iter().zip(&codes).enumerate() {
            if len == 0 || u32::from(len) > FAST_BITS {
                continue;
            }
            let entry = (symbol as u16) << 4 | u16::from(len);
            let mut at = usize::from(code);
            while let Some(slot) = fast.get_mut(at) {
                *slot = entry;
                at += 1 << len;
            }
        }
        Ok(Decoder {
            fast,
            count,
            symbols,
        })
    }

    /// Decode the symbol at the front of `bits`, the next fifteen bits of
    /// input. Returns the symbol and the length of its code.
    #[inline]
    pub(crate) fn decode(&self, bits: u32) -> Option<(u16, u32)> {
        let entry = self
            .fast
            .get((bits & ((1 << FAST_BITS) - 1)) as usize)
            .copied()
            .unwrap_or(0);
        if entry != 0 {
            return Some((entry >> 4, u32::from(entry & 15)));
        }
        // Longer codes, a bit at a time.
        let (mut code, mut first, mut index) = (0i32, 0i32, 0i32);
        for len in 1..16u32 {
            code |= ((bits >> (len - 1)) & 1) as i32;
            let count = i32::from(self.count.get(len as usize).copied().unwrap_or(0));
            if code - count < first {
                let symbol = self.symbols.get((index + code - first) as usize)?;
                return Some((*symbol, len));
            }
            index += count;
            first = (first + count) << 1;
            code <<= 1;
        }
        None
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    fn kraft(lens: &[u8]) -> f64 {
        lens.iter()
            .filter(|&&l| l > 0)
            .map(|&l| 0.5f64.powi(i32::from(l)))
            .sum()
    }

    #[test]
    fn the_rfc_example_code() {
        // RFC 1951 section 3.2.2: lengths (3,3,3,3,3,2,4,4) for A..H.
        let lens = [3, 3, 3, 3, 3, 2, 4, 4];
        let mut codes = [0u16; 8];
        assign_codes(&lens, &mut codes);
        let expected = [0b010, 0b011, 0b100, 0b101, 0b110, 0b00, 0b1110, 0b1111];
        for ((&code, &len), want) in codes.iter().zip(&lens).zip(expected) {
            assert_eq!(reverse(code, len), want);
        }
        let decoder = Decoder::new(&lens, false).unwrap();
        for (symbol, (&code, &len)) in codes.iter().zip(&lens).enumerate() {
            assert_eq!(
                decoder.decode(u32::from(code)),
                Some((symbol as u16, u32::from(len)))
            );
        }
    }

    #[test]
    fn lengths_are_complete_and_within_the_limit() {
        // Fibonacci-like frequencies make the deepest possible tree.
        let mut fib = vec![1u32, 1];
        while fib.len() < 40 {
            fib.push(fib[fib.len() - 1] + fib[fib.len() - 2]);
        }
        let flat = vec![7u32; 286];
        let mut sparse = vec![0u32; 286];
        sparse[65] = 1000;
        sparse[256] = 1;
        sparse[100] = 3;
        for (freqs, limit) in [
            (&fib, 15u8),
            (&fib, 7),
            (&flat, 15),
            (&flat, 9),
            (&sparse, 15),
        ] {
            let mut lens = vec![0u8; freqs.len()];
            build_lengths(freqs, limit, &mut lens);
            assert!(lens.iter().all(|&l| l <= limit));
            assert!((kraft(&lens) - 1.0).abs() < 1e-9, "{lens:?}");
            for (&f, &l) in freqs.iter().zip(&lens) {
                assert_eq!(f > 0, l > 0);
            }
            assert!(Decoder::new(&lens, false).is_ok());
        }
        // More frequent symbols never get longer codes.
        let mut lens = vec![0u8; fib.len()];
        build_lengths(&fib, 15, &mut lens);
        assert!(lens.windows(2).all(|w| w[0] >= w[1]), "{lens:?}");
    }

    #[test]
    fn one_or_no_symbols_still_make_a_complete_code() {
        let mut lens = [0u8; 30];
        build_lengths(&[0; 30], 15, &mut lens);
        assert_eq!((lens[0], lens[1], kraft(&lens)), (1, 1, 1.0));
        let mut freqs = [0u32; 30];
        freqs[9] = 5;
        build_lengths(&freqs, 15, &mut lens);
        assert_eq!((lens[0], lens[9], kraft(&lens)), (1, 1, 1.0));
        freqs[9] = 0;
        freqs[0] = 5;
        build_lengths(&freqs, 15, &mut lens);
        assert_eq!((lens[0], lens[1]), (1, 1));
    }

    #[test]
    fn unusable_codes_are_refused() {
        // Over-subscribed: three codes of one bit.
        assert!(Decoder::new(&[1, 1, 1], false).is_err());
        // Incomplete: allowed only for a single symbol, where asked.
        assert!(Decoder::new(&[2, 2, 2], false).is_err());
        assert!(Decoder::new(&[0, 1], false).is_err());
        assert!(Decoder::new(&[0, 1], true).is_ok());
        assert!(Decoder::new(&[0, 0], true).is_ok());
        assert!(Decoder::new(&[16], false).is_err());
        // A pattern that is no code decodes to nothing.
        let single = Decoder::new(&[0, 1], true).unwrap();
        assert_eq!(single.decode(0), Some((1, 1)));
        assert_eq!(single.decode(0x7FFF), None);
    }
}
