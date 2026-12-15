//! The compressor: LZ77 matching through hash chains, then Huffman
//! coding with whichever of the three block types is smallest.

use crate::bits::BitWriter;
use crate::huffman::{assign_codes, build_lengths};
use crate::tables::{
    fixed_litlen, CODE_LENGTH_ORDER, DIST, DISTANCES, END, FIXED_DIST, LENGTHS, LITLEN, MAX_BITS,
    MAX_MATCH, MIN_MATCH, WINDOW,
};

const HASH_BITS: u32 = 15;
/// Earlier positions tried for each match.
const MAX_CHAIN: usize = 48;
/// A match this long is taken without looking for a longer one.
const GOOD_ENOUGH: usize = 96;
/// Literals and matches per block. A block gets its own Huffman codes,
/// so shorter blocks follow the data more closely at the cost of more
/// code descriptions.
const BLOCK_TOKENS: usize = 1 << 15;
/// A stored block holds at most this many bytes.
const MAX_STORED: usize = 65_535;

/// A match, packed: bit 31 set, the length less three in bits 16 to 23,
/// the distance less one below. Anything else is a literal byte.
const MATCH: u32 = 1 << 31;

/// The symbol for a match length, and its extra bits and their value.
fn length_symbol(len: usize) -> (usize, u32, u32) {
    let at = LENGTHS
        .iter()
        .rposition(|&(base, _)| usize::from(base) <= len)
        .unwrap_or(0);
    let (base, extra) = LENGTHS.get(at).copied().unwrap_or((3, 0));
    (257 + at, u32::from(extra), (len - usize::from(base)) as u32)
}

/// The same for a match distance.
fn distance_symbol(dist: usize) -> (usize, u32, u32) {
    let at = DISTANCES
        .iter()
        .rposition(|&(base, _)| usize::from(base) <= dist)
        .unwrap_or(0);
    let (base, extra) = DISTANCES.get(at).copied().unwrap_or((1, 0));
    (at, u32::from(extra), (dist - usize::from(base)) as u32)
}

/// A Huffman code ready for writing.
struct Code {
    lens: Vec<u8>,
    codes: Vec<u16>,
}

impl Code {
    fn from_lens(lens: &[u8]) -> Code {
        let mut codes = vec![0; lens.len()];
        assign_codes(lens, &mut codes);
        Code {
            lens: lens.to_vec(),
            codes,
        }
    }

    #[inline]
    fn put(&self, writer: &mut BitWriter<'_>, symbol: usize) {
        let code = self.codes.get(symbol).copied().unwrap_or(0);
        let len = self.lens.get(symbol).copied().unwrap_or(0);
        writer.put(u32::from(code), u32::from(len));
    }

    /// Bits needed to send symbols with these frequencies.
    fn cost(&self, freqs: &[u32]) -> u64 {
        freqs
            .iter()
            .zip(&self.lens)
            .map(|(&f, &l)| u64::from(f) * u64::from(l))
            .sum()
    }
}

/// A DEFLATE compressor. It keeps its tables between calls, so one
/// should be reused for many buffers.
pub struct Deflater {
    /// For each hash, the latest position with it, plus one.
    head: Vec<u32>,
    /// For each position in the window, the previous one with its hash.
    prev: Vec<u32>,
    tokens: Vec<u32>,
    /// Lookup from match length and distance to symbol, built once.
    length_symbols: Vec<(u16, u8, u8)>,
    fixed: (Code, Code),
}

impl std::fmt::Debug for Deflater {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Deflater").finish_non_exhaustive()
    }
}

impl Default for Deflater {
    fn default() -> Self {
        Deflater::new()
    }
}

impl Deflater {
    /// A compressor.
    #[must_use]
    pub fn new() -> Deflater {
        let length_symbols = (0..=MAX_MATCH)
            .map(|len| {
                let (symbol, extra, value) = length_symbol(len.max(MIN_MATCH));
                (symbol as u16, extra as u8, value as u8)
            })
            .collect();
        Deflater {
            head: vec![0; 1 << HASH_BITS],
            prev: vec![0; WINDOW],
            tokens: Vec::with_capacity(BLOCK_TOKENS),
            length_symbols,
            fixed: (
                Code::from_lens(&fixed_litlen()),
                Code::from_lens(&FIXED_DIST),
            ),
        }
    }

    /// Append `input` to `out` as one complete DEFLATE stream.
    pub fn compress(&mut self, input: &[u8], out: &mut Vec<u8>) {
        self.head.fill(0);
        let mut writer = BitWriter::new(out);
        let mut block_start = 0;
        let mut at = 0;
        self.tokens.clear();
        while at < input.len() {
            let (len, dist) = self.longest_match(input, at);
            if len >= MIN_MATCH {
                self.tokens
                    .push(MATCH | ((len - MIN_MATCH) as u32) << 16 | (dist - 1) as u32);
                // Positions inside the match can start later matches.
                for inside in at + 1..at + len {
                    self.insert(input, inside);
                }
                at += len;
            } else {
                self.tokens
                    .push(u32::from(input.get(at).copied().unwrap_or(0)));
                at += 1;
            }
            if self.tokens.len() >= BLOCK_TOKENS {
                let block = input.get(block_start..at).unwrap_or(&[]);
                self.write_block(&mut writer, block, at == input.len());
                self.tokens.clear();
                block_start = at;
            }
        }
        if !self.tokens.is_empty() || input.is_empty() {
            let block = input.get(block_start..).unwrap_or(&[]);
            self.write_block(&mut writer, block, true);
            self.tokens.clear();
        }
        writer.align();
    }

    #[inline]
    fn hash(input: &[u8], at: usize) -> Option<usize> {
        let &[a, b, c] = input.get(at..at + MIN_MATCH)?.first_chunk()?;
        let key = u32::from(a) << 16 | u32::from(b) << 8 | u32::from(c);
        Some((key.wrapping_mul(0x9E37_79B1) >> (32 - HASH_BITS)) as usize)
    }

    /// Record position `at` so that later positions can match it.
    #[inline]
    fn insert(&mut self, input: &[u8], at: usize) -> u32 {
        let Some(hash) = Deflater::hash(input, at) else {
            return 0;
        };
        let Some(head) = self.head.get_mut(hash) else {
            return 0;
        };
        let earlier = *head;
        *head = at as u32 + 1;
        if let Some(slot) = self.prev.get_mut(at % WINDOW) {
            *slot = earlier;
        }
        earlier
    }

    /// The longest earlier copy of what starts at `at`, as a length and
    /// a distance back. Records `at` on the way.
    fn longest_match(&mut self, input: &[u8], at: usize) -> (usize, usize) {
        let mut candidate = self.insert(input, at);
        let here = input.get(at..).unwrap_or(&[]);
        let here = here.get(..here.len().min(MAX_MATCH)).unwrap_or(&[]);
        let (mut best_len, mut best_dist) = (0, 0);
        for _ in 0..MAX_CHAIN {
            if candidate == 0 {
                break;
            }
            let earlier = candidate as usize - 1;
            let dist = at - earlier;
            if dist > WINDOW {
                break;
            }
            let there = input.get(earlier..).unwrap_or(&[]);
            // Only a candidate that agrees one past the best so far can
            // beat it.
            if there.get(best_len) == here.get(best_len) {
                let len = here.iter().zip(there).take_while(|(a, b)| a == b).count();
                if len > best_len {
                    (best_len, best_dist) = (len, dist);
                    if len >= GOOD_ENOUGH || len == here.len() {
                        break;
                    }
                }
            }
            candidate = self.prev.get(earlier % WINDOW).copied().unwrap_or(0);
        }
        // A three-byte match far away costs more than three literals.
        if best_len == MIN_MATCH && best_dist > 4096 {
            return (0, 0);
        }
        (best_len, best_dist)
    }

    /// Write the tokens gathered so far, which stand for `raw`, as one
    /// block of whichever type is smallest.
    fn write_block(&self, writer: &mut BitWriter<'_>, raw: &[u8], last: bool) {
        let mut litlen_freq = [0u32; LITLEN];
        let mut dist_freq = [0u32; DIST];
        let mut extra_bits = 0u64;
        for &token in &self.tokens {
            if token & MATCH == 0 {
                if let Some(slot) = litlen_freq.get_mut(token as usize) {
                    *slot += 1;
                }
                continue;
            }
            let len = ((token >> 16) & 0xFF) as usize + MIN_MATCH;
            let (symbol, extra, _) = self.length_symbols.get(len).copied().unwrap_or((257, 0, 0));
            let (dist_symbol, dist_extra, _) = distance_symbol((token & 0xFFFF) as usize + 1);
            if let Some(slot) = litlen_freq.get_mut(usize::from(symbol)) {
                *slot += 1;
            }
            if let Some(slot) = dist_freq.get_mut(dist_symbol) {
                *slot += 1;
            }
            extra_bits += u64::from(extra) + u64::from(dist_extra);
        }
        litlen_freq[END] = 1;

        let mut litlen_lens = [0u8; LITLEN];
        let mut dist_lens = [0u8; DIST];
        build_lengths(&litlen_freq[..286], MAX_BITS, &mut litlen_lens[..286]);
        build_lengths(&dist_freq, MAX_BITS, &mut dist_lens);
        let dynamic = (Code::from_lens(&litlen_lens), Code::from_lens(&dist_lens));
        let header = DynamicHeader::new(&litlen_lens, &dist_lens);

        let dynamic_cost =
            header.bits + dynamic.0.cost(&litlen_freq) + dynamic.1.cost(&dist_freq) + extra_bits;
        let fixed_cost =
            self.fixed.0.cost(&litlen_freq) + self.fixed.1.cost(&dist_freq) + extra_bits;
        // Each stored block starts at a byte boundary with four bytes of
        // length; count the padding as a whole byte.
        let stored_blocks = raw.len().div_ceil(MAX_STORED).max(1) as u64;
        let stored_cost = stored_blocks * 40 + raw.len() as u64 * 8;

        if stored_cost <= dynamic_cost.min(fixed_cost) + 3 {
            let mut pieces = raw.chunks(MAX_STORED).peekable();
            loop {
                let piece = pieces.next().unwrap_or(&[]);
                let end = pieces.peek().is_none();
                writer.put(u32::from(last && end), 1);
                writer.put(0, 2);
                writer.align();
                let len = piece.len() as u16;
                writer.bytes(&len.to_le_bytes());
                writer.bytes(&(!len).to_le_bytes());
                writer.bytes(piece);
                if end {
                    break;
                }
            }
            return;
        }
        writer.put(u32::from(last), 1);
        let (litlen, dist) = if fixed_cost <= dynamic_cost {
            writer.put(1, 2);
            (&self.fixed.0, &self.fixed.1)
        } else {
            writer.put(2, 2);
            header.write(writer);
            (&dynamic.0, &dynamic.1)
        };
        for &token in &self.tokens {
            if token & MATCH == 0 {
                litlen.put(writer, token as usize);
                continue;
            }
            let len = ((token >> 16) & 0xFF) as usize + MIN_MATCH;
            let (symbol, extra, value) =
                self.length_symbols.get(len).copied().unwrap_or((257, 0, 0));
            litlen.put(writer, usize::from(symbol));
            writer.put(u32::from(value), u32::from(extra));
            let (symbol, extra, value) = distance_symbol((token & 0xFFFF) as usize + 1);
            dist.put(writer, symbol);
            writer.put(value, extra);
        }
        litlen.put(writer, END);
    }
}

/// The description of a dynamic block's two codes: their lengths,
/// run-length encoded and Huffman coded in turn (RFC 1951 section
/// 3.2.7).
struct DynamicHeader {
    /// Number of literal/length and distance lengths sent.
    litlen_count: usize,
    dist_count: usize,
    /// Number of code-length code lengths sent.
    order_count: usize,
    /// Run-length symbols with their extra bits: (symbol, bits, value).
    runs: Vec<(u8, u8, u8)>,
    code: Code,
    /// Bits the whole description takes.
    bits: u64,
}

impl DynamicHeader {
    fn new(litlen_lens: &[u8], dist_lens: &[u8]) -> DynamicHeader {
        let used = |lens: &[u8], least: usize| {
            lens.iter()
                .rposition(|&len| len != 0)
                .map_or(least, |at| (at + 1).max(least))
        };
        let litlen_count = used(litlen_lens, 257);
        let dist_count = used(dist_lens, 1);
        let lens: Vec<u8> = litlen_lens
            .iter()
            .take(litlen_count)
            .chain(dist_lens.iter().take(dist_count))
            .copied()
            .collect();

        let mut runs = Vec::new();
        let mut at = 0;
        while let Some(&len) = lens.get(at) {
            let run = lens
                .get(at..)
                .unwrap_or(&[])
                .iter()
                .take_while(|&&l| l == len)
                .count();
            let mut left = run;
            if len == 0 {
                while left >= 11 {
                    let n = left.min(138);
                    runs.push((18, 7, (n - 11) as u8));
                    left -= n;
                }
                if left >= 3 {
                    runs.push((17, 3, (left - 3) as u8));
                    left = 0;
                }
            } else {
                // The length itself, then repeats of it.
                runs.push((len, 0, 0));
                left -= 1;
                while left >= 3 {
                    let n = left.min(6);
                    runs.push((16, 2, (n - 3) as u8));
                    left -= n;
                }
            }
            runs.extend(std::iter::repeat_n((len, 0, 0), left));
            at += run;
        }

        let mut freqs = [0u32; 19];
        for &(symbol, _, _) in &runs {
            if let Some(slot) = freqs.get_mut(usize::from(symbol)) {
                *slot += 1;
            }
        }
        let mut code_lens = [0u8; 19];
        build_lengths(&freqs, 7, &mut code_lens);
        let length_of = |symbol: u8| code_lens.get(usize::from(symbol)).copied().unwrap_or(0);
        let order_count = CODE_LENGTH_ORDER
            .iter()
            .rposition(|&symbol| length_of(symbol) != 0)
            .map_or(4, |at| (at + 1).max(4));
        let bits = 5
            + 5
            + 4
            + 3 * order_count as u64
            + runs
                .iter()
                .map(|&(symbol, extra, _)| u64::from(length_of(symbol)) + u64::from(extra))
                .sum::<u64>();
        DynamicHeader {
            litlen_count,
            dist_count,
            order_count,
            runs,
            code: Code::from_lens(&code_lens),
            bits,
        }
    }

    fn write(&self, writer: &mut BitWriter<'_>) {
        writer.put((self.litlen_count - 257) as u32, 5);
        writer.put((self.dist_count - 1) as u32, 5);
        writer.put((self.order_count - 4) as u32, 4);
        for &symbol in CODE_LENGTH_ORDER.iter().take(self.order_count) {
            let len = self
                .code
                .lens
                .get(usize::from(symbol))
                .copied()
                .unwrap_or(0);
            writer.put(u32::from(len), 3);
        }
        for &(symbol, extra, value) in &self.runs {
            self.code.put(writer, usize::from(symbol));
            writer.put(u32::from(value), u32::from(extra));
        }
    }
}
