//! Random and damaged compressed data: an error, never a panic.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    missing_docs
)]

use kinetio_http_compress::{gunzip, gzip, inflate, Deflater};

/// A small xorshift generator: the same inputs every run, so that a failure
/// can be repeated. `KINETIO_RANDOM_ROUNDS` multiplies the work.
struct Random(u64);

impl Random {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d) >> 16
    }

    fn below(&mut self, n: usize) -> usize {
        self.next() as usize % n.max(1)
    }

    fn bytes(&mut self, most: usize) -> Vec<u8> {
        (0..self.below(most + 1))
            .map(|_| self.next() as u8)
            .collect()
    }

    /// Change `data` in a few places: flip, insert, remove, repeat, cut.
    fn damage(&mut self, data: &mut Vec<u8>) {
        for _ in 0..self.below(4) {
            let at = self.below(data.len().max(1));
            match self.below(6) {
                0 | 1 if at < data.len() => data[at] = self.next() as u8,
                2 if at < data.len() => data[at] ^= 1 << self.below(8),
                3 => data.insert(at.min(data.len()), self.next() as u8),
                4 if at < data.len() => {
                    let end = (at + 1 + self.below(8)).min(data.len());
                    let piece = data[at..end].to_vec();
                    if self.below(2) == 0 {
                        data.drain(at..end);
                    } else {
                        data.splice(at..at, piece);
                    }
                }
                _ => {
                    if self.below(4) == 0 {
                        data.truncate(at);
                    }
                }
            }
        }
    }
}

fn rounds(n: usize) -> usize {
    let times = std::env::var("KINETIO_RANDOM_ROUNDS").ok();
    n * times.and_then(|t| t.parse().ok()).unwrap_or(1)
}

#[test]
fn damaged_streams() {
    const LIMIT: usize = 10_000;
    let mut random = Random(0x1414_2135_6237_3095);
    let mut deflater = Deflater::new();
    let mut out = Vec::new();
    for _ in 0..rounds(4_000) {
        let mut plain = random.bytes(200);
        plain.extend(b"abcabcabc".repeat(random.below(200)));
        let mut packed = Vec::new();
        gzip(&mut deflater, &plain, &mut packed);
        random.damage(&mut packed);
        out.clear();
        let _ = gunzip(&packed, &mut out, LIMIT);
        assert!(out.len() <= LIMIT);
        out.clear();
        let _ = inflate(packed.get(10..).unwrap_or(&[]), &mut out, LIMIT);
        assert!(out.len() <= LIMIT);
        out.clear();
        let _ = inflate(&random.bytes(80), &mut out, LIMIT);
        assert!(out.len() <= LIMIT);
    }
}
