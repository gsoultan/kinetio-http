//! Random and damaged Protobuf messages: an error, never a panic.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    missing_docs
)]

use kinetio_http_protobuf::{put_key, put_varint, Reader, WireType};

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

    fn pick<T: Copy>(&mut self, from: &[T]) -> T {
        from[self.below(from.len())]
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

fn walk(reader: &mut Reader<'_>, depth: usize) {
    while !reader.is_empty() {
        let Ok((_, wire)) = reader.key() else {
            return;
        };
        let step = if wire == WireType::Len && depth < 200 {
            reader.nested().map(|mut inner| walk(&mut inner, depth + 1))
        } else {
            reader.skip(wire)
        };
        if step.is_err() {
            return;
        }
    }
}

#[test]
fn damaged_messages() {
    let mut random = Random(0x1618_0339_8874_9894);
    let kinds = [
        WireType::Varint,
        WireType::Fixed64,
        WireType::Len,
        WireType::StartGroup,
        WireType::EndGroup,
        WireType::Fixed32,
    ];
    for _ in 0..rounds(40_000) {
        let mut input = Vec::new();
        for _ in 0..random.below(8) {
            let wire = random.pick(&kinds);
            put_key(&mut input, 1 + random.below(20) as u32, wire);
            let value = random.next() >> random.below(48);
            put_varint(&mut input, value);
            input.extend(random.bytes(12));
        }
        random.damage(&mut input);
        walk(&mut Reader::new(&input), 0);
    }
}

#[test]
fn endless_groups() {
    let mut input = Vec::new();
    for _ in 0..200_000 {
        put_key(&mut input, 1, WireType::StartGroup);
    }
    let mut reader = Reader::new(&input);
    let (_, wire) = reader.key().unwrap();
    assert!(reader.skip(wire).is_err());
}
