//! Random and damaged JSON: an error, never a panic.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    missing_docs
)]

use kinetio_http_json::{from_slice, to_vec, Value};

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
fn damaged_documents() {
    let documents: [&[u8]; 6] = [
        br#"{"a":[1,2.5e-3,-0,true,null],"b":{"c":"d\n\u00e9\ud83d\ude00"}}"#,
        br#"[[],{},[[[["x"]]]],"\\\"\/",18446744073709551615,-9223372036854775808]"#,
        br#"  {"k" : 1e308 , "k" : 1E+400 }  "#,
        "\"é😀\u{7f}\"".as_bytes(),
        b"123456789012345678901234567890",
        b"[1,[2,[3,[4,[5]]]]]",
    ];
    let mut random = Random(0x2718_2818_2845_9045);
    let mut accepted = 0;
    for _ in 0..rounds(60_000) {
        let mut input = random.pick(&documents).to_vec();
        random.damage(&mut input);
        if let Ok(value) = from_slice::<Value>(&input) {
            accepted += 1;
            // What was read can be written and read again.
            let text = to_vec(&value);
            assert!(from_slice::<Value>(&text).is_ok(), "{input:?}");
        }
        let _ = from_slice::<Vec<String>>(&input);
        let _ = from_slice::<f64>(&input);
        let _ = from_slice::<u8>(&input);
    }
    assert!(accepted > 1000);
}

#[test]
fn endless_nesting() {
    for open in [&b"["[..], b"{\"a\":", b"[{\"a\":"] {
        assert!(from_slice::<Value>(&open.repeat(200_000)).is_err());
    }
}
