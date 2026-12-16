//! The compressor and decompressor against each other and against zlib
//! (through Python, where it is installed).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::io::Write;
use std::process::{Command, Stdio};

use kinetio_http_compress::{gunzip, gzip, inflate, Deflater, InflateError};

/// A small deterministic generator, so failures can be reproduced.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
}

/// Inputs that exercise every block type and the edges of the format.
fn corpus() -> Vec<(String, Vec<u8>)> {
    let mut rng = Rng(0x9E37_79B9_7F4A_7C15);
    let mut inputs: Vec<(String, Vec<u8>)> = vec![
        ("empty".into(), vec![]),
        ("one byte".into(), vec![b'a']),
        ("two bytes".into(), b"ab".to_vec()),
        ("short text".into(), b"hello, hello, hello".to_vec()),
        ("zeros".into(), vec![0; 100_000]),
        ("run of 258".into(), vec![b'x'; 258]),
        ("run of 259".into(), vec![b'x'; 259]),
        ("all bytes".into(), (0..=255).collect()),
    ];
    // Random bytes do not compress: stored blocks, several of them.
    inputs.push((
        "random".into(),
        (0..200_000).map(|_| rng.next() as u8).collect(),
    ));
    // Text-like: words from a small vocabulary.
    let words = [
        "the",
        "quick",
        "brown",
        "fox",
        "jumps",
        "over",
        "lazy",
        "dog",
        "tachyon",
        "kinetio",
        "\n",
        ", ",
        "{\"id\":",
        "\"name\":\"",
        "\"},",
        "true",
        "false",
        "null",
        "0123456789",
    ];
    let mut text = Vec::new();
    while text.len() < 700_000 {
        text.extend_from_slice(words[rng.below(words.len())].as_bytes());
        text.push(b' ');
    }
    inputs.push(("text".into(), text));
    // Skewed bytes: long Huffman codes for the rare ones.
    inputs.push((
        "skewed".into(),
        (0..300_000)
            .map(|_| {
                let r = rng.next();
                (r.trailing_zeros().min(40) * 6) as u8 ^ ((r >> 60) as u8 & 1)
            })
            .collect(),
    ));
    // Repeats at every distance up to and beyond the window.
    let mut far = Vec::new();
    for distance in [
        1usize, 2, 3, 4, 255, 4096, 4097, 32767, 32768, 32769, 40_000,
    ] {
        let seed: Vec<u8> = (0..distance.min(600)).map(|_| rng.next() as u8).collect();
        far.extend_from_slice(&seed);
        far.extend(std::iter::repeat_n(
            0x55,
            distance.saturating_sub(seed.len()),
        ));
        far.extend_from_slice(&seed);
    }
    inputs.push(("distances".into(), far));
    // Many small random mixes of literals and copies.
    for case in 0..200 {
        let mut data: Vec<u8> = Vec::new();
        let target = rng.below(5000);
        while data.len() < target {
            if data.is_empty() || rng.below(3) == 0 {
                let alphabet = 1 + rng.below(255);
                for _ in 0..1 + rng.below(40) {
                    data.push(rng.below(alphabet) as u8);
                }
            } else {
                let from = rng.below(data.len());
                for i in 0..1 + rng.below(300) {
                    data.push(data[from + i % (data.len() - from)]);
                }
            }
        }
        inputs.push((format!("mix {case}"), data));
    }
    inputs
}

#[test]
fn everything_round_trips() {
    let mut deflater = Deflater::new();
    for (name, input) in corpus() {
        let mut packed = vec![0xAA];
        deflater.compress(&input, &mut packed);
        assert_eq!(packed[0], 0xAA, "{name}: output is appended");
        let mut out = b"kept".to_vec();
        let used = inflate(&packed[1..], &mut out, input.len()).unwrap_or_else(|e| {
            panic!("{name}: {e}");
        });
        assert_eq!(used, packed.len() - 1, "{name}: stream length");
        assert!(out[4..] == input[..], "{name}: contents differ");
        assert_eq!(&out[..4], b"kept");
        if !input.is_empty() {
            assert_eq!(
                inflate(&packed[1..], &mut Vec::new(), input.len() - 1),
                Err(InflateError::TooLarge),
                "{name}"
            );
        }
        // No worse than storing, give or take the block headers.
        assert!(
            packed.len() <= input.len() + input.len() / 1000 + 16,
            "{name}"
        );
    }
}

#[test]
fn compression_is_worth_having() {
    let mut deflater = Deflater::new();
    let mut ratio = |name: &str| {
        let (_, input) = corpus().into_iter().find(|(n, _)| n == name).unwrap();
        let mut packed = Vec::new();
        deflater.compress(&input, &mut packed);
        input.len() as f64 / packed.len() as f64
    };
    let (zeros, text, skewed, random) = (
        ratio("zeros"),
        ratio("text"),
        ratio("skewed"),
        ratio("random"),
    );
    eprintln!("zeros {zeros:.0} text {text:.2} skewed {skewed:.2} random {random:.4}");
    assert!(zeros > 500.0 && text > 2.5 && skewed > 2.0 && random > 0.99);
}

#[test]
fn truncated_and_damaged_streams_are_errors_not_panics() {
    let mut deflater = Deflater::new();
    let mut rng = Rng(42);
    for (name, input) in corpus().into_iter().filter(|(_, i)| i.len() < 6000) {
        let mut packed = Vec::new();
        deflater.compress(&input, &mut packed);
        for cut in 0..packed.len() {
            assert!(
                inflate(&packed[..cut], &mut Vec::new(), 1 << 20).is_err(),
                "{name}: cut at {cut} of {}",
                packed.len()
            );
        }
        // Flipped bits may still decode to something; they must not
        // panic or exceed the limit.
        for _ in 0..20 {
            let mut damaged = packed.clone();
            let at = rng.below(damaged.len());
            damaged[at] ^= 1 << rng.below(8);
            let mut out = Vec::new();
            let _ = inflate(&damaged, &mut out, 1 << 16);
            assert!(out.len() <= 1 << 16);
        }
    }
    // Garbage.
    for _ in 0..2000 {
        let junk: Vec<u8> = (0..rng.below(200)).map(|_| rng.next() as u8).collect();
        let mut out = Vec::new();
        let _ = inflate(&junk, &mut out, 1 << 16);
        assert!(out.len() <= 1 << 16);
    }
}

/// Run a Python snippet with `input` on stdin; `None` without Python.
fn python(code: &str, input: &[u8]) -> Option<Vec<u8>> {
    let mut child = Command::new("python3")
        .args(["-I", "-c", code])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .ok()?;
    let mut stdin = child.stdin.take().unwrap();
    let data = input.to_vec();
    let writer = std::thread::spawn(move || stdin.write_all(&data));
    let output = child.wait_with_output().unwrap();
    let _ = writer.join();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    Some(output.stdout)
}

/// Frames on stdin and stdout: a four-byte length, then that many bytes.
fn frames(parts: &[Vec<u8>]) -> Vec<u8> {
    let mut out = Vec::new();
    for part in parts {
        out.extend_from_slice(&(part.len() as u32).to_le_bytes());
        out.extend_from_slice(part);
    }
    out
}

fn unframe(mut data: &[u8]) -> Vec<Vec<u8>> {
    let mut parts = Vec::new();
    while !data.is_empty() {
        let len = u32::from_le_bytes(data[..4].try_into().unwrap()) as usize;
        parts.push(data[4..4 + len].to_vec());
        data = &data[4 + len..];
    }
    parts
}

const PYTHON_FRAMES: &str = "
import sys, zlib, gzip, struct
data = sys.stdin.buffer.read()
out = sys.stdout.buffer
def emit(b):
    out.write(struct.pack('<I', len(b))); out.write(b)
at = 0
while at < len(data):
    (n,) = struct.unpack_from('<I', data, at)
    part = data[at + 4:at + 4 + n]; at += 4 + n
    work(part)
";

#[test]
fn zlib_reads_what_we_write() {
    let corpus = corpus();
    let mut deflater = Deflater::new();
    let mut parts = Vec::new();
    for (_, input) in &corpus {
        let mut raw = Vec::new();
        deflater.compress(input, &mut raw);
        parts.push(raw);
        let mut member = Vec::new();
        gzip(&mut deflater, input, &mut member);
        parts.push(member);
    }
    let code = format!(
        "state = [0]
def work(part):
    if state[0] % 2 == 0:
        d = zlib.decompressobj(-15); emit(d.decompress(part) + d.flush()); assert d.eof and not d.unused_data
    else:
        emit(gzip.decompress(part))
    state[0] += 1
{PYTHON_FRAMES}"
    );
    let Some(output) = python(&code, &frames(&parts)) else {
        eprintln!("skipped: python3 is not installed");
        return;
    };
    let back = unframe(&output);
    assert_eq!(back.len(), corpus.len() * 2);
    for ((name, input), pair) in corpus.iter().zip(back.chunks(2)) {
        assert!(pair[0] == *input, "{name}: raw deflate");
        assert!(pair[1] == *input, "{name}: gzip");
    }
}

#[test]
fn we_read_what_zlib_writes() {
    let corpus = corpus();
    let inputs: Vec<Vec<u8>> = corpus.iter().map(|(_, input)| input.clone()).collect();
    // Raw deflate at several levels and strategies (0 stores, Z_FIXED
    // uses the fixed codes, Z_HUFFMAN_ONLY never matches), then gzip.
    let code = format!(
        "def work(part):
    for level, strategy in [(0, 0), (1, 0), (6, 0), (9, 0), (6, zlib.Z_FIXED), (6, zlib.Z_HUFFMAN_ONLY), (6, zlib.Z_RLE)]:
        c = zlib.compressobj(level, zlib.DEFLATED, -15, 9, strategy)
        emit(c.compress(part) + c.flush())
    emit(gzip.compress(part))
{PYTHON_FRAMES}"
    );
    let Some(output) = python(&code, &frames(&inputs)) else {
        eprintln!("skipped: python3 is not installed");
        return;
    };
    let packed = unframe(&output);
    assert_eq!(packed.len(), corpus.len() * 8);
    for ((name, input), group) in corpus.iter().zip(packed.chunks(8)) {
        for (variant, stream) in group[..7].iter().enumerate() {
            let mut out = Vec::new();
            let used = inflate(stream, &mut out, input.len())
                .unwrap_or_else(|e| panic!("{name}, variant {variant}: {e}"));
            assert_eq!(used, stream.len(), "{name}, variant {variant}");
            assert!(out == *input, "{name}, variant {variant}");
        }
        let mut out = Vec::new();
        gunzip(&group[7], &mut out, input.len()).unwrap_or_else(|e| panic!("{name}: {e}"));
        assert!(out == *input, "{name}: gzip");

        // Our output should be about as small as zlib's default level.
        if input.len() >= 100_000 {
            let mut ours = Vec::new();
            Deflater::new().compress(input, &mut ours);
            let zlib = group[2].len();
            eprintln!(
                "{name}: {} bytes, ours {}, zlib level 6 {zlib}",
                input.len(),
                ours.len()
            );
            assert!(ours.len() <= zlib + zlib / 8 + 64, "{name}");
        }
    }
}
