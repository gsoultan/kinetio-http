//! PEM (RFC 7468): base64 between `-----BEGIN X-----` lines.

/// One PEM block.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Block {
    /// The label, such as `CERTIFICATE` or `PRIVATE KEY`.
    pub label: String,
    /// The decoded contents, normally DER.
    pub data: Vec<u8>,
}

/// The text is not well-formed PEM.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PemError;

impl std::fmt::Display for PemError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("malformed PEM")
    }
}

impl std::error::Error for PemError {}

fn sextet(byte: u8) -> Option<u32> {
    Some(u32::from(match byte {
        b'A'..=b'Z' => byte - b'A',
        b'a'..=b'z' => byte - b'a' + 26,
        b'0'..=b'9' => byte - b'0' + 52,
        b'+' => 62,
        b'/' => 63,
        _ => return None,
    }))
}

/// Decode standard base64, ignoring ASCII whitespace.
///
/// # Errors
/// On any other character or wrong padding.
pub fn base64_decode(text: &str) -> Result<Vec<u8>, PemError> {
    let mut out = Vec::with_capacity(text.len() / 4 * 3);
    let (mut acc, mut bits, mut padding) = (0u32, 0u32, 0u32);
    for byte in text.bytes().filter(|b| !b.is_ascii_whitespace()) {
        if byte == b'=' {
            padding += 1;
            continue;
        }
        if padding > 0 {
            return Err(PemError);
        }
        acc = (acc << 6) | sextet(byte).ok_or(PemError)?;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    // Leftover bits must be zero, and padding must complete the group.
    let valid = matches!((bits, padding), (0, 0) | (4, 2) | (2, 1));
    if !valid || acc != 0 {
        return Err(PemError);
    }
    Ok(out)
}

/// Every PEM block in `text`, in order. Text outside blocks is ignored.
///
/// # Errors
/// If a block is not closed by a matching `END` line or its contents are
/// not base64.
pub fn parse(text: &str) -> Result<Vec<Block>, PemError> {
    let mut blocks = Vec::new();
    let mut lines = text.lines().map(str::trim);
    while let Some(line) = lines.next() {
        let Some(label) = line
            .strip_prefix("-----BEGIN ")
            .and_then(|rest| rest.strip_suffix("-----"))
        else {
            continue;
        };
        let mut body = String::new();
        loop {
            let line = lines.next().ok_or(PemError)?;
            if let Some(end) = line.strip_prefix("-----END ") {
                if end.strip_suffix("-----") != Some(label) {
                    return Err(PemError);
                }
                break;
            }
            body.push_str(line);
        }
        blocks.push(Block {
            label: label.to_owned(),
            data: base64_decode(&body)?,
        });
    }
    Ok(blocks)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64() {
        for (text, bytes) in [
            ("", &b""[..]),
            ("Zg==", b"f"),
            ("Zm8=", b"fo"),
            ("Zm9v", b"foo"),
            ("Zm9vYg==", b"foob"),
            ("Zm9v\nYmFy\r\n", b"foobar"),
        ] {
            assert_eq!(base64_decode(text).as_deref(), Ok(bytes), "{text}");
        }
        for bad in ["Z", "Zg", "Zg=", "Zh==", "Zm9v=", "Zm9*", "Zg==Zg=="] {
            assert_eq!(base64_decode(bad), Err(PemError), "{bad}");
        }
    }

    #[test]
    fn blocks() {
        let text = "junk\n-----BEGIN A-----\nZm9v\n-----END A-----\n\
                    -----BEGIN B C-----\nYmFy\n-----END B C-----\n";
        let blocks = parse(text).map_err(|_| ());
        let labels: Vec<_> = blocks
            .iter()
            .flatten()
            .map(|b| (b.label.as_str(), b.data.as_slice()))
            .collect();
        assert_eq!(labels, [("A", &b"foo"[..]), ("B C", b"bar")]);
        assert_eq!(parse("-----BEGIN A-----\nZm9v\n"), Err(PemError));
        assert_eq!(
            parse("-----BEGIN A-----\nZm9v\n-----END B-----\n"),
            Err(PemError)
        );
    }
}
