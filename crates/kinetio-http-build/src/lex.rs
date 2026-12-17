//! Tokens of the protobuf language.

use crate::Error;

/// One token, with the line it starts on.
#[derive(Clone, Debug, PartialEq)]
pub(crate) enum Tok {
    /// An identifier, possibly dotted (`foo.Bar`) or fully qualified
    /// (`.foo.Bar`).
    Ident(String),
    /// An integer literal; negative numbers come as `-` then this.
    Int(u64),
    /// A floating point literal, kept as written.
    Float(String),
    /// A string literal, unescaped.
    Str(Vec<u8>),
    /// A single punctuation character.
    Punct(char),
}

/// A token, the line it starts on, and the comment just above it.
#[derive(Clone, Debug)]
pub(crate) struct Token {
    pub(crate) tok: Tok,
    pub(crate) line: usize,
    pub(crate) doc: Option<String>,
}

/// Split `source` into tokens.
pub(crate) fn lex(file: &str, source: &str) -> Result<Vec<Token>, Error> {
    let bytes = source.as_bytes();
    let mut tokens = Vec::new();
    let mut i = 0;
    let mut line = 1;
    // The comment lines directly above the next token, and the line the
    // last one ended on.
    let mut doc: Vec<String> = Vec::new();
    let mut doc_end = 0;
    let at = |i: usize| bytes.get(i).copied().unwrap_or(0);
    let err = |line: usize, msg: &str| Error::new(format!("{file}:{line}: {msg}"));
    while i < bytes.len() {
        let c = at(i);
        if c == b'\n' {
            line += 1;
            i += 1;
            continue;
        }
        if c.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if c == b'/' && at(i + 1) == b'/' {
            let start = i + 2;
            while i < bytes.len() && at(i) != b'\n' {
                i += 1;
            }
            let text = source.get(start..i).unwrap_or("");
            if doc_end + 1 < line {
                doc.clear();
            }
            doc.push(text.strip_prefix(' ').unwrap_or(text).trim_end().to_owned());
            doc_end = line;
            continue;
        }
        if c == b'/' && at(i + 1) == b'*' {
            let start = i + 2;
            i += 2;
            while i < bytes.len() && !(at(i) == b'*' && at(i + 1) == b'/') {
                if at(i) == b'\n' {
                    line += 1;
                }
                i += 1;
            }
            if i >= bytes.len() {
                return Err(err(line, "unterminated comment"));
            }
            let text = source.get(start..i).unwrap_or("");
            i += 2;
            doc.clear();
            for l in text.lines() {
                let l = l.trim();
                let l = l.strip_prefix('*').unwrap_or(l);
                doc.push(l.strip_prefix(' ').unwrap_or(l).to_owned());
            }
            while doc.first().is_some_and(String::is_empty) {
                doc.remove(0);
            }
            while doc.last().is_some_and(String::is_empty) {
                doc.pop();
            }
            doc_end = line;
            continue;
        }
        let token_doc = if !doc.is_empty() && doc_end + 1 >= line {
            Some(doc.join("\n"))
        } else {
            None
        };
        doc.clear();
        let start_line = line;
        let tok =
            if c.is_ascii_alphabetic() || c == b'_' || (c == b'.' && is_ident_start(at(i + 1))) {
                let start = i;
                i += 1;
                while is_ident_char(at(i)) || (at(i) == b'.' && is_ident_start(at(i + 1))) {
                    i += 1;
                }
                Tok::Ident(source.get(start..i).unwrap_or("").to_owned())
            } else if c.is_ascii_digit() || (c == b'.' && at(i + 1).is_ascii_digit()) {
                let start = i;
                let mut float = false;
                if c == b'0' && (at(i + 1) == b'x' || at(i + 1) == b'X') {
                    i += 2;
                    while at(i).is_ascii_hexdigit() {
                        i += 1;
                    }
                    let text = source.get(start + 2..i).unwrap_or("");
                    let value = u64::from_str_radix(text, 16)
                        .map_err(|_| err(line, "bad hexadecimal number"))?;
                    tokens.push(Token {
                        tok: Tok::Int(value),
                        line: start_line,
                        doc: token_doc,
                    });
                    continue;
                }
                while at(i).is_ascii_alphanumeric()
                    || at(i) == b'.'
                    || ((at(i) == b'+' || at(i) == b'-') && matches!(at(i - 1), b'e' | b'E'))
                {
                    if matches!(at(i), b'.' | b'e' | b'E') {
                        float = true;
                    }
                    i += 1;
                }
                let text = source.get(start..i).unwrap_or("");
                if float || text.ends_with('f') {
                    Tok::Float(text.to_owned())
                } else if text.len() > 1 && text.starts_with('0') {
                    Tok::Int(
                        u64::from_str_radix(text.get(1..).unwrap_or(""), 8)
                            .map_err(|_| err(line, "bad octal number"))?,
                    )
                } else {
                    Tok::Int(text.parse().map_err(|_| err(line, "bad number"))?)
                }
            } else if c == b'"' || c == b'\'' {
                i += 1;
                let mut value = Vec::new();
                loop {
                    let ch = at(i);
                    if i >= bytes.len() || ch == b'\n' {
                        return Err(err(line, "unterminated string"));
                    }
                    i += 1;
                    if ch == c {
                        break;
                    }
                    if ch != b'\\' {
                        value.push(ch);
                        continue;
                    }
                    let esc = at(i);
                    i += 1;
                    match esc {
                        b'n' => value.push(b'\n'),
                        b't' => value.push(b'\t'),
                        b'r' => value.push(b'\r'),
                        b'a' => value.push(7),
                        b'b' => value.push(8),
                        b'f' => value.push(12),
                        b'v' => value.push(11),
                        b'x' | b'X' => {
                            let mut v = 0u32;
                            let mut n = 0;
                            while n < 2 && at(i).is_ascii_hexdigit() {
                                v = v * 16 + char::from(at(i)).to_digit(16).unwrap_or(0);
                                i += 1;
                                n += 1;
                            }
                            value.push(u8::try_from(v).unwrap_or(0));
                        }
                        b'0'..=b'7' => {
                            let mut v = u32::from(esc - b'0');
                            let mut n = 1;
                            while n < 3 && (b'0'..=b'7').contains(&at(i)) {
                                v = v * 8 + u32::from(at(i) - b'0');
                                i += 1;
                                n += 1;
                            }
                            value.push(u8::try_from(v & 0xff).unwrap_or(0));
                        }
                        other => value.push(other),
                    }
                }
                Tok::Str(value)
            } else {
                i += 1;
                Tok::Punct(char::from(c))
            };
        tokens.push(Token {
            tok,
            line: start_line,
            doc: token_doc,
        });
    }
    Ok(tokens)
}

fn is_ident_start(c: u8) -> bool {
    c.is_ascii_alphabetic() || c == b'_'
}

fn is_ident_char(c: u8) -> bool {
    c.is_ascii_alphanumeric() || c == b'_'
}
