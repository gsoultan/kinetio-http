//! QPACK field compression (RFC 9204), without a dynamic table.
//!
//! This end declares a dynamic table capacity of zero, which is the
//! default, so every field section it receives refers to the static
//! table or spells its fields out, and every section it sends does the
//! same. That needs no state and none of QPACK's own streams.

use kinetio_http_codec::h2::hpack::{decode_int, encode_int, huffman_decode};

/// The static table (RFC 9204, appendix A).
pub static STATIC_TABLE: [(&[u8], &[u8]); 99] = [
    (b":authority", b""),
    (b":path", b"/"),
    (b"age", b"0"),
    (b"content-disposition", b""),
    (b"content-length", b"0"),
    (b"cookie", b""),
    (b"date", b""),
    (b"etag", b""),
    (b"if-modified-since", b""),
    (b"if-none-match", b""),
    (b"last-modified", b""),
    (b"link", b""),
    (b"location", b""),
    (b"referer", b""),
    (b"set-cookie", b""),
    (b":method", b"CONNECT"),
    (b":method", b"DELETE"),
    (b":method", b"GET"),
    (b":method", b"HEAD"),
    (b":method", b"OPTIONS"),
    (b":method", b"POST"),
    (b":method", b"PUT"),
    (b":scheme", b"http"),
    (b":scheme", b"https"),
    (b":status", b"103"),
    (b":status", b"200"),
    (b":status", b"304"),
    (b":status", b"404"),
    (b":status", b"503"),
    (b"accept", b"*/*"),
    (b"accept", b"application/dns-message"),
    (b"accept-encoding", b"gzip, deflate, br"),
    (b"accept-ranges", b"bytes"),
    (b"access-control-allow-headers", b"cache-control"),
    (b"access-control-allow-headers", b"content-type"),
    (b"access-control-allow-origin", b"*"),
    (b"cache-control", b"max-age=0"),
    (b"cache-control", b"max-age=2592000"),
    (b"cache-control", b"max-age=604800"),
    (b"cache-control", b"no-cache"),
    (b"cache-control", b"no-store"),
    (b"cache-control", b"public, max-age=31536000"),
    (b"content-encoding", b"br"),
    (b"content-encoding", b"gzip"),
    (b"content-type", b"application/dns-message"),
    (b"content-type", b"application/javascript"),
    (b"content-type", b"application/json"),
    (b"content-type", b"application/x-www-form-urlencoded"),
    (b"content-type", b"image/gif"),
    (b"content-type", b"image/jpeg"),
    (b"content-type", b"image/png"),
    (b"content-type", b"text/css"),
    (b"content-type", b"text/html; charset=utf-8"),
    (b"content-type", b"text/plain"),
    (b"content-type", b"text/plain;charset=utf-8"),
    (b"range", b"bytes=0-"),
    (b"strict-transport-security", b"max-age=31536000"),
    (
        b"strict-transport-security",
        b"max-age=31536000; includesubdomains",
    ),
    (
        b"strict-transport-security",
        b"max-age=31536000; includesubdomains; preload",
    ),
    (b"vary", b"accept-encoding"),
    (b"vary", b"origin"),
    (b"x-content-type-options", b"nosniff"),
    (b"x-xss-protection", b"1; mode=block"),
    (b":status", b"100"),
    (b":status", b"204"),
    (b":status", b"206"),
    (b":status", b"302"),
    (b":status", b"400"),
    (b":status", b"403"),
    (b":status", b"421"),
    (b":status", b"425"),
    (b":status", b"500"),
    (b"accept-language", b""),
    (b"access-control-allow-credentials", b"FALSE"),
    (b"access-control-allow-credentials", b"TRUE"),
    (b"access-control-allow-headers", b"*"),
    (b"access-control-allow-methods", b"get"),
    (b"access-control-allow-methods", b"get, post, options"),
    (b"access-control-allow-methods", b"options"),
    (b"access-control-expose-headers", b"content-length"),
    (b"access-control-request-headers", b"content-type"),
    (b"access-control-request-method", b"get"),
    (b"access-control-request-method", b"post"),
    (b"alt-svc", b"clear"),
    (b"authorization", b""),
    (
        b"content-security-policy",
        b"script-src 'none'; object-src 'none'; base-uri 'none'",
    ),
    (b"early-data", b"1"),
    (b"expect-ct", b""),
    (b"forwarded", b""),
    (b"if-range", b""),
    (b"origin", b""),
    (b"purpose", b"prefetch"),
    (b"server", b""),
    (b"timing-allow-origin", b"*"),
    (b"upgrade-insecure-requests", b"1"),
    (b"user-agent", b""),
    (b"x-forwarded-for", b""),
    (b"x-frame-options", b"deny"),
    (b"x-frame-options", b"sameorigin"),
];

/// A field section could not be decoded: a connection error
/// (`QPACK_DECOMPRESSION_FAILED`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct QpackError;

fn int(block: &mut &[u8], prefix_bits: u8) -> Result<usize, QpackError> {
    let (value, used) = decode_int(block, prefix_bits).map_err(|_| QpackError)?;
    *block = block.get(used..).ok_or(QpackError)?;
    Ok(value)
}

/// Read a string whose length has a `prefix_bits`-bit prefix, with the
/// Huffman flag in the bit above it, appending it to `out`.
fn string(block: &mut &[u8], prefix_bits: u8, out: &mut Vec<u8>) -> Result<(), QpackError> {
    let huffman = block.first().ok_or(QpackError)? & (1 << prefix_bits) != 0;
    let len = int(block, prefix_bits)?;
    let (data, rest) = block.split_at_checked(len).ok_or(QpackError)?;
    *block = rest;
    if huffman {
        huffman_decode(data, out).map_err(|_| QpackError)
    } else {
        out.extend_from_slice(data);
        Ok(())
    }
}

/// Decode an encoded field section, calling `field` with each name and
/// value in order. `scratch` is working space.
///
/// # Errors
/// If the section is malformed, or refers to the dynamic table, which
/// this end never allowed the peer to use.
pub fn decode(
    mut block: &[u8],
    scratch: &mut Vec<u8>,
    mut field: impl FnMut(&[u8], &[u8]),
) -> Result<(), QpackError> {
    // The prefix: the Required Insert Count, which must be zero without
    // a dynamic table, and a Base that then means nothing.
    if int(&mut block, 8)? != 0 {
        return Err(QpackError);
    }
    int(&mut block, 7)?;
    while let Some(&first) = block.first() {
        scratch.clear();
        if first & 0x80 != 0 {
            // An indexed field line; the next bit says the static table.
            if first & 0x40 == 0 {
                return Err(QpackError);
            }
            let index = int(&mut block, 6)?;
            let &(name, value) = STATIC_TABLE.get(index).ok_or(QpackError)?;
            field(name, value);
        } else if first & 0x40 != 0 {
            // A literal value with a name from the static table.
            if first & 0x10 == 0 {
                return Err(QpackError);
            }
            let index = int(&mut block, 4)?;
            let &(name, _) = STATIC_TABLE.get(index).ok_or(QpackError)?;
            string(&mut block, 7, scratch)?;
            field(name, scratch);
        } else if first & 0x20 != 0 {
            // A literal name and value.
            string(&mut block, 3, scratch)?;
            let name_len = scratch.len();
            string(&mut block, 7, scratch)?;
            let (name, value) = scratch.split_at_checked(name_len).ok_or(QpackError)?;
            field(name, value);
        } else {
            // Post-base references: the dynamic table again.
            return Err(QpackError);
        }
    }
    Ok(())
}

/// Begin an encoded field section.
pub fn begin(out: &mut Vec<u8>) {
    // Required Insert Count zero, Base zero.
    out.extend_from_slice(&[0, 0]);
}

/// Append one field to a section. `name` must be lower case.
pub fn field(out: &mut Vec<u8>, name: &[u8], value: &[u8], sensitive: bool) {
    let mut name_index = None;
    for (index, &(n, v)) in STATIC_TABLE.iter().enumerate() {
        if n == name {
            if v == value && !sensitive {
                encode_int(out, 0xc0, 6, index);
                return;
            }
            name_index.get_or_insert(index);
        }
    }
    // The N bit tells intermediaries never to index a sensitive value.
    if let Some(index) = name_index {
        let never = if sensitive { 0x20 } else { 0 };
        encode_int(out, 0x50 | never, 4, index);
    } else {
        let never = if sensitive { 0x10 } else { 0 };
        encode_int(out, 0x20 | never, 3, name.len());
        out.extend_from_slice(name);
    }
    encode_int(out, 0, 7, value.len());
    out.extend_from_slice(value);
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]

    use super::*;

    fn fields(block: &[u8]) -> Result<Vec<(String, String)>, QpackError> {
        let mut list = Vec::new();
        decode(block, &mut Vec::new(), |name, value| {
            list.push((
                String::from_utf8_lossy(name).into_owned(),
                String::from_utf8_lossy(value).into_owned(),
            ));
        })?;
        Ok(list)
    }

    fn pair(name: &str, value: &str) -> (String, String) {
        (name.to_owned(), value.to_owned())
    }

    #[test]
    fn static_table_landmarks() {
        assert_eq!(STATIC_TABLE[0], (&b":authority"[..], &b""[..]));
        assert_eq!(STATIC_TABLE[17], (&b":method"[..], &b"GET"[..]));
        assert_eq!(STATIC_TABLE[25], (&b":status"[..], &b"200"[..]));
        assert_eq!(STATIC_TABLE[46].1, b"application/json");
        assert_eq!(STATIC_TABLE[92].0, b"server");
        assert_eq!(
            STATIC_TABLE[98],
            (&b"x-frame-options"[..], &b"sameorigin"[..])
        );
    }

    #[test]
    fn round_trips() {
        let list = [
            (":status", "200", false),
            (":status", "418", false),
            ("content-type", "application/json", false),
            ("content-type", "application/grpc", false),
            ("content-length", "1234", false),
            ("x-custom-header-name", "a value", false),
            ("set-cookie", "id=1", true),
            ("x-secret", "hush", true),
            ("x-empty", "", false),
            ("x-long", &"v".repeat(1000), false),
            ("a-name-longer-than-the-three-bit-prefix-allows", "x", false),
        ];
        let mut block = Vec::new();
        begin(&mut block);
        for (name, value, sensitive) in list {
            field(&mut block, name.as_bytes(), value.as_bytes(), sensitive);
        }
        let expected: Vec<_> = list.iter().map(|(n, v, _)| pair(n, v)).collect();
        assert_eq!(fields(&block), Ok(expected));
        // Exact matches cost one byte.
        let mut block = Vec::new();
        field(&mut block, b":status", b"200", false);
        assert_eq!(block, [0xc0 | 25]);
    }

    /// RFC 9204, appendix B.1: a section with literal values.
    #[test]
    fn rfc_example() {
        let block = [
            0x00, 0x00, 0x51, 0x0b, 0x2f, 0x69, 0x6e, 0x64, 0x65, 0x78, 0x2e, 0x68, 0x74, 0x6d,
            0x6c,
        ];
        assert_eq!(fields(&block), Ok(vec![pair(":path", "/index.html")]));
    }

    #[test]
    fn huffman_strings() {
        // ":authority" by name reference with "www.example.com" Huffman
        // coded (the code is HPACK's: RFC 7541, appendix C.4.1), then a
        // literal name, Huffman coded too.
        let host = [
            0xf1, 0xe3, 0xc2, 0xe5, 0xf2, 0x3a, 0x6b, 0xa0, 0xab, 0x90, 0xf4, 0xff,
        ];
        let mut block = vec![0x00, 0x00, 0x50, 0x80 | 12];
        block.extend_from_slice(&host);
        // The three-bit length prefix is full: the length continues.
        block.extend_from_slice(&[0x28 | 7, 12 - 7]);
        block.extend_from_slice(&host);
        block.extend_from_slice(&[0x01, b'v']);
        assert_eq!(
            fields(&block),
            Ok(vec![
                pair(":authority", "www.example.com"),
                pair("www.example.com", "v")
            ])
        );
    }

    #[test]
    fn refuses_the_dynamic_table_and_garbage() {
        // A Required Insert Count, dynamic references of each kind, an
        // index past the table, and truncations.
        for block in [
            &[0x01, 0x00, 0xc0][..],
            &[0x00, 0x00, 0x80],
            &[0x00, 0x00, 0x40, 0x00],
            &[0x00, 0x00, 0x10],
            &[0x00, 0x00, 0x00, 0x00],
            &[0x00, 0x00, 0xff, 0x40],
            &[0x00],
            &[0x00, 0x00, 0x51, 0x0b, 0x2f],
            &[0x00, 0x00, 0x23, b'a', b'b'],
        ] {
            assert_eq!(fields(block), Err(QpackError), "{block:?}");
        }
        assert_eq!(fields(&[0x00, 0x00]), Ok(Vec::new()));
        assert_eq!(fields(&[]), Err(QpackError));
        // Every truncation of a valid block fails or yields a prefix.
        let mut block = Vec::new();
        begin(&mut block);
        field(&mut block, b"x-name", b"value", false);
        field(&mut block, b"content-type", b"text/weird", false);
        for cut in 0..block.len() {
            let _ = fields(&block[..cut]);
        }
    }
}
