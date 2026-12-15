//! Percent-decoding and query strings (RFC 3986, and the
//! `application/x-www-form-urlencoded` convention of `+` for a space).

use std::borrow::Cow;

/// Decode `%XX` escapes. With `plus_as_space`, `+` becomes a space, as in
/// query strings and HTML forms.
///
/// Returns `None` for a malformed escape or if the result is not UTF-8.
/// Borrows the input when there is nothing to decode.
#[must_use]
pub fn percent_decode(input: &str, plus_as_space: bool) -> Option<Cow<'_, str>> {
    let needs_work = |b: u8| b == b'%' || (plus_as_space && b == b'+');
    if !input.bytes().any(needs_work) {
        return Some(Cow::Borrowed(input));
    }
    let mut out = Vec::with_capacity(input.len());
    let mut bytes = input.bytes();
    while let Some(b) = bytes.next() {
        match b {
            b'%' => {
                let hi = (bytes.next()? as char).to_digit(16)?;
                let lo = (bytes.next()? as char).to_digit(16)?;
                out.push(u8::try_from(hi * 16 + lo).ok()?);
            }
            b'+' if plus_as_space => out.push(b' '),
            other => out.push(other),
        }
    }
    String::from_utf8(out).ok().map(Cow::Owned)
}

/// Iterate over the decoded `key=value` pairs of a query string. A key
/// without `=` has an empty value; pairs that fail to decode are skipped.
pub fn query_pairs(query: &str) -> impl Iterator<Item = (Cow<'_, str>, Cow<'_, str>)> {
    query
        .split('&')
        .filter(|pair| !pair.is_empty())
        .filter_map(|pair| {
            let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
            Some((percent_decode(key, true)?, percent_decode(value, true)?))
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_escapes() {
        assert_eq!(percent_decode("plain", false).unwrap(), "plain");
        assert!(matches!(
            percent_decode("plain", true),
            Some(Cow::Borrowed(_))
        ));
        assert_eq!(percent_decode("a%20b%2Fc", false).unwrap(), "a b/c");
        assert_eq!(percent_decode("a+b", false).unwrap(), "a+b");
        assert_eq!(percent_decode("a+b%2B", true).unwrap(), "a b+");
        assert_eq!(percent_decode("caf%C3%A9", false).unwrap(), "café");
        assert_eq!(percent_decode("%e2%82%ac", false).unwrap(), "€");
    }

    #[test]
    fn rejects_bad_escapes_and_bad_utf8() {
        for bad in ["%", "%2", "%zz", "%2g", "abc%", "%ff", "%c3%28", "%+1"] {
            assert!(percent_decode(bad, true).is_none(), "{bad}");
        }
    }

    #[test]
    fn splits_query_pairs() {
        let pairs: Vec<_> = query_pairs("a=1&b=two+words&&flag&c=%3D%26&bad=%zz&a=2").collect();
        let pairs: Vec<_> = pairs.iter().map(|(k, v)| (&**k, &**v)).collect();
        assert_eq!(
            pairs,
            [
                ("a", "1"),
                ("b", "two words"),
                ("flag", ""),
                ("c", "=&"),
                ("a", "2")
            ]
        );
        assert_eq!(query_pairs("").count(), 0);
    }
}
