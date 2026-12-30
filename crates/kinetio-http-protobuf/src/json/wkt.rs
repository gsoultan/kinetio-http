//! The JSON forms of the well-known types that are strings: `Timestamp`,
//! `Duration` and `FieldMask`. Derived code calls these for messages
//! marked `#[proto(wkt = "...")]`.

use std::io::Write;

use super::{invalid_value, Error, Parser};

/// The earliest and latest seconds a `Timestamp` may hold:
/// 0001-01-01T00:00:00Z and 9999-12-31T23:59:59Z.
const MIN_SECONDS: i64 = -62_135_596_800;
const MAX_SECONDS: i64 = 253_402_300_799;

/// The largest `Duration`, about 10,000 years, in seconds.
const MAX_DURATION: i64 = 315_576_000_000;

/// Days since 1970-01-01 to a civil date (proleptic Gregorian).
fn civil(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let month = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    let year = yoe + era * 400 + i64::from(month <= 2);
    (year, month, day)
}

/// A civil date to days since 1970-01-01.
fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let year = if month <= 2 { year - 1 } else { year };
    let era = year.div_euclid(400);
    let yoe = year.rem_euclid(400);
    let month = i64::from(month);
    let mp = if month > 2 { month - 3 } else { month + 9 };
    let doy = (153 * mp + 2) / 5 + i64::from(day) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// Append nanoseconds as a fraction: none, 3, 6 or 9 digits, as protojson
/// writes them.
fn put_fraction(out: &mut Vec<u8>, nanos: u32) {
    if nanos == 0 {
        return;
    }
    if nanos % 1_000_000 == 0 {
        let _ = write!(out, ".{:03}", nanos / 1_000_000);
    } else if nanos % 1_000 == 0 {
        let _ = write!(out, ".{:06}", nanos / 1_000);
    } else {
        let _ = write!(out, ".{nanos:09}");
    }
}

/// Append a `Timestamp` as an RFC 3339 string in UTC, such as
/// `"1972-01-01T10:00:20.021Z"`. Values out of the representable range
/// (years 1 to 9999, nanoseconds 0 to 999,999,999) are clamped into it.
pub fn put_timestamp(out: &mut Vec<u8>, seconds: i64, nanos: i32) {
    let seconds = seconds.clamp(MIN_SECONDS, MAX_SECONDS);
    let nanos = u32::try_from(nanos.clamp(0, 999_999_999)).unwrap_or(0);
    let days = seconds.div_euclid(86_400);
    let secs = seconds.rem_euclid(86_400);
    let (year, month, day) = civil(days);
    let _ = write!(
        out,
        "\"{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}",
        secs / 3600,
        secs / 60 % 60,
        secs % 60
    );
    put_fraction(out, nanos);
    out.extend_from_slice(b"Z\"");
}

/// A run of exactly `n` digits at the front of `s`.
fn digits(s: &[u8], n: usize) -> Option<(u32, &[u8])> {
    let (head, rest) = (s.get(..n)?, s.get(n..)?);
    let mut value = 0u32;
    for &d in head {
        if !d.is_ascii_digit() {
            return None;
        }
        value = value * 10 + u32::from(d - b'0');
    }
    Some((value, rest))
}

fn expect(s: &[u8], byte: u8) -> Option<&[u8]> {
    match s.split_first() {
        Some((&b, rest)) if b == byte => Some(rest),
        _ => None,
    }
}

/// A fraction of a second after the dot: 1 to 9 digits, as nanoseconds.
fn fraction(s: &[u8]) -> Option<(u32, &[u8])> {
    let len = s.iter().take_while(|b| b.is_ascii_digit()).count();
    if !(1..=9).contains(&len) {
        return None;
    }
    let (value, rest) = digits(s, len)?;
    Some((value * 10u32.pow(9 - len as u32), rest))
}

/// Parse an RFC 3339 timestamp into seconds and nanoseconds since the
/// Unix epoch.
#[must_use]
pub fn parse_timestamp(text: &str) -> Option<(i64, i32)> {
    let s = text.as_bytes();
    let (year, s) = digits(s, 4)?;
    let (month, s) = digits(expect(s, b'-')?, 2)?;
    let (day, s) = digits(expect(s, b'-')?, 2)?;
    let s = match s.split_first() {
        Some((b'T' | b't', rest)) => rest,
        _ => return None,
    };
    let (hour, s) = digits(s, 2)?;
    let (minute, s) = digits(expect(s, b':')?, 2)?;
    let (second, mut s) = digits(expect(s, b':')?, 2)?;
    let mut nanos = 0;
    if let Some(rest) = expect(s, b'.') {
        (nanos, s) = fraction(rest)?;
    }
    let offset = match s.split_first() {
        Some((b'Z' | b'z', [])) => 0,
        Some((&sign @ (b'+' | b'-'), rest)) => {
            let (h, rest) = digits(rest, 2)?;
            let (m, rest) = digits(expect(rest, b':')?, 2)?;
            if !rest.is_empty() || h > 23 || m > 59 {
                return None;
            }
            let offset = i64::from(h * 3600 + m * 60);
            if sign == b'-' {
                -offset
            } else {
                offset
            }
        }
        _ => return None,
    };
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let month_days = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => return None,
    };
    if year == 0 || day == 0 || day > month_days || hour > 23 || minute > 59 || second > 59 {
        return None;
    }
    let days = days_from_civil(i64::from(year), month, day);
    let seconds = days * 86_400 + i64::from(hour * 3600 + minute * 60 + second) - offset;
    if !(MIN_SECONDS..=MAX_SECONDS).contains(&seconds) {
        return None;
    }
    Some((seconds, i32::try_from(nanos).ok()?))
}

/// Read a `Timestamp` string.
///
/// # Errors
/// If the value is not an RFC 3339 timestamp in range.
pub fn get_timestamp(parser: &mut Parser<'_>) -> Result<(i64, i32), Error> {
    let at = invalid_value(parser, "an RFC 3339 timestamp");
    let text = parser.parse_str()?;
    parse_timestamp(&text).ok_or(at)
}

/// Append a `Duration` as seconds with a fraction and an `s`, such as
/// `"1.5s"` or `"-0.000001s"`.
pub fn put_duration(out: &mut Vec<u8>, seconds: i64, nanos: i32) {
    let seconds = seconds.clamp(-MAX_DURATION, MAX_DURATION);
    let nanos = nanos.clamp(-999_999_999, 999_999_999);
    out.push(b'"');
    if seconds < 0 || nanos < 0 {
        out.push(b'-');
    }
    let _ = write!(out, "{}", seconds.unsigned_abs());
    put_fraction(out, nanos.unsigned_abs());
    out.extend_from_slice(b"s\"");
}

/// Parse a `Duration` string into seconds and nanoseconds, both carrying
/// the sign.
#[must_use]
pub fn parse_duration(text: &str) -> Option<(i64, i32)> {
    let s = text.as_bytes().strip_suffix(b"s")?;
    let (negative, s) = match s.split_first() {
        Some((b'-', rest)) => (true, rest),
        _ => (false, s),
    };
    let whole = s.iter().take_while(|b| b.is_ascii_digit()).count();
    if whole == 0 || whole > 12 {
        return None;
    }
    let seconds: i64 = std::str::from_utf8(s.get(..whole)?).ok()?.parse().ok()?;
    let rest = s.get(whole..)?;
    let nanos = match expect(rest, b'.') {
        None if rest.is_empty() => 0,
        None => return None,
        Some(rest) => {
            let (nanos, rest) = fraction(rest)?;
            if !rest.is_empty() {
                return None;
            }
            nanos
        }
    };
    if seconds > MAX_DURATION {
        return None;
    }
    let nanos = i32::try_from(nanos).ok()?;
    Some(if negative {
        (-seconds, -nanos)
    } else {
        (seconds, nanos)
    })
}

/// Read a `Duration` string.
///
/// # Errors
/// If the value is not a duration in range.
pub fn get_duration(parser: &mut Parser<'_>) -> Result<(i64, i32), Error> {
    let at = invalid_value(parser, "a duration such as \"1.5s\"");
    let text = parser.parse_str()?;
    parse_duration(&text).ok_or(at)
}

/// Append a `FieldMask`: its paths in lowerCamelCase, joined by commas.
pub fn put_field_mask(out: &mut Vec<u8>, paths: &[String]) {
    out.push(b'"');
    for (i, path) in paths.iter().enumerate() {
        if i > 0 {
            out.push(b',');
        }
        let mut upper = false;
        for c in path.chars() {
            if c == '_' {
                upper = true;
                continue;
            }
            let c = if upper { c.to_ascii_uppercase() } else { c };
            upper = false;
            match c {
                '"' => out.extend_from_slice(b"\\\""),
                '\\' => out.extend_from_slice(b"\\\\"),
                c if (c as u32) < 0x20 => {
                    let _ = write!(out, "\\u{:04x}", c as u32);
                }
                c => {
                    let mut buf = [0; 4];
                    out.extend_from_slice(c.encode_utf8(&mut buf).as_bytes());
                }
            }
        }
    }
    out.push(b'"');
}

/// Read a `FieldMask` string into snake_case paths.
///
/// # Errors
/// If the value is not a string.
pub fn get_field_mask(parser: &mut Parser<'_>, paths: &mut Vec<String>) -> Result<(), Error> {
    let text = parser.parse_str()?;
    paths.clear();
    for part in text.split(',').filter(|p| !p.is_empty()) {
        parser.claim::<String>()?;
        let mut path = String::with_capacity(part.len() + 4);
        for c in part.chars() {
            if c.is_ascii_uppercase() {
                path.push('_');
                path.push(c.to_ascii_lowercase());
            } else {
                path.push(c);
            }
        }
        paths.push(path);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ts(seconds: i64, nanos: i32) -> String {
        let mut out = Vec::new();
        put_timestamp(&mut out, seconds, nanos);
        String::from_utf8(out).unwrap()
    }

    fn dur(seconds: i64, nanos: i32) -> String {
        let mut out = Vec::new();
        put_duration(&mut out, seconds, nanos);
        String::from_utf8(out).unwrap()
    }

    #[test]
    fn timestamps() {
        assert_eq!(ts(0, 0), "\"1970-01-01T00:00:00Z\"");
        assert_eq!(ts(63_108_020, 21_000_000), "\"1972-01-01T10:00:20.021Z\"");
        assert_eq!(ts(1, 1_000), "\"1970-01-01T00:00:01.000001Z\"");
        assert_eq!(ts(-1, 1), "\"1969-12-31T23:59:59.000000001Z\"");
        assert_eq!(ts(MIN_SECONDS, 0), "\"0001-01-01T00:00:00Z\"");
        assert_eq!(
            ts(MAX_SECONDS, 999_999_999),
            "\"9999-12-31T23:59:59.999999999Z\""
        );
        assert_eq!(ts(951_782_400, 0), "\"2000-02-29T00:00:00Z\"");
        assert_eq!(
            parse_timestamp("1972-01-01T10:00:20.021Z"),
            Some((63_108_020, 21_000_000))
        );
        assert_eq!(parse_timestamp("1970-01-01T01:00:00+01:00"), Some((0, 0)));
        assert_eq!(
            parse_timestamp("1969-12-31T19:00:00.5-05:00"),
            Some((0, 500_000_000))
        );
        assert_eq!(
            parse_timestamp("0001-01-01T00:00:00Z"),
            Some((MIN_SECONDS, 0))
        );
        for bad in [
            "",
            "1970-01-01",
            "1970-01-01T00:00:00",
            "1970-13-01T00:00:00Z",
            "1970-02-30T00:00:00Z",
            "1900-02-29T00:00:00Z",
            "1970-01-01T24:00:00Z",
            "1970-01-01T00:00:00.Z",
            "1970-01-01T00:00:00.1234567890Z",
            "1970-01-01T00:00:00Zx",
            "0000-01-01T00:00:00Z",
            "0001-01-01T00:00:00+00:01",
        ] {
            assert_eq!(parse_timestamp(bad), None, "{bad}");
        }
        for seconds in [MIN_SECONDS, -86_401, 0, 1_700_000_000, MAX_SECONDS] {
            let text = ts(seconds, 120);
            assert_eq!(
                parse_timestamp(text.trim_matches('"')),
                Some((seconds, 120))
            );
        }
    }

    #[test]
    fn durations() {
        assert_eq!(dur(0, 0), "\"0s\"");
        assert_eq!(dur(1, 500_000_000), "\"1.500s\"");
        assert_eq!(dur(-3, -1), "\"-3.000000001s\"");
        assert_eq!(dur(0, -1_000), "\"-0.000001s\"");
        assert_eq!(parse_duration("1.5s"), Some((1, 500_000_000)));
        assert_eq!(parse_duration("-0.000001s"), Some((0, -1_000)));
        assert_eq!(parse_duration("315576000000s"), Some((MAX_DURATION, 0)));
        for bad in [
            "",
            "s",
            "1",
            "1.s",
            ".5s",
            "1.5",
            "315576000001s",
            "+1s",
            "1.0000000001s",
        ] {
            assert_eq!(parse_duration(bad), None, "{bad}");
        }
    }

    #[test]
    fn field_masks() {
        let mut out = Vec::new();
        put_field_mask(&mut out, &["user.display_name".into(), "photo".into()]);
        assert_eq!(out, b"\"user.displayName,photo\"");
        let mut paths = Vec::new();
        get_field_mask(&mut Parser::new(b"\"user.displayName,photo\""), &mut paths).unwrap();
        assert_eq!(paths, ["user.display_name", "photo"]);
        get_field_mask(&mut Parser::new(b"\"\""), &mut paths).unwrap();
        assert!(paths.is_empty());
        // The list they go into has a bound like any other.
        let mut read =
            |memory| get_field_mask(&mut Parser::new(b"\"a,b\"").with_memory(memory), &mut paths);
        let takes = 2 * size_of::<String>();
        assert!(read(takes).is_ok());
        assert!(read(takes - 1).is_err());
    }
}
