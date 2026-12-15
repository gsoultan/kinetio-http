//! The `Date` header format (RFC 9110 IMF-fixdate).

/// Length of a formatted date, such as `Sun, 06 Nov 1994 08:49:37 GMT`.
pub const DATE_LEN: usize = 29;

const DAYS: [&[u8; 3]; 7] = [b"Sun", b"Mon", b"Tue", b"Wed", b"Thu", b"Fri", b"Sat"];
const MONTHS: [&[u8; 3]; 12] = [
    b"Jan", b"Feb", b"Mar", b"Apr", b"May", b"Jun", b"Jul", b"Aug", b"Sep", b"Oct", b"Nov", b"Dec",
];

/// Largest timestamp with a four-digit year: 9999-12-31 23:59:59 UTC.
const MAX_SECS: u64 = 253_402_300_799;

/// Format seconds since the Unix epoch as an HTTP date. Times past the year
/// 9999 are clamped.
#[must_use]
pub fn format_http_date(unix_secs: u64) -> [u8; DATE_LEN] {
    let secs = unix_secs.min(MAX_SECS);
    let days = secs / 86_400;
    let rem = secs % 86_400;
    let (hour, min, sec) = (rem / 3600, rem / 60 % 60, rem % 60);

    // Civil date from day count (Howard Hinnant's algorithm), in u64 because
    // the input is never before 1970.
    let z = days + 719_468;
    let era = z / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + u64::from(month <= 2);

    let weekday = DAYS.get(((days + 4) % 7) as usize).copied();
    let month_name = MONTHS.get((month - 1) as usize).copied();

    let mut out = *b"Thu, 01 Jan 1970 00:00:00 GMT";
    let mut w = Writer {
        out: &mut out,
        pos: 0,
    };
    w.bytes(weekday.unwrap_or(b"Thu"));
    w.skip(2);
    w.two(day);
    w.skip(1);
    w.bytes(month_name.unwrap_or(b"Jan"));
    w.skip(1);
    w.two(year / 100);
    w.two(year % 100);
    w.skip(1);
    w.two(hour);
    w.skip(1);
    w.two(min);
    w.skip(1);
    w.two(sec);
    out
}

struct Writer<'a> {
    out: &'a mut [u8; DATE_LEN],
    pos: usize,
}

impl Writer<'_> {
    fn byte(&mut self, b: u8) {
        if let Some(slot) = self.out.get_mut(self.pos) {
            *slot = b;
        }
        self.pos += 1;
    }
    fn bytes(&mut self, bytes: &[u8]) {
        for &b in bytes {
            self.byte(b);
        }
    }
    fn skip(&mut self, n: usize) {
        self.pos += n;
    }
    fn two(&mut self, v: u64) {
        self.byte(b'0' + (v / 10 % 10) as u8);
        self.byte(b'0' + (v % 10) as u8);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(secs: u64) -> String {
        String::from_utf8(format_http_date(secs).to_vec()).unwrap()
    }

    #[test]
    fn known_dates() {
        assert_eq!(s(0), "Thu, 01 Jan 1970 00:00:00 GMT");
        assert_eq!(s(784_111_777), "Sun, 06 Nov 1994 08:49:37 GMT");
        assert_eq!(s(951_782_400), "Tue, 29 Feb 2000 00:00:00 GMT");
        assert_eq!(s(1_709_251_199), "Thu, 29 Feb 2024 23:59:59 GMT");
        assert_eq!(s(1_797_292_800), "Tue, 15 Dec 2026 00:00:00 GMT");
        assert_eq!(s(u64::MAX), "Fri, 31 Dec 9999 23:59:59 GMT");
    }
}
