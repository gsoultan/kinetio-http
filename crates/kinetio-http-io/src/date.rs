use std::cell::Cell;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use kinetio_http_codec::date::{format_http_date, DATE_LEN};

/// A formatted `Date` header and the time it is right for.
#[derive(Clone, Copy)]
struct Cached {
    date: [u8; DATE_LEN],
    from: Instant,
    until: Instant,
}

thread_local! {
    /// The last formatted `Date` header, per core.
    static CACHE: Cell<Option<Cached>> = const { Cell::new(None) };
}

/// The current `Date` header value, formatted at most once per second.
pub(crate) fn now() -> [u8; DATE_LEN] {
    at(Instant::now())
}

/// The `Date` header value at `now`, a time read just before. The system
/// clock is read, and the date formatted, once per second.
pub(crate) fn at(now: Instant) -> [u8; DATE_LEN] {
    CACHE.with(|cache| {
        if let Some(cached) = cache.get() {
            if (cached.from..cached.until).contains(&now) {
                return cached.date;
            }
        }
        let from = Instant::now();
        let time = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default();
        let date = format_http_date(time.as_secs());
        let rest = Duration::from_secs(1)
            .saturating_sub(Duration::from_nanos(u64::from(time.subsec_nanos())));
        cache.set(Some(Cached {
            date,
            from: now.min(from),
            until: from + rest,
        }));
        date
    })
}
