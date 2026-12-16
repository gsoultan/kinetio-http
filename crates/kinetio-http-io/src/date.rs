use std::cell::Cell;
use std::time::{SystemTime, UNIX_EPOCH};

use kinetio_http_codec::date::{format_http_date, DATE_LEN};

thread_local! {
    /// The formatted `Date` header for the second in `.0`, per core.
    static CACHE: Cell<(u64, [u8; DATE_LEN])> = const { Cell::new((u64::MAX, [0; DATE_LEN])) };
}

/// The current `Date` header value, formatted at most once per second.
pub(crate) fn now() -> [u8; DATE_LEN] {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    CACHE.with(|cache| {
        let (cached_secs, cached) = cache.get();
        if cached_secs == secs {
            return cached;
        }
        let formatted = format_http_date(secs);
        cache.set((secs, formatted));
        formatted
    })
}
