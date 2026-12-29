//! A per-thread pool of byte buffers, so that per-request buffers that
//! cannot simply be kept by their owner (they move between the connection
//! and the handler) are reused instead of allocated for every request.
//!
//! kinetio-http runs one thread per core and buffers stay on the thread that
//! made them, so the pool needs no locking.

use std::cell::RefCell;

/// Buffers kept per thread.
const KEEP: usize = 256;

/// Buffers larger than this are freed rather than kept.
const MAX_CAPACITY: usize = 64 * 1024;

/// What a stream's buffer may hold on to between two messages.
const MAX_IDLE: usize = 1024 * 1024;

/// The room to ask for in a buffer that a response body is written to.
/// Bodies with less than this are not worth keeping for the next response.
pub const MIN_CAPACITY: usize = 128;

thread_local! {
    static POOL: RefCell<Vec<Vec<u8>>> = const { RefCell::new(Vec::new()) };
}

/// An empty buffer: a pooled one if there is one, otherwise a new one
/// with no capacity (which allocates only when written to).
#[must_use]
pub fn take() -> Vec<u8> {
    POOL.try_with(|pool| pool.try_borrow_mut().ok().and_then(|mut p| p.pop()))
        .ok()
        .flatten()
        .unwrap_or_default()
}

/// Return a buffer for reuse. Its contents are dropped; buffers with no
/// capacity, or too much, are not kept.
pub fn give(mut buf: Vec<u8>) {
    if buf.capacity() == 0 || buf.capacity() > MAX_CAPACITY {
        return;
    }
    buf.clear();
    let _ = POOL.try_with(|pool| {
        if let Ok(mut pool) = pool.try_borrow_mut() {
            if pool.len() < KEEP {
                pool.push(buf);
            }
        }
    });
}

/// Whether a buffer with `len` bytes in it and room for `capacity` holds on
/// to more than it should. What is in it is then little beside what it would
/// give back, and so worth moving.
pub(crate) const fn is_roomy(len: usize, capacity: usize) -> bool {
    capacity > MAX_IDLE && len <= MAX_IDLE / 2
}

/// Give back the memory that a large message left `buf` with, once little of
/// it is in use. For buffers that are kept for as long as a stream lives:
/// call it when one has been emptied. Up to 1 MiB is kept. Buffers double as
/// they grow, so messages of up to half of that always find theirs ready and
/// allocate nothing.
pub fn trim(buf: &mut Vec<u8>) {
    if is_roomy(buf.len(), buf.capacity()) {
        buf.shrink_to_fit();
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    #[test]
    fn trims_what_a_large_message_left() {
        let trimmed = |capacity, len| {
            let mut buf = Vec::with_capacity(capacity);
            buf.resize(len, 1);
            trim(&mut buf);
            assert_eq!(buf, vec![1; len]);
            buf.capacity()
        };
        assert_eq!(trimmed(2 * MAX_IDLE, 0), 0);
        assert!(trimmed(8 * MAX_IDLE, 3) < 1024);
        // Ordinary, or still in use.
        assert!(trimmed(MAX_IDLE, 0) >= MAX_IDLE);
        assert!(trimmed(4 * MAX_IDLE, MAX_IDLE) >= 4 * MAX_IDLE);
    }

    #[test]
    fn reuses_buffers() {
        let mut buf = take();
        buf.extend_from_slice(b"hello");
        let ptr = buf.as_ptr();
        give(buf);
        let again = take();
        assert!(again.is_empty());
        assert_eq!(again.as_ptr(), ptr);
        give(Vec::new());
        give(Vec::with_capacity(MAX_CAPACITY + 1));
        assert_eq!(take().capacity(), 0);
    }
}
