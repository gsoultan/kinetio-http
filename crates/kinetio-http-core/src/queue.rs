//! A queue of bytes, for what a stream sends or receives.

use crate::pool;

/// Bytes that are added at the back and used from the front.
///
/// What has been used is dropped on the way, so a queue takes memory for
/// what waits in it and never for all that has gone through, even if it is
/// never empty: when more is added, it holds at most as much again as what
/// waits. On average that moves each byte no more than once. An empty queue
/// keeps its memory for what comes next, but not more than 1 MiB of it.
#[derive(Debug, Default)]
pub struct Queue {
    buf: Vec<u8>,
    /// How much of `buf` has been used already.
    used: usize,
}

impl Queue {
    /// What waits, in order.
    #[must_use]
    pub fn bytes(&self) -> &[u8] {
        self.buf.get(self.used..).unwrap_or(&[])
    }

    /// How many bytes wait.
    #[must_use]
    pub fn len(&self) -> usize {
        self.bytes().len()
    }

    /// Whether nothing waits.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.bytes().is_empty()
    }

    /// How many bytes it has memory for, whether they wait, have been used
    /// or are still to come.
    #[must_use]
    pub fn capacity(&self) -> usize {
        self.buf.capacity()
    }

    /// The first `n` bytes have been used.
    pub fn consume(&mut self, n: usize) {
        self.used = self.used.saturating_add(n);
        // Nothing has to be moved for an empty queue, and little for one
        // that a large message has just gone through.
        if self.is_empty() || pool::is_roomy(self.len(), self.capacity()) {
            self.forget_used();
        }
    }

    /// The buffer to add more to, at its end. It is empty when nothing
    /// waits.
    pub fn back(&mut self) -> &mut Vec<u8> {
        if self.used > 0 && self.used >= self.len() {
            self.forget_used();
        }
        &mut self.buf
    }

    /// Add the bytes of `data`, leaving it empty. When nothing waits the
    /// buffer itself is taken over, so the bytes are not copied, and `data`
    /// becomes the one the queue had before.
    pub fn append(&mut self, data: &mut Vec<u8>) {
        let back = self.back();
        if back.is_empty() {
            std::mem::swap(back, data);
        } else {
            back.append(data);
        }
    }

    /// The buffer of a queue that is no longer needed.
    #[must_use]
    pub fn into_buffer(self) -> Vec<u8> {
        self.buf
    }

    fn forget_used(&mut self) {
        self.buf.drain(..self.used.min(self.buf.len()));
        self.used = 0;
        pool::trim(&mut self.buf);
    }
}

impl From<Vec<u8>> for Queue {
    /// A queue in which the bytes of `buf` wait.
    fn from(buf: Vec<u8>) -> Queue {
        Queue { buf, used: 0 }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]

    use super::*;

    #[test]
    fn first_in_first_out() {
        let mut queue = Queue::from(b"ab".to_vec());
        queue.back().extend_from_slice(b"cd");
        assert_eq!((queue.bytes(), queue.len()), (&b"abcd"[..], 4));
        queue.consume(1);
        queue.append(&mut b"ef".to_vec());
        assert_eq!(queue.bytes(), b"bcdef");
        queue.consume(4);
        queue.append(&mut b"gh".to_vec());
        assert_eq!(queue.bytes(), b"fgh");
        assert!(!queue.is_empty());
        // More than there is: as if all of it had been used.
        queue.consume(9);
        assert!(queue.is_empty());
        assert_eq!(queue.bytes(), b"");
        assert!(queue.back().is_empty());
        queue.append(&mut b"i".to_vec());
        assert_eq!(queue.into_buffer(), b"i");
    }

    #[test]
    fn buffers_change_hands() {
        let mut queue = Queue::default();
        let mut data = b"hello".to_vec();
        let ptr = data.as_ptr();
        queue.append(&mut data);
        assert_eq!((queue.bytes().as_ptr(), data.capacity()), (ptr, 0));
        queue.consume(5);
        // The one that has been used comes back for the one that waits.
        let mut next = b"world".to_vec();
        queue.append(&mut next);
        assert_eq!((queue.bytes(), next.len()), (&b"world"[..], 0));
        assert_eq!(next.as_ptr(), ptr);
        // Behind what waits they are copied, and leave their buffer.
        next.extend_from_slice(b"!");
        queue.append(&mut next);
        assert_eq!((queue.bytes(), next.len()), (&b"world!"[..], 0));
        assert_eq!(next.as_ptr(), ptr);
    }

    /// Whatever has gone through a queue, it holds no more than what waits
    /// calls for.
    #[test]
    fn a_queue_that_is_never_empty_stays_small() {
        const PIECE: usize = 1000;
        let mut queue = Queue::from(vec![7; PIECE]);
        for i in 0..10_000 {
            // Not the same number each time, and never all of it.
            let n = PIECE - 1 - i % 10;
            queue.consume(n);
            queue.back().extend_from_slice(&[7; PIECE][..n]);
            assert_eq!(queue.bytes(), [7; PIECE]);
        }
        assert!(queue.capacity() <= 4 * PIECE, "{}", queue.capacity());
    }

    #[test]
    fn the_room_of_a_large_message_is_given_back() {
        const LARGE: usize = 8 << 20;
        // Alone, and with the next one behind it already.
        for rest in [0, 100] {
            let mut queue = Queue::default();
            queue.append(&mut vec![1; LARGE]);
            queue.back().resize(LARGE + rest, 2);
            queue.consume(LARGE - 1);
            queue.consume(1);
            assert_eq!(queue.bytes(), vec![2; rest]);
            assert!(queue.capacity() < 1024, "{}", queue.capacity());
        }
        // And if more was added all along.
        let mut queue = Queue::from(vec![1; LARGE]);
        while queue.len() > 600 << 10 {
            queue.consume(300 << 10);
            queue.back().extend_from_slice(&[2; 1 << 10]);
        }
        assert!(queue.capacity() <= 2 << 20, "{}", queue.capacity());

        // Ordinary messages find their buffer again.
        let mut queue = Queue::from(Vec::with_capacity(1 << 20));
        queue.back().resize(1 << 20, 3);
        let ptr = queue.bytes().as_ptr();
        queue.consume(1 << 20);
        assert_eq!((queue.back().as_ptr(), queue.capacity()), (ptr, 1 << 20));
    }
}
