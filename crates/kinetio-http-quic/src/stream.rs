//! The two halves of a byte stream: reassembling what arrives, and
//! keeping what was sent until it is acknowledged. The handshake's
//! CRYPTO streams use the same halves.

use std::collections::{BTreeMap, VecDeque};

/// A set of byte offsets kept as half-open `start..end` ranges in
/// ascending order, never touching or overlapping.
#[derive(Clone, Debug, Default)]
pub(crate) struct Intervals {
    ranges: Vec<(u64, u64)>,
}

impl Intervals {
    pub(crate) fn is_empty(&self) -> bool {
        self.ranges.is_empty()
    }

    pub(crate) fn first(&self) -> Option<(u64, u64)> {
        self.ranges.first().copied()
    }

    pub(crate) fn clear(&mut self) {
        self.ranges.clear();
    }

    /// Add `start..end`.
    pub(crate) fn insert(&mut self, start: u64, end: u64) {
        if start >= end {
            return;
        }
        // Ranges before `at` end before `start` and cannot touch it.
        let at = self.ranges.partition_point(|&(_, e)| e < start);
        let (mut start, mut end) = (start, end);
        let mut until = at;
        while let Some(&(s, e)) = self.ranges.get(until) {
            if s > end {
                break;
            }
            start = start.min(s);
            end = end.max(e);
            until += 1;
        }
        self.ranges.splice(at..until, [(start, end)]);
    }

    /// Remove `start..end`.
    pub(crate) fn remove(&mut self, start: u64, end: u64) {
        if start >= end {
            return;
        }
        let at = self.ranges.partition_point(|&(_, e)| e <= start);
        let mut kept: [Option<(u64, u64)>; 2] = [None, None];
        let mut until = at;
        while let Some(&(s, e)) = self.ranges.get(until) {
            if s >= end {
                break;
            }
            if s < start {
                kept[0] = Some((s, start));
            }
            if e > end {
                kept[1] = Some((end, e));
            }
            until += 1;
        }
        self.ranges.splice(at..until, kept.into_iter().flatten());
    }

    /// Remove everything below `offset`.
    pub(crate) fn remove_below(&mut self, offset: u64) {
        self.remove(0, offset);
    }
}

/// The offset or size the peer described is impossible.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RecvError {
    /// Data beyond the final size, or a final size that changed or lies
    /// below data already received: `FINAL_SIZE_ERROR`.
    FinalSize,
    /// More data than the limit allows: `FLOW_CONTROL_ERROR` for a
    /// stream, `CRYPTO_BUFFER_EXCEEDED` for the handshake.
    Limit,
}

/// The receiving half: puts bytes that arrive in any order, any number of
/// times, back into sequence.
#[derive(Debug, Default)]
pub(crate) struct RecvBuf {
    /// Bytes in sequence that the application has not taken yet.
    ready: VecDeque<u8>,
    /// The offset after the last byte in `ready`.
    next: u64,
    /// Bytes that arrived ahead of a gap, by offset, never overlapping.
    ahead: BTreeMap<u64, Vec<u8>>,
    /// The highest offset received, which flow control charges for.
    highest: u64,
    final_size: Option<u64>,
}

impl RecvBuf {
    /// The highest offset received so far.
    pub(crate) fn highest(&self) -> u64 {
        self.highest
    }

    /// How many bytes the application has taken.
    pub(crate) fn consumed(&self) -> u64 {
        self.next - self.ready.len() as u64
    }

    /// Whether bytes are waiting to be read.
    pub(crate) fn has_ready(&self) -> bool {
        !self.ready.is_empty()
    }

    /// Whether every byte up to the end of the stream has been read.
    pub(crate) fn is_finished(&self) -> bool {
        self.final_size == Some(self.consumed())
    }

    /// Whether every byte up to the end of the stream has arrived.
    pub(crate) fn is_complete(&self) -> bool {
        self.final_size == Some(self.next)
    }

    /// The final size, once known.
    pub(crate) fn final_size(&self) -> Option<u64> {
        self.final_size
    }

    /// Record the stream's final size, from a FIN or a reset.
    pub(crate) fn set_final_size(&mut self, size: u64) -> Result<(), RecvError> {
        if self.final_size.is_some_and(|known| known != size) || size < self.highest {
            return Err(RecvError::FinalSize);
        }
        self.final_size = Some(size);
        self.highest = size;
        Ok(())
    }

    /// Accept `data` at `offset`. `limit` is the highest offset allowed.
    /// Returns how far the highest offset rose, for connection-level flow
    /// control.
    pub(crate) fn insert(
        &mut self,
        offset: u64,
        data: &[u8],
        fin: bool,
        limit: u64,
    ) -> Result<u64, RecvError> {
        let end = offset
            .checked_add(data.len() as u64)
            .ok_or(RecvError::Limit)?;
        if end > limit {
            return Err(RecvError::Limit);
        }
        if self.final_size.is_some_and(|size| end > size) {
            return Err(RecvError::FinalSize);
        }
        let before = self.highest;
        if fin {
            self.set_final_size(end)?;
        }
        self.highest = self.highest.max(end);

        // Drop what has been received in sequence already.
        let skip = self.next.saturating_sub(offset).min(data.len() as u64) as usize;
        let (mut offset, mut data) = (offset + skip as u64, data.get(skip..).unwrap_or(&[]));
        if offset == self.next {
            self.ready.extend(data);
            self.next = end.max(self.next);
            self.join_ahead();
            return Ok(self.highest - before);
        }
        // Ahead of a gap: store the parts no stored chunk covers.
        while !data.is_empty() {
            if let Some((&start, chunk)) = self.ahead.range(..=offset).next_back() {
                let covered = (start + chunk.len() as u64).saturating_sub(offset);
                let covered = covered.min(data.len() as u64) as usize;
                if covered > 0 {
                    offset += covered as u64;
                    data = data.get(covered..).unwrap_or(&[]);
                    continue;
                }
            }
            let room = match self.ahead.range(offset..).next() {
                Some((&start, _)) => (start - offset).min(data.len() as u64) as usize,
                None => data.len(),
            };
            let (piece, rest) = data.split_at(room);
            if !piece.is_empty() {
                self.ahead.insert(offset, piece.to_vec());
            }
            offset += room as u64;
            data = rest;
        }
        Ok(self.highest - before)
    }

    /// Move chunks that the sequence has reached into `ready`.
    fn join_ahead(&mut self) {
        while let Some(entry) = self.ahead.first_entry() {
            let start = *entry.key();
            if start > self.next {
                break;
            }
            let chunk = entry.remove();
            let skip = (self.next - start).min(chunk.len() as u64) as usize;
            let fresh = chunk.get(skip..).unwrap_or(&[]);
            self.ready.extend(fresh);
            self.next += fresh.len() as u64;
        }
    }

    /// Move the bytes that are ready to the end of `out`, returning how
    /// many there were.
    pub(crate) fn read(&mut self, out: &mut Vec<u8>) -> usize {
        let n = self.ready.len();
        out.extend(self.ready.drain(..));
        n
    }

    /// Forget buffered data: the stream was reset or is unwanted.
    pub(crate) fn discard(&mut self) {
        self.ready.clear();
        self.ahead.clear();
    }
}

/// The sending half: holds bytes until they are acknowledged, and knows
/// which have to be sent again.
#[derive(Debug, Default)]
pub(crate) struct SendBuf {
    /// Every byte from `base` on that is not yet acknowledged in
    /// sequence.
    data: VecDeque<u8>,
    /// The offset of the first byte in `data`.
    base: u64,
    /// The offset after the last byte sent at least once.
    sent: u64,
    /// Bytes declared lost and not yet sent again.
    lost: Intervals,
    /// Bytes acknowledged ahead of `base`.
    acked: Intervals,
}

impl SendBuf {
    /// The offset after the last byte written by the application.
    pub(crate) fn end(&self) -> u64 {
        self.base + self.data.len() as u64
    }

    /// The offset after the last byte sent at least once.
    pub(crate) fn sent(&self) -> u64 {
        self.sent
    }

    /// Bytes held: written and not yet acknowledged.
    pub(crate) fn buffered(&self) -> usize {
        self.data.len()
    }

    /// Whether every byte written has been acknowledged.
    pub(crate) fn is_drained(&self) -> bool {
        self.data.is_empty()
    }

    /// Whether lost bytes are waiting to be sent again.
    pub(crate) fn has_lost(&self) -> bool {
        !self.lost.is_empty()
    }

    /// Whether bytes are waiting that were never sent.
    pub(crate) fn has_unsent(&self) -> bool {
        self.sent < self.end()
    }

    /// Queue `bytes` to send.
    pub(crate) fn write(&mut self, bytes: &[u8]) {
        self.data.extend(bytes);
    }

    /// The offset of the range that [`SendBuf::next_range`] would return.
    pub(crate) fn next_offset(&self) -> u64 {
        self.lost.first().map_or(self.sent, |(start, _)| start)
    }

    /// The next range to transmit, at most `max` bytes: lost bytes first,
    /// then new ones up to offset `limit` (flow control). Returns the
    /// offset and length, and marks them sent.
    pub(crate) fn next_range(&mut self, max: usize, limit: u64) -> Option<(u64, usize)> {
        if max == 0 {
            return None;
        }
        if let Some((start, end)) = self.lost.first() {
            let len = (end - start).min(max as u64);
            self.lost.remove(start, start + len);
            return Some((start, len as usize));
        }
        let end = self.end().min(limit);
        if self.sent >= end {
            return None;
        }
        let start = self.sent;
        let len = (end - start).min(max as u64);
        self.sent += len;
        Some((start, len as usize))
    }

    /// Append the bytes of `offset..offset + len` to `out`.
    pub(crate) fn copy_to(&self, offset: u64, len: usize, out: &mut Vec<u8>) {
        let start = offset.saturating_sub(self.base) as usize;
        out.extend(
            self.data
                .range(start.min(self.data.len())..(start + len).min(self.data.len())),
        );
    }

    /// The peer has `offset..offset + len`.
    pub(crate) fn on_acked(&mut self, offset: u64, len: u64) {
        let end = (offset + len).min(self.sent);
        self.lost.remove(offset, end);
        self.acked.insert(offset.max(self.base), end);
        if let Some((start, end)) = self.acked.first() {
            if start <= self.base {
                let n = (end - self.base).min(self.data.len() as u64) as usize;
                self.data.drain(..n);
                self.base += n as u64;
                self.acked.remove_below(self.base);
            }
        }
    }

    /// A packet carrying `offset..offset + len` was lost: whatever of it
    /// is still unacknowledged must be sent again.
    pub(crate) fn on_lost(&mut self, offset: u64, len: u64) {
        let (start, end) = (offset.max(self.base), (offset + len).min(self.sent));
        if start >= end {
            return;
        }
        self.lost.insert(start, end);
        // Leave out what was acknowledged in the meantime.
        let acked = self.acked.clone();
        for &(s, e) in &acked.ranges {
            self.lost.remove(s, e);
        }
    }

    /// Give up on sending: the stream was reset.
    pub(crate) fn discard(&mut self) {
        self.base = self.end();
        self.sent = self.base;
        self.data.clear();
        self.lost.clear();
        self.acked.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A fixed pseudo-random sequence.
    struct Rng(u64);

    impl Rng {
        fn below(&mut self, n: u64) -> u64 {
            self.0 = self
                .0
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            (self.0 >> 33) % n
        }
    }

    #[test]
    fn intervals_match_a_plain_set() {
        let mut rng = Rng(7);
        let mut intervals = Intervals::default();
        let mut model = [false; 64];
        for _ in 0..3000 {
            let start = rng.below(64);
            let end = (start + rng.below(12)).min(64);
            let add = rng.below(3) != 0;
            if add {
                intervals.insert(start, end);
            } else {
                intervals.remove(start, end);
            }
            for slot in model.iter_mut().take(end as usize).skip(start as usize) {
                *slot = add;
            }
            let mut expected: Vec<(u64, u64)> = Vec::new();
            for (i, &set) in model.iter().enumerate() {
                let i = i as u64;
                match expected.last_mut() {
                    Some((_, e)) if set && *e == i => *e = i + 1,
                    _ if set => expected.push((i, i + 1)),
                    _ => {}
                }
            }
            assert_eq!(intervals.ranges, expected);
        }
    }

    #[test]
    fn reassembles_any_arrival_order() {
        let message: Vec<u8> = (0..5000u32).map(|i| (i * 7 + i / 256) as u8).collect();
        for seed in 1..40 {
            let mut rng = Rng(seed);
            let mut recv = RecvBuf::default();
            let mut out = Vec::new();
            let mut grown = 0;
            // Random overlapping pieces, repeated until all has arrived.
            while !recv.is_complete() {
                let start = rng.below(message.len() as u64) as usize;
                let end = (start + 1 + rng.below(700) as usize).min(message.len());
                let fin = end == message.len();
                grown += recv
                    .insert(start as u64, &message[start..end], fin, 5000)
                    .unwrap();
                // Stored chunks never overlap, so memory is bounded.
                let stored: usize = recv.ahead.values().map(Vec::len).sum();
                assert!(stored + recv.ready.len() <= message.len());
                if rng.below(4) == 0 {
                    recv.read(&mut out);
                }
            }
            recv.read(&mut out);
            assert_eq!(out, message, "seed {seed}");
            assert_eq!(grown, 5000);
            assert!(recv.is_finished());
            assert!(recv.ahead.is_empty());
        }
    }

    #[test]
    fn refuses_impossible_offsets() {
        let mut recv = RecvBuf::default();
        assert_eq!(recv.insert(0, b"abc", false, 2), Err(RecvError::Limit));
        assert_eq!(
            recv.insert(u64::MAX, b"abc", false, u64::MAX),
            Err(RecvError::Limit)
        );
        assert_eq!(recv.insert(4, b"efgh", true, 100), Ok(8));
        // Beyond the final size, or a different final size.
        assert_eq!(recv.insert(8, b"i", false, 100), Err(RecvError::FinalSize));
        assert_eq!(
            recv.insert(0, b"abcd", true, 100),
            Err(RecvError::FinalSize)
        );
        assert_eq!(recv.set_final_size(9), Err(RecvError::FinalSize));
        assert_eq!(recv.set_final_size(8), Ok(()));
        assert!(!recv.is_complete());
        assert_eq!(recv.insert(0, b"abcd", false, 100), Ok(0));
        let mut out = Vec::new();
        assert_eq!(recv.read(&mut out), 8);
        assert_eq!(out, b"abcdefgh");
        assert!(recv.is_finished());

        // A final size below what was already received.
        let mut recv = RecvBuf::default();
        recv.insert(10, b"x", false, 100).unwrap();
        assert_eq!(recv.insert(0, b"ab", true, 100), Err(RecvError::FinalSize));
    }

    #[test]
    fn retransmits_until_acknowledged() {
        let message: Vec<u8> = (0..20_000u32).map(|i| (i * 13 + i / 256) as u8).collect();
        for seed in 1..30 {
            let mut rng = Rng(seed);
            let mut send = SendBuf::default();
            let mut recv = RecvBuf::default();
            let mut written = 0;
            let mut in_flight: Vec<(u64, usize)> = Vec::new();
            let mut rounds = 0;
            while !(written == message.len() && send.is_drained()) {
                rounds += 1;
                assert!(rounds < 100_000, "seed {seed} stalled");
                if written < message.len() && rng.below(3) == 0 {
                    let n = (1 + rng.below(3000) as usize).min(message.len() - written);
                    send.write(&message[written..written + n]);
                    written += n;
                }
                // The flow control limit trails what was written.
                let limit = written as u64;
                if let Some((offset, len)) = send.next_range(1 + rng.below(1200) as usize, limit) {
                    let mut bytes = Vec::new();
                    send.copy_to(offset, len, &mut bytes);
                    assert_eq!(bytes, &message[offset as usize..offset as usize + len]);
                    in_flight.push((offset, len));
                }
                // A packet in flight is delivered, or lost, in any order.
                if !in_flight.is_empty() && rng.below(2) == 0 {
                    let (offset, len) =
                        in_flight.swap_remove(rng.below(in_flight.len() as u64) as usize);
                    if rng.below(4) == 0 {
                        send.on_lost(offset, len as u64);
                    } else {
                        let bytes = &message[offset as usize..offset as usize + len];
                        recv.insert(offset, bytes, false, u64::MAX).unwrap();
                        send.on_acked(offset, len as u64);
                    }
                }
                assert!(send.buffered() <= written);
            }
            let mut out = Vec::new();
            recv.read(&mut out);
            assert_eq!(out, message, "seed {seed}");
            assert!(!send.has_lost() && !send.has_unsent());
            assert_eq!(send.sent(), message.len() as u64);
        }
    }
}
