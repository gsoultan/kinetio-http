//! Round-trip time estimation and congestion control (RFC 9002). Times
//! are microseconds on the caller's clock.

/// The size datagrams are limited to. Every network path QUIC runs on
/// carries 1200 bytes, and this implementation does not probe for more.
pub const MAX_DATAGRAM: usize = 1200;
/// The timer granularity the RFC recommends: one millisecond.
const GRANULARITY: u64 = 1_000;
/// The round-trip time assumed before any measurement.
const INITIAL_RTT: u64 = 333_000;
const INITIAL_WINDOW: u64 = 10 * MAX_DATAGRAM as u64;
const MINIMUM_WINDOW: u64 = 2 * MAX_DATAGRAM as u64;
/// A packet is lost once this many later ones have been acknowledged.
pub(crate) const PACKET_THRESHOLD: u64 = 3;

/// What is known about the path: its round-trip time and how much may be
/// in flight on it (NewReno).
#[derive(Debug)]
pub(crate) struct Recovery {
    latest_rtt: u64,
    smoothed_rtt: u64,
    rtt_variance: u64,
    min_rtt: u64,
    has_sample: bool,
    window: u64,
    slow_start_threshold: u64,
    /// Bytes of ack-eliciting packets sent and neither acknowledged nor
    /// declared lost.
    pub(crate) in_flight: u64,
    /// When the current recovery period began: packets sent before it
    /// neither grow nor shrink the window.
    recovery_start: Option<u64>,
    /// How many probe timeouts have fired in a row.
    pub(crate) pto_count: u32,
}

impl Recovery {
    pub(crate) fn new() -> Recovery {
        Recovery {
            latest_rtt: 0,
            smoothed_rtt: INITIAL_RTT,
            rtt_variance: INITIAL_RTT / 2,
            min_rtt: 0,
            has_sample: false,
            window: INITIAL_WINDOW,
            slow_start_threshold: u64::MAX,
            in_flight: 0,
            recovery_start: None,
            pto_count: 0,
        }
    }

    /// Take a round-trip sample. `ack_delay` is how long the peer says it
    /// held the acknowledgement.
    pub(crate) fn on_rtt_sample(&mut self, sample: u64, ack_delay: u64) {
        self.latest_rtt = sample;
        if !self.has_sample {
            self.has_sample = true;
            self.min_rtt = sample;
            self.smoothed_rtt = sample;
            self.rtt_variance = sample / 2;
            return;
        }
        self.min_rtt = self.min_rtt.min(sample);
        // The peer's delay is not the path's, unless removing it would
        // put the sample below the fastest trip ever seen.
        let adjusted = if sample >= self.min_rtt + ack_delay {
            sample - ack_delay
        } else {
            sample
        };
        let deviation = self.smoothed_rtt.abs_diff(adjusted);
        self.rtt_variance = (3 * self.rtt_variance + deviation) / 4;
        self.smoothed_rtt = (7 * self.smoothed_rtt + adjusted) / 8;
    }

    /// How long after it was sent a packet is declared lost when later
    /// ones have been acknowledged.
    pub(crate) fn loss_delay(&self) -> u64 {
        (self.smoothed_rtt.max(self.latest_rtt) * 9 / 8).max(GRANULARITY)
    }

    /// The probe timeout, before backoff. `max_ack_delay` is the peer's,
    /// and counts only once the handshake is done.
    pub(crate) fn pto(&self, max_ack_delay: u64) -> u64 {
        self.smoothed_rtt + (4 * self.rtt_variance).max(GRANULARITY) + max_ack_delay
    }

    /// The probe timeout with the backoff for repeated timeouts.
    pub(crate) fn pto_backed_off(&self, max_ack_delay: u64) -> u64 {
        self.pto(max_ack_delay)
            .saturating_mul(1 << self.pto_count.min(16))
    }

    /// Whether another full datagram may be put in flight.
    pub(crate) fn can_send(&self) -> bool {
        self.in_flight + MAX_DATAGRAM as u64 <= self.window
    }

    pub(crate) fn on_sent(&mut self, bytes: u64) {
        self.in_flight += bytes;
    }

    /// A packet of `bytes`, sent at `sent_at`, was acknowledged.
    pub(crate) fn on_acked(&mut self, bytes: u64, sent_at: u64) {
        self.in_flight = self.in_flight.saturating_sub(bytes);
        if self.recovery_start.is_some_and(|start| sent_at <= start) {
            return;
        }
        if self.window < self.slow_start_threshold {
            self.window += bytes;
        } else {
            self.window += (MAX_DATAGRAM as u64 * bytes / self.window).max(1);
        }
    }

    /// A packet of `bytes`, sent at `sent_at`, was declared lost at `now`.
    pub(crate) fn on_lost(&mut self, bytes: u64, sent_at: u64, now: u64) {
        self.in_flight = self.in_flight.saturating_sub(bytes);
        if self.recovery_start.is_some_and(|start| sent_at <= start) {
            return;
        }
        self.recovery_start = Some(now);
        self.window = (self.window / 2).max(MINIMUM_WINDOW);
        self.slow_start_threshold = self.window;
    }

    /// A packet of `bytes` no longer counts: its keys were discarded.
    pub(crate) fn on_discarded(&mut self, bytes: u64) {
        self.in_flight = self.in_flight.saturating_sub(bytes);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn estimates_round_trip_time() {
        let mut recovery = Recovery::new();
        assert_eq!(recovery.pto(0), 333_000 + 4 * 166_500);
        recovery.on_rtt_sample(100_000, 50_000);
        // The first sample is taken whole.
        assert_eq!(recovery.smoothed_rtt, 100_000);
        assert_eq!(recovery.pto(25_000), 100_000 + 200_000 + 25_000);
        // The peer's delay is removed where plausible.
        recovery.on_rtt_sample(140_000, 30_000);
        assert_eq!(recovery.smoothed_rtt, (700_000 + 110_000) / 8);
        // And kept where it would undercut the minimum.
        recovery.on_rtt_sample(100_000, 30_000);
        assert_eq!(recovery.min_rtt, 100_000);
        recovery.pto_count = 3;
        assert_eq!(recovery.pto_backed_off(0), recovery.pto(0) * 8);
    }

    #[test]
    fn window_grows_and_halves() {
        let mut recovery = Recovery::new();
        for _ in 0..10 {
            assert!(recovery.can_send());
            recovery.on_sent(1200);
        }
        assert!(!recovery.can_send());
        // Slow start: the window grows by what is acknowledged.
        recovery.on_acked(1200, 5);
        assert_eq!(recovery.window, 13_200);
        // A loss halves it, once per round trip.
        recovery.on_lost(1200, 6, 100);
        assert_eq!(recovery.window, 6_600);
        recovery.on_lost(1200, 7, 101);
        assert_eq!(recovery.window, 6_600);
        // Packets from before the loss do not grow it.
        recovery.on_acked(1200, 8);
        assert_eq!(recovery.window, 6_600);
        // Afterwards growth is linear: about one datagram per window.
        recovery.on_acked(1200, 200);
        assert_eq!(recovery.window, 6_600 + 1200 * 1200 / 6_600);
        assert_eq!(recovery.in_flight, 1200 * 5);
        // It never falls below two datagrams.
        for round in 0..10 {
            recovery.on_lost(0, 300 + round * 10, 305 + round * 10);
        }
        assert_eq!(recovery.window, MINIMUM_WINDOW);
    }
}
