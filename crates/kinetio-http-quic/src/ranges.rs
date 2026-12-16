//! A set of packet numbers, kept as ranges: which packets have arrived,
//! for duplicate detection and for writing ACK frames.

/// The most ranges remembered. When packets arrive so scattered that
/// more would be needed, the lowest are forgotten: their packets are
/// acknowledged no longer, and the peer retransmits what it must.
const MAX_RANGES: usize = 32;

/// A set of packet numbers.
#[derive(Clone, Debug, Default)]
pub struct RangeSet {
    /// Inclusive `(smallest, largest)` ranges from the highest down,
    /// never touching or overlapping.
    ranges: Vec<(u64, u64)>,
}

impl RangeSet {
    /// An empty set.
    #[must_use]
    pub fn new() -> RangeSet {
        RangeSet::default()
    }

    /// The ranges, from the highest down: the form an ACK frame takes.
    #[must_use]
    pub fn ranges(&self) -> &[(u64, u64)] {
        &self.ranges
    }

    /// The largest number in the set.
    #[must_use]
    pub fn largest(&self) -> Option<u64> {
        self.ranges.first().map(|&(_, largest)| largest)
    }

    /// Whether `n` is in the set, or so far below it that whether it
    /// arrived is no longer known. Either way a packet numbered `n` must
    /// not be processed (again).
    #[must_use]
    pub fn contains_or_forgotten(&self, n: u64) -> bool {
        let forgotten = self.ranges.len() == MAX_RANGES
            && self
                .ranges
                .last()
                .is_some_and(|&(smallest, _)| n < smallest);
        forgotten
            || self
                .ranges
                .iter()
                .any(|&(smallest, largest)| (smallest..=largest).contains(&n))
    }

    /// Add `n`. Returns `false` if it was already present.
    pub fn insert(&mut self, n: u64) -> bool {
        // Ranges before `at` reach n or beyond; those from `at` on lie
        // wholly below it.
        let at = self
            .ranges
            .iter()
            .position(|&(_, largest)| largest < n)
            .unwrap_or(self.ranges.len());
        let above = at.checked_sub(1).and_then(|i| self.ranges.get(i)).copied();
        let below = self.ranges.get(at).copied();
        if above.is_some_and(|(smallest, _)| smallest <= n) {
            return false;
        }
        let joins_above = above.is_some_and(|(smallest, _)| n.checked_add(1) == Some(smallest));
        let joins_below = below.is_some_and(|(_, largest)| largest.checked_add(1) == Some(n));
        match (joins_above, joins_below) {
            (true, true) => {
                // n fills the one-packet gap between two ranges.
                let bottom = below.map_or(n, |(smallest, _)| smallest);
                if let Some(range) = self.ranges.get_mut(at - 1) {
                    range.0 = bottom;
                }
                self.ranges.remove(at);
            }
            (true, false) => {
                if let Some(range) = self.ranges.get_mut(at - 1) {
                    range.0 = n;
                }
            }
            (false, true) => {
                if let Some(range) = self.ranges.get_mut(at) {
                    range.1 = n;
                }
            }
            (false, false) => {
                self.ranges.insert(at, (n, n));
                self.ranges.truncate(MAX_RANGES);
            }
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn merges_in_any_order() {
        let mut set = RangeSet::new();
        for n in [5, 3, 4, 10, 0, 1, 12, 11, 2] {
            assert!(set.insert(n), "{n}");
        }
        assert_eq!(set.ranges(), [(10, 12), (0, 5)]);
        assert_eq!(set.largest(), Some(12));
        for n in [0, 3, 5, 10, 12] {
            assert!(!set.insert(n), "{n}");
            assert!(set.contains_or_forgotten(n));
        }
        for n in [6, 9, 13] {
            assert!(!set.contains_or_forgotten(n));
        }
        assert!(set.insert(7));
        assert!(set.insert(8));
        assert_eq!(set.ranges(), [(10, 12), (7, 8), (0, 5)]);
        assert!(set.insert(6));
        assert_eq!(set.ranges(), [(10, 12), (0, 8)]);
        assert!(set.insert(9));
        assert_eq!(set.ranges(), [(0, 12)]);
    }

    #[test]
    fn matches_a_plain_set() {
        // A fixed pseudo-random order, checked against the obvious model.
        let mut set = RangeSet::new();
        let mut model = std::collections::BTreeSet::new();
        let mut x = 12345u64;
        for _ in 0..2000 {
            x = x
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            // Sixty numbers can never need more than thirty ranges.
            let n = (x >> 33) % 60;
            assert_eq!(set.insert(n), model.insert(n), "{n}");
            let mut expected = Vec::new();
            for &m in model.iter().rev() {
                match expected.last_mut() {
                    Some((smallest, _)) if *smallest == m + 1 => *smallest = m,
                    _ => expected.push((m, m)),
                }
            }
            assert_eq!(set.ranges(), expected);
        }
    }

    #[test]
    fn forgets_the_lowest_ranges() {
        let mut set = RangeSet::new();
        for n in 0..100 {
            set.insert(n * 2);
        }
        assert_eq!(set.ranges().len(), MAX_RANGES);
        assert_eq!(set.largest(), Some(198));
        // Numbers below what is remembered count as already seen.
        assert!(set.contains_or_forgotten(0));
        assert!(set.contains_or_forgotten(1));
        assert!(!set.contains_or_forgotten(197));
    }
}
