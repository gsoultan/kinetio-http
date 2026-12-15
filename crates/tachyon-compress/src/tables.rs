//! The fixed tables of RFC 1951 section 3.2.5.

/// The end-of-block symbol.
pub(crate) const END: usize = 256;
/// Literal/length symbols, including two that never occur.
pub(crate) const LITLEN: usize = 288;
/// Distance symbols.
pub(crate) const DIST: usize = 30;
/// Longest code for a literal/length or distance symbol.
pub(crate) const MAX_BITS: u8 = 15;
/// Shortest and longest match.
pub(crate) const MIN_MATCH: usize = 3;
pub(crate) const MAX_MATCH: usize = 258;
/// How far back a match may reach.
pub(crate) const WINDOW: usize = 32 * 1024;

/// For each length symbol from 257: the shortest length it stands for
/// and how many extra bits select among the rest.
pub(crate) const LENGTHS: [(u16, u8); 29] = [
    (3, 0),
    (4, 0),
    (5, 0),
    (6, 0),
    (7, 0),
    (8, 0),
    (9, 0),
    (10, 0),
    (11, 1),
    (13, 1),
    (15, 1),
    (17, 1),
    (19, 2),
    (23, 2),
    (27, 2),
    (31, 2),
    (35, 3),
    (43, 3),
    (51, 3),
    (59, 3),
    (67, 4),
    (83, 4),
    (99, 4),
    (115, 4),
    (131, 5),
    (163, 5),
    (195, 5),
    (227, 5),
    (258, 0),
];

/// The same for each distance symbol.
pub(crate) const DISTANCES: [(u16, u8); 30] = [
    (1, 0),
    (2, 0),
    (3, 0),
    (4, 0),
    (5, 1),
    (7, 1),
    (9, 2),
    (13, 2),
    (17, 3),
    (25, 3),
    (33, 4),
    (49, 4),
    (65, 5),
    (97, 5),
    (129, 6),
    (193, 6),
    (257, 7),
    (385, 7),
    (513, 8),
    (769, 8),
    (1025, 9),
    (1537, 9),
    (2049, 10),
    (3073, 10),
    (4097, 11),
    (6145, 11),
    (8193, 12),
    (12289, 12),
    (16385, 13),
    (24577, 13),
];

/// The order in which code-length code lengths are sent.
pub(crate) const CODE_LENGTH_ORDER: [u8; 19] = [
    16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
];

/// Code lengths of the fixed literal/length code.
// The indices are constants within the array's bounds.
#[allow(clippy::indexing_slicing)]
pub(crate) const fn fixed_litlen() -> [u8; LITLEN] {
    let mut lens = [8u8; LITLEN];
    let mut i = 144;
    while i < 256 {
        lens[i] = 9;
        i += 1;
    }
    while i < 280 {
        lens[i] = 7;
        i += 1;
    }
    lens
}

/// Code lengths of the fixed distance code.
pub(crate) const FIXED_DIST: [u8; DIST] = [5; DIST];
