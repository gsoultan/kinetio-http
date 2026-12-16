//! Packet protection, which rustls performs, against a reference built on OpenSSL (see
//! `generate_vectors.py`) and against RFC 9001's worked examples.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use kinetio_http_quic::keys::{Keys, Side};
use kinetio_http_quic::packet::{self, Kind, PacketError};

fn unhex(text: &str) -> Vec<u8> {
    if text == "-" {
        return Vec::new();
    }
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

#[test]
fn matches_the_reference() {
    let mut kinds = [0usize; 3];
    for line in include_str!("vectors.txt").lines() {
        let f: Vec<&str> = line.split(' ').collect();
        let side = if f[0] == "client" {
            Side::Client
        } else {
            Side::Server
        };
        let keys = Keys::initial(&unhex(f[1]), side).unwrap();
        let largest: Option<u64> = f[2].parse().ok();
        let pn: u64 = f[3].parse().unwrap();
        let pn_len: usize = f[4].parse().unwrap();
        let (header, payload, protected) = (unhex(f[5]), unhex(f[6]), unhex(f[7]));
        let (dcid, scid) = (unhex(f[8]), unhex(f[9]));

        // Open what the reference protected, with trailing bytes that
        // belong to another packet in the same datagram.
        let mut datagram = protected.clone();
        let is_long = protected[0] & 0x80 != 0;
        if is_long {
            datagram.extend_from_slice(&[0xee; 30]);
        }
        let parsed = packet::parse(&datagram, dcid.len()).unwrap();
        assert_eq!(parsed.len, protected.len());
        assert_eq!(parsed.pn_offset(), header.len());
        assert_eq!(parsed.dcid, dcid);
        let kind = parsed.kind;
        let (len, pn_offset) = (parsed.len, parsed.pn_offset());
        kinds[match kind {
            Kind::Short => 0,
            Kind::Initial => 1,
            _ => 2,
        }] += 1;
        if is_long {
            assert_eq!(parsed.scid, scid);
        }
        let opened = packet::open(
            &mut datagram[..len],
            pn_offset,
            is_long,
            &keys,
            largest,
            None,
        )
        .unwrap();
        assert_eq!(opened.packet_number, pn, "{line}");
        assert_eq!(&datagram[opened.payload.clone()], payload);
        assert_eq!(&datagram[..pn_offset], header);

        // Any flipped bit is caught.
        for at in [0, pn_offset, protected.len() / 2, protected.len() - 1] {
            let mut forged = protected.clone();
            forged[at] ^= 0x10;
            let shape = packet::parse(&forged, dcid.len()).map(|h| (h.len, h.pn_offset()));
            let outcome = shape.and_then(|(len, pn_offset)| {
                packet::open(&mut forged[..len], pn_offset, is_long, &keys, largest, None)
            });
            assert!(outcome.is_err(), "flip at {at}: {line}");
        }

        // Build the same packet and compare byte for byte, where the
        // reference used the encodings kinetio-http writes: a four-byte packet
        // number, a two-byte length and no token.
        let canonical = pn_len == 4 && header.len() == expected_header_len(kind, &dcid, &scid);
        if canonical {
            let mut out = vec![0xaa, 0xbb];
            let building = match kind {
                Kind::Short => packet::begin_short(&mut out, &dcid, header[0] & 0x04 != 0),
                kind => packet::begin_long(&mut out, kind, &dcid, &scid),
            };
            out.extend_from_slice(&payload);
            packet::finish(&mut out, building, pn, &keys);
            assert_eq!(&out[..2], [0xaa, 0xbb]);
            assert_eq!(&out[2..], protected, "{line}");
        }
    }
    assert!(kinds.iter().all(|&n| n >= 40), "{kinds:?}");
}

fn expected_header_len(kind: Kind, dcid: &[u8], scid: &[u8]) -> usize {
    match kind {
        Kind::Short => 1 + dcid.len(),
        Kind::Initial => 7 + dcid.len() + scid.len() + 1 + 2,
        _ => 7 + dcid.len() + scid.len() + 2,
    }
}

/// RFC 9000, appendix A.3.
#[test]
fn packet_number_decoding() {
    assert_eq!(
        packet::decode_packet_number(Some(0xa82f_30ea), 0x9b32, 16),
        0xa82f_9b32
    );
    assert_eq!(packet::decode_packet_number(None, 0, 8), 0);
    assert_eq!(packet::decode_packet_number(None, 3, 32), 3);
    assert_eq!(packet::decode_packet_number(Some(255), 0, 8), 256);
    assert_eq!(packet::decode_packet_number(Some(256), 255, 8), 255);
}

#[test]
fn rejects_malformed_headers() {
    // Nothing, a lone byte, a short header too short to sample.
    assert_eq!(packet::parse(&[], 8), Err(PacketError::Malformed));
    assert_eq!(packet::parse(&[0x40], 8), Err(PacketError::Malformed));
    assert_eq!(packet::parse(&[0x40; 28], 8), Err(PacketError::Malformed));
    assert!(packet::parse(&[0x40; 29], 8).is_ok());
    // The fixed bit must be set.
    assert_eq!(packet::parse(&[0x00; 40], 8), Err(PacketError::Malformed));

    // Another version, which is not an error to parse the IDs of.
    let mut other = vec![0xc0, 0xfa, 0xce, 0xb0, 0x0c, 2, 1, 2, 3, 4, 5, 6];
    other.extend_from_slice(&[0; 40]);
    assert_eq!(
        packet::parse(&other, 8),
        Err(PacketError::UnsupportedVersion)
    );
    assert_eq!(
        packet::long_header_ids(&other),
        Some((0xface_b00c, &[1, 2][..], &[4, 5, 6][..]))
    );

    // A version 1 Initial whose length runs past the datagram, and one
    // with an oversized connection ID.
    let long = [0xc0, 0, 0, 0, 1, 0, 0, 0, 0x40, 0xff, 1, 2, 3, 4];
    assert_eq!(packet::parse(&long, 8), Err(PacketError::Malformed));
    let mut big_cid = vec![0xc0, 0, 0, 0, 1, 21];
    big_cid.extend_from_slice(&[0; 80]);
    assert_eq!(packet::parse(&big_cid, 8), Err(PacketError::Malformed));

    // Every truncation of a valid Initial header is refused, not read
    // out of bounds.
    let keys = Keys::initial(&[1; 8], Side::Server).unwrap();
    let mut out = Vec::new();
    let building = packet::begin_long(&mut out, Kind::Initial, &[1; 8], &[2; 8]);
    out.extend_from_slice(&[0; 30]);
    packet::finish(&mut out, building, 0, &keys);
    assert!(packet::parse(&out, 8).is_ok());
    for cut in 0..out.len() {
        assert!(packet::parse(&out[..cut], 8).is_err(), "cut at {cut}");
    }
}
