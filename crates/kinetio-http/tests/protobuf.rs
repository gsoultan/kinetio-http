//! The protobuf derives, through the public API.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    missing_docs
)]

use std::collections::{BTreeMap, HashMap};

use kinetio_http::protobuf::{json, DecodeError, Enumeration, Message, Oneof, Reader};

#[derive(Default, Debug, PartialEq, Clone, Copy, Enumeration)]
enum Kind {
    #[default]
    Unknown = 0,
    Small = 1,
    Large = 2,
    Negative = -1,
}

#[derive(Debug, PartialEq, Oneof)]
enum Contact {
    #[proto(10)]
    Email(String),
    #[proto(11)]
    Phone(u64),
    #[proto(12, sint)]
    Offset(i32),
    #[proto(13)]
    Nested(Point),
}

#[derive(Default, Debug, PartialEq, Clone, Message)]
struct Point {
    #[proto(1, sint)]
    x: i32,
    #[proto(2, sint)]
    y: i32,
}

#[derive(Default, Debug, PartialEq, Message)]
pub struct Everything {
    #[proto(1)]
    pub int32: i32,
    #[proto(2)]
    int64: i64,
    #[proto(3)]
    uint32: u32,
    #[proto(4)]
    uint64: u64,
    #[proto(5, sint)]
    sint64: i64,
    #[proto(6, fixed)]
    fixed32: u32,
    #[proto(7, fixed)]
    sfixed64: i64,
    #[proto(8)]
    flag: bool,
    #[proto(9)]
    float: f32,
    #[proto(14)]
    double: f64,
    #[proto(15)]
    name: String,
    #[proto(16)]
    data: Vec<u8>,
    #[proto(17)]
    kind: Kind,
    #[proto(18)]
    point: Option<Point>,
    #[proto(19)]
    maybe: Option<i32>,
    #[proto(20)]
    numbers: Vec<i32>,
    #[proto(21)]
    names: Vec<String>,
    #[proto(22)]
    points: Vec<Point>,
    #[proto(23)]
    kinds: Vec<Kind>,
    #[proto(24)]
    blobs: Vec<Vec<u8>>,
    #[proto(25)]
    labels: BTreeMap<String, String>,
    #[proto(26, fixed)]
    counts: HashMap<u32, u64>,
    #[proto(27)]
    by_id: std::collections::BTreeMap<i32, Point>,
    #[proto(oneof)]
    contact: Option<Contact>,
    #[proto(28)]
    child: Option<Box<Everything>>,
    #[proto(536870911)]
    last: Option<bool>,
}

fn sample() -> Everything {
    Everything {
        int32: -7,
        int64: i64::MIN,
        uint32: u32::MAX,
        uint64: u64::MAX,
        sint64: -123_456_789_012,
        fixed32: 0xdead_beef,
        sfixed64: -1,
        flag: true,
        float: 1.5,
        double: -2.25,
        name: "tachyon".into(),
        data: vec![0, 1, 2, 255],
        kind: Kind::Large,
        point: Some(Point { x: -3, y: 4 }),
        maybe: Some(0),
        numbers: vec![1, -1, 300],
        names: vec!["a".into(), String::new(), "c".into()],
        points: vec![Point { x: 1, y: 2 }, Point::default()],
        kinds: vec![Kind::Small, Kind::Negative, Kind::Unknown],
        blobs: vec![vec![1], vec![]],
        labels: BTreeMap::from([("k".to_owned(), "v".to_owned())]),
        counts: HashMap::from([(1, 2), (3, 4)]),
        by_id: BTreeMap::from([(-5, Point { x: 9, y: 9 })]),
        contact: Some(Contact::Nested(Point { x: 1, y: -1 })),
        child: Some(Box::new(Everything {
            name: "child".into(),
            contact: Some(Contact::Email("a@b.c".into())),
            ..Everything::default()
        })),
        last: Some(false),
    }
}

#[test]
fn everything_round_trips() {
    let message = sample();
    let bytes = message.encode_to_vec();
    let back = Everything::decode(&bytes).unwrap();
    assert_eq!(back, message);
    // Every prefix of a valid message either fails cleanly or decodes;
    // nothing panics.
    for cut in 0..bytes.len() {
        let _ = Everything::decode(&bytes[..cut]);
    }
    // Nor does any single corrupted byte.
    for at in 0..bytes.len() {
        let mut bad = bytes.clone();
        bad[at] ^= 0xff;
        let _ = Everything::decode(&bad);
    }
}

#[test]
fn defaults_take_no_bytes() {
    assert!(Everything::default().encode_to_vec().is_empty());
    assert_eq!(Everything::decode(&[]).unwrap(), Everything::default());
}

#[test]
fn known_encodings() {
    // From the protobuf encoding guide: field 1 = 150, field 2 = "testing",
    // and a message holding the first as its field 3.
    #[derive(Default, Debug, PartialEq, Message)]
    struct Test1 {
        #[proto(1)]
        a: i32,
    }
    #[derive(Default, Debug, PartialEq, Message)]
    struct Test2 {
        #[proto(2)]
        b: String,
    }
    #[derive(Default, Debug, PartialEq, Message)]
    struct Test3 {
        #[proto(3)]
        c: Option<Test1>,
    }
    #[derive(Default, Debug, PartialEq, Message)]
    struct Test4 {
        #[proto(4)]
        d: Vec<i32>,
    }
    assert_eq!(Test1 { a: 150 }.encode_to_vec(), [0x08, 0x96, 0x01]);
    assert_eq!(
        Test2 {
            b: "testing".into()
        }
        .encode_to_vec(),
        [0x12, 0x07, 0x74, 0x65, 0x73, 0x74, 0x69, 0x6e, 0x67]
    );
    let nested = Test3 {
        c: Some(Test1 { a: 150 }),
    };
    assert_eq!(nested.encode_to_vec(), [0x1a, 0x03, 0x08, 0x96, 0x01]);
    assert_eq!(
        Test3::decode(&[0x1a, 0x03, 0x08, 0x96, 0x01]).unwrap(),
        nested
    );
    let packed = Test4 {
        d: vec![3, 270, 86942],
    };
    assert_eq!(
        packed.encode_to_vec(),
        [0x22, 0x06, 0x03, 0x8e, 0x02, 0x9e, 0xa7, 0x05]
    );

    let point = Point { x: -1, y: 1 };
    assert_eq!(point.encode_to_vec(), [0x08, 0x01, 0x10, 0x02]);
    assert_eq!(Kind::Large.number(), 2);
    assert_eq!(Kind::from_number(-1), Some(Kind::Negative));
    assert_eq!(Kind::from_number(7), None);
}

#[test]
fn decoding_rules() {
    // Unknown fields of every wire type are skipped.
    let bytes = [
        0x08, 0x02, // x = 1
        0x98, 0x06, 0x01, // field 99 varint
        0x9a, 0x06, 0x02, b'h', b'i', // field 99 bytes
        0x9d, 0x06, 1, 2, 3, 4, // field 99 fixed32
        0x10, 0x04, // y = 2
    ];
    assert_eq!(Point::decode(&bytes).unwrap(), Point { x: 1, y: 2 });
    // For a scalar the last value wins.
    assert_eq!(Point::decode(&[0x08, 0x02, 0x08, 0x06]).unwrap().x, 3);
    // A repeated message field merges into the one already there.
    #[derive(Default, Debug, PartialEq, Message)]
    struct Holder {
        #[proto(1)]
        point: Option<Point>,
        #[proto(2)]
        kind: Kind,
        #[proto(oneof)]
        contact: Option<Contact>,
    }
    let merged = Holder::decode(&[0x0a, 0x02, 0x08, 0x02, 0x0a, 0x02, 0x10, 0x04]).unwrap();
    assert_eq!(merged.point, Some(Point { x: 1, y: 2 }));
    // An enum number this build does not know becomes the default.
    assert_eq!(Holder::decode(&[0x10, 0x63]).unwrap().kind, Kind::Unknown);
    // The last member of a oneof on the wire wins.
    let both = Holder::decode(&[0x52, 0x01, b'x', 0x58, 0x05]).unwrap();
    assert_eq!(both.contact, Some(Contact::Phone(5)));
    // A set oneof member is written even when it holds a default.
    let zero = Holder {
        contact: Some(Contact::Phone(0)),
        ..Holder::default()
    };
    assert_eq!(zero.encode_to_vec(), [0x58, 0x00]);

    assert_eq!(Point::decode(&[0x08]), Err(DecodeError::Truncated));
    assert_eq!(Point::decode(&[0x0a, 0x00]), Err(DecodeError::WireType));
    assert_eq!(Point::decode(&[0x00]), Err(DecodeError::Key));
    assert_eq!(
        Everything::decode(&[0x7a, 0x02, 0xc3, 0x28]),
        Err(DecodeError::Utf8)
    );
}

/// Every way a message can hold others, and what else goes into a list.
#[derive(Default, Debug, PartialEq, Message)]
struct Lists {
    #[proto(1)]
    all: Vec<Everything>,
    #[proto(2)]
    lists: Vec<Lists>,
    #[proto(3)]
    by_name: BTreeMap<String, Lists>,
    #[proto(4)]
    child: Option<Box<Lists>>,
    #[proto(5)]
    names: Vec<String>,
    #[proto(6)]
    numbers: Vec<f64>,
    #[proto(7)]
    kinds: Vec<Kind>,
}

/// What the lists, maps and boxes of a message take is counted to the
/// byte, however they hold each other, in both formats.
#[test]
fn the_memory_of_lists_is_counted() {
    let (all, lists, name) = (
        size_of::<Everything>(),
        size_of::<Lists>(),
        size_of::<String>(),
    );
    let cases: [(&[u8], &str, usize); 7] = [
        (&[0x0a, 0, 0x0a, 0], r#"{"all":[{},{}]}"#, 2 * all),
        (&[0x2a, 0, 0x2a, 0], r#"{"names":["",""]}"#, 2 * name),
        (
            // Two lists of one element each.
            &[0x12, 2, 0x0a, 0, 0x12, 2, 0x0a, 0],
            r#"{"lists":[{"all":[{}]},{"all":[{}]}]}"#,
            2 * (lists + all),
        ),
        (
            // A list in the value of a map.
            &[0x1a, 7, 0x0a, 1, b'k', 0x12, 2, 0x0a, 0],
            r#"{"byName":{"k":{"all":[{}]}}}"#,
            size_of::<(String, Lists)>() + all,
        ),
        (
            // A box in a box, and a list after it.
            &[0x22, 2, 0x22, 0, 0x0a, 0],
            r#"{"child":{"child":{}},"all":[{}]}"#,
            2 * lists + all,
        ),
        (
            // Numbers are free, packed or not.
            &[
                0x32, 8, 0, 0, 0, 0, 0, 0, 0, 0, 0x31, 0, 0, 0, 0, 0, 0, 0, 0,
            ],
            r#"{"numbers":[0,0]}"#,
            0,
        ),
        (&[0x3a, 2, 1, 2, 0x38, 1], r#"{"kinds":["SMALL",2,1]}"#, 0),
    ];
    for (bytes, text, takes) in cases {
        let read = |memory| {
            let mut message = Lists::default();
            message
                .merge(&mut Reader::new(bytes).with_memory(memory))
                .map(|()| message)
        };
        let read_json = |memory| {
            let mut message = Lists::default();
            message
                .merge_json(&mut json::Parser::new(text.as_bytes()).with_memory(memory))
                .map(|()| message)
                .map_err(|error| error.kind())
        };
        let message = Lists::decode(bytes).unwrap();
        assert_eq!(read(takes).as_ref(), Ok(&message), "{text}");
        assert_eq!(read_json(takes).as_ref(), Ok(&message), "{text}");
        if let Some(less) = takes.checked_sub(1) {
            assert_eq!(read(less), Err(DecodeError::Memory), "{text}");
            assert_eq!(read_json(less), Err(json::ErrorKind::Memory), "{text}");
        }
    }
}

/// Two bytes of a message make a whole struct, but only so many of them,
/// while lists of small things may be as long as the message.
#[test]
fn a_short_message_cannot_ask_for_all_the_memory() {
    let all = size_of::<Everything>();
    let empty = |n: usize| [0x0a, 0].repeat(n);
    let fit = (16 << 20) / (all - 2 * 64);
    assert_eq!(Lists::decode(&empty(fit)).unwrap().all.len(), fit);
    assert_eq!(Lists::decode(&empty(fit + 1)), Err(DecodeError::Memory));

    // Three bytes for each element, and nine around them.
    let json = |n: usize| format!(r#"{{"all":[{}]}}"#, vec!["{}"; n].join(","));
    let fit = ((16 << 20) + 9 * 64) / (all - 3 * 64);
    let read = |n: usize| Lists::decode_json(json(n).as_bytes());
    assert_eq!(read(fit).unwrap().all.len(), fit);
    assert_eq!(read(fit + 1).unwrap_err().kind(), json::ErrorKind::Memory);

    let names = [0x2a, 0].repeat(1_000_000);
    assert_eq!(Lists::decode(&names).unwrap().names.len(), 1_000_000);
}
