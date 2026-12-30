//! Conformance tests for the JSON reader and writer.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::collections::{BTreeMap, HashMap};

use kinetio_http_json::{
    from_str, to_string, Error, ErrorKind, FromJson, Number, Parser, Value, MAX_DEPTH,
};

fn kind<T: FromJson + std::fmt::Debug>(input: &str) -> ErrorKind {
    from_str::<T>(input).unwrap_err().kind()
}

#[test]
fn scalars_round_trip() {
    assert!(from_str::<bool>(" true ").unwrap());
    assert!(!from_str::<bool>("false").unwrap());
    assert_eq!(from_str::<u8>("255").unwrap(), 255);
    assert_eq!(from_str::<i64>("-9223372036854775808").unwrap(), i64::MIN);
    assert_eq!(from_str::<i64>("9223372036854775807").unwrap(), i64::MAX);
    assert_eq!(from_str::<u64>("18446744073709551615").unwrap(), u64::MAX);
    assert_eq!(from_str::<f64>("-1.5e3").unwrap(), -1500.0);
    assert_eq!(from_str::<f64>("1E-2").unwrap(), 0.01);
    assert_eq!(from_str::<f64>("7").unwrap(), 7.0);
    assert_eq!(from_str::<Option<u32>>("null").unwrap(), None);
    assert_eq!(from_str::<Option<u32>>("3").unwrap(), Some(3));
    assert_eq!(to_string(&-12i32), "-12");
    assert_eq!(to_string(&1.5f64), "1.5");
    assert_eq!(to_string(&f64::NAN), "null");
    assert_eq!(to_string(&f64::INFINITY), "null");
    assert_eq!(to_string(&Some("x")), r#""x""#);
    assert_eq!(to_string(&None::<u8>), "null");
    assert_eq!(to_string(&(1u8, "a", true)), r#"[1,"a",true]"#);
}

#[test]
fn numbers_are_strict() {
    for bad in [
        "01", "-", "+1", "1.", ".5", "1e", "1e+", "0x10", "--1", "1.e3", "-01", "Infinity", "NaN",
    ] {
        assert!(from_str::<f64>(bad).is_err(), "{bad}");
        assert!(from_str::<Value>(bad).is_err(), "{bad}");
    }
    assert_eq!(kind::<u8>("256"), ErrorKind::NumberOutOfRange);
    assert_eq!(kind::<u8>("-1"), ErrorKind::NumberOutOfRange);
    assert_eq!(kind::<i8>("-129"), ErrorKind::NumberOutOfRange);
    assert_eq!(
        kind::<u64>("18446744073709551616"),
        ErrorKind::NumberOutOfRange
    );
    assert_eq!(
        kind::<i64>("9223372036854775808"),
        ErrorKind::NumberOutOfRange
    );
    // Integers are never silently rounded from fractions.
    assert_eq!(kind::<u32>("1.0"), ErrorKind::NumberOutOfRange);
    assert_eq!(kind::<u32>("1e2"), ErrorKind::NumberOutOfRange);
    assert_eq!(kind::<f64>("1e999"), ErrorKind::NumberOutOfRange);
    assert_eq!(kind::<u32>("\"1\""), ErrorKind::WrongType("a number"));
}

#[test]
fn strings_and_escapes() {
    assert_eq!(from_str::<String>(r#""plain""#).unwrap(), "plain");
    assert_eq!(
        from_str::<String>(r#""a\"b\\c\/d\b\f\n\r\t""#).unwrap(),
        "a\"b\\c/d\u{8}\u{c}\n\r\t"
    );
    assert_eq!(from_str::<String>(r#""é€""#).unwrap(), "é€");
    assert_eq!(from_str::<String>(r#""😀""#).unwrap(), "😀");
    assert_eq!(from_str::<String>("\"héllo 😀\"").unwrap(), "héllo 😀");

    for bad in [
        r#""\ud83d""#,
        r#""\ude00""#,
        r#""\ud83dA""#,
        r#""\x41""#,
        r#""\u12g4""#,
        r#""\u12""#,
        r#""\"#,
    ] {
        assert!(from_str::<String>(bad).is_err(), "{bad}");
    }
    assert_eq!(kind::<String>("\"a\nb\""), ErrorKind::InvalidString);
    assert_eq!(kind::<String>("\"abc"), ErrorKind::UnexpectedEnd);
    assert_eq!(
        kinetio_http_json::from_slice::<String>(b"\"\xff\"")
            .unwrap_err()
            .kind(),
        ErrorKind::InvalidString
    );

    assert_eq!(
        to_string("a\"b\\c\n\u{1}\u{7f}é"),
        r#""a\"b\\c\n\u0001\u007fé""#
    );
    let nasty = "\u{0}\u{1f}\"\\/\u{2028}😀";
    assert_eq!(from_str::<String>(&to_string(nasty)).unwrap(), nasty);
}

#[test]
fn collections() {
    assert_eq!(from_str::<Vec<u32>>("[]").unwrap(), Vec::<u32>::new());
    assert_eq!(from_str::<Vec<u32>>(" [ 1 , 2,3 ] ").unwrap(), [1, 2, 3]);
    assert_eq!(
        from_str::<Vec<Vec<bool>>>("[[true],[]]").unwrap(),
        [vec![true], vec![]]
    );
    let map: BTreeMap<String, u8> = from_str(r#"{"b":2,"a":1}"#).unwrap();
    assert_eq!(to_string(&map), r#"{"a":1,"b":2}"#);
    let map: HashMap<String, Vec<String>> = from_str(r#"{"k":["v"]}"#).unwrap();
    assert_eq!(map["k"], ["v"]);

    for bad in [
        "[1,]",
        "[,1]",
        "[1 2]",
        "[1",
        "]",
        r#"{"a":1,}"#,
        r#"{,}"#,
        r#"{"a"}"#,
        r#"{"a" 1}"#,
        r#"{a:1}"#,
        r#"{"a":}"#,
        r#"{"a":1"#,
    ] {
        assert!(from_str::<Value>(bad).is_err(), "{bad}");
    }
}

#[test]
fn documents_must_be_exactly_one_value() {
    assert_eq!(kind::<Value>(""), ErrorKind::UnexpectedEnd);
    assert_eq!(kind::<Value>("   "), ErrorKind::UnexpectedEnd);
    assert_eq!(kind::<Value>("1 2"), ErrorKind::TrailingData);
    assert_eq!(kind::<Value>("{} x"), ErrorKind::TrailingData);
    assert_eq!(kind::<Value>("nul"), ErrorKind::UnexpectedByte(b'n'));
    assert_eq!(kind::<bool>("tru"), ErrorKind::WrongType("a boolean"));
    assert!(from_str::<Value>("// c\n1").is_err());
    assert!(from_str::<Value>("\u{feff}1").is_err());
}

#[test]
fn value_tree() {
    let text =
        r#"{"name":"ada","tags":["x",null,true],"n":-3,"big":18446744073709551615,"f":0.5,"o":{}}"#;
    let value: Value = from_str(text).unwrap();
    assert_eq!(value.get("name").and_then(Value::as_str), Some("ada"));
    assert_eq!(
        value
            .get("tags")
            .and_then(Value::as_array)
            .map(<[Value]>::len),
        Some(3)
    );
    assert_eq!(
        value.get("n").and_then(Value::as_number),
        Some(Number::Int(-3))
    );
    assert_eq!(
        value.get("big").and_then(Value::as_number),
        Some(Number::UInt(u64::MAX))
    );
    assert_eq!(
        value.get("f").and_then(Value::as_number),
        Some(Number::Float(0.5))
    );
    assert!(value.get("missing").is_none());
    assert_eq!(to_string(&value), text);
    // Integers too large for 64 bits fall back to floats.
    let huge: Value = from_str("123456789012345678901234567890").unwrap();
    assert!(matches!(huge, Value::Number(Number::Float(_))));
}

#[test]
fn nesting_is_bounded() {
    let ok = format!("{}{}", "[".repeat(MAX_DEPTH), "]".repeat(MAX_DEPTH));
    assert!(from_str::<Value>(&ok).is_ok());
    let deep = format!("{}{}", "[".repeat(MAX_DEPTH + 1), "]".repeat(MAX_DEPTH + 1));
    assert_eq!(kind::<Value>(&deep), ErrorKind::TooDeep);
    // A hostile document cannot overflow the stack, typed or skipped.
    let hostile = "[".repeat(1_000_000);
    assert_eq!(kind::<Value>(&hostile), ErrorKind::TooDeep);
    assert_eq!(kind::<Vec<Value>>(&hostile), ErrorKind::TooDeep);
    let objects = r#"{"a":"#.repeat(100_000);
    assert_eq!(kind::<Value>(&objects), ErrorKind::TooDeep);

    // Writing a deep tree built in code does not recurse either.
    let mut tree = Value::Null;
    for _ in 0..50_000 {
        tree = Value::Array(vec![tree]);
    }
    assert_eq!(to_string(&tree).len(), 100_004);
    // Tear the tree down iteratively: Value's own drop is recursive.
    while let Value::Array(mut items) = tree {
        tree = items.pop().unwrap_or(Value::Null);
    }
}

#[test]
fn every_truncation_of_a_document_is_an_error() {
    let text = r#"{"a":[1,2.5e1,"x\né",true,false,null,{"b":{}}],"c":"d"}"#;
    assert!(from_str::<Value>(text).is_ok());
    for cut in 0..text.len() {
        if text.is_char_boundary(cut) {
            assert!(from_str::<Value>(&text[..cut]).is_err(), "cut at {cut}");
        }
    }
}

/// `T` takes `takes` bytes of lists, maps and boxes to read from `input`,
/// and not one less.
fn takes<T: FromJson + std::fmt::Debug>(input: &str, takes: usize) {
    let read = |memory| T::from_json(&mut Parser::new(input.as_bytes()).with_memory(memory));
    read(takes).unwrap();
    if let Some(less) = takes.checked_sub(1) {
        assert_eq!(read(less).unwrap_err().kind(), ErrorKind::Memory, "{input}");
    }
}

#[test]
fn the_memory_of_lists_is_counted() {
    let (text, value) = (size_of::<String>(), size_of::<Value>());
    takes::<Vec<String>>(r#"["a",""]"#, 2 * text);
    takes::<Vec<Vec<String>>>(r#"[["a"],[""]]"#, 2 * (size_of::<Vec<String>>() + text));
    takes::<BTreeMap<String, String>>(r#"{"a":"","b":""}"#, 4 * text);
    takes::<HashMap<String, String>>(r#"{"a":"","b":""}"#, 4 * text);
    takes::<Box<Vec<String>>>("[]", size_of::<Vec<String>>());
    takes::<Value>("[null,[1]]", 3 * value);
    takes::<Value>(r#"{"a":{"b":null}}"#, 2 * size_of::<(String, Value)>());
    // Numbers are bounded by the text itself.
    takes::<Vec<f64>>("[0,1,2]", 0);
}

/// A few bytes of text make a whole struct, but only so many of them, while
/// lists of small things may be as long as the text.
#[test]
fn a_short_document_cannot_ask_for_all_the_memory() {
    #[derive(Debug)]
    struct Wide {
        _fields: [u64; 128],
    }
    impl FromJson for Wide {
        fn from_json(parser: &mut Parser<'_>) -> Result<Wide, Error> {
            parser.parse_null().map(|_| Wide { _fields: [0; 128] })
        }
    }
    let list = |item: &str, n: usize| format!("[{}]", vec![item; n].join(","));
    let fit = ((16 << 20) + 64) / (size_of::<Wide>() - 5 * 64);
    assert_eq!(
        from_str::<Vec<Wide>>(&list("null", fit)).unwrap().len(),
        fit
    );
    assert_eq!(kind::<Vec<Wide>>(&list("null", fit + 1)), ErrorKind::Memory);
    let names = list(r#""""#, 1_000_000);
    assert_eq!(from_str::<Vec<String>>(&names).unwrap().len(), 1_000_000);
}
