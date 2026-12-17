//! `#[derive(Message)]`, `#[derive(Enumeration)]` and `#[derive(Oneof)]`
//! for `kinetio_http::protobuf`.

use proc_macro::{Delimiter, TokenStream, TokenTree};
use std::fmt::Write;

use crate::{is_punct, visibility, Tokens};

const P: &str = "::kinetio_http::protobuf";

/// What a `#[proto(...)]` attribute says.
#[derive(Default)]
struct Attr {
    tag: Option<u32>,
    mode: Option<&'static str>,
    key_mode: Option<&'static str>,
    oneof: bool,
}

impl Attr {
    fn mode(&self) -> String {
        format!("{P}::{}", self.mode.unwrap_or("Plain"))
    }

    fn key_mode(&self) -> String {
        format!("{P}::{}", self.key_mode.unwrap_or("Plain"))
    }
}

/// Skip attributes, collecting what `#[proto(...)]` ones say.
fn attributes(tokens: &mut Tokens) -> Result<Attr, String> {
    let mut attr = Attr::default();
    while is_punct(tokens.peek(), '#') {
        tokens.next();
        let Some(TokenTree::Group(group)) = tokens.next() else {
            return Err("malformed attribute".into());
        };
        let mut inner = group.stream().into_iter();
        if !matches!(inner.next(), Some(TokenTree::Ident(i)) if i.to_string() == "proto") {
            continue;
        }
        let Some(TokenTree::Group(args)) = inner.next() else {
            return Err("expected #[proto(...)]".into());
        };
        for token in args.stream() {
            match token {
                TokenTree::Punct(p) if p.as_char() == ',' => {}
                TokenTree::Literal(literal) => {
                    let tag = literal.to_string().parse::<u32>().ok();
                    match tag {
                        Some(tag @ 1..=536_870_911) => attr.tag = Some(tag),
                        _ => return Err(format!("`{literal}` is not a valid field number")),
                    }
                }
                TokenTree::Ident(ident) => match ident.to_string().as_str() {
                    "sint" => attr.mode = Some("Sint"),
                    "fixed" => attr.mode = Some("Fixed"),
                    "key_sint" => attr.key_mode = Some("Sint"),
                    "key_fixed" => attr.key_mode = Some("Fixed"),
                    "oneof" => attr.oneof = true,
                    other => {
                        return Err(format!(
                            "unknown #[proto] option `{other}`: expected a field number, \
                             `sint`, `fixed`, `key_sint`, `key_fixed` or `oneof`"
                        ))
                    }
                },
                other => return Err(format!("unexpected `{other}` in #[proto(...)]")),
            }
        }
    }
    Ok(attr)
}

/// The item's keyword, name and body.
fn item(input: TokenStream, wanted: &str) -> Result<(String, TokenStream), String> {
    let mut tokens = input.into_iter().peekable();
    attributes(&mut tokens)?;
    visibility(&mut tokens);
    match tokens.next() {
        Some(TokenTree::Ident(kind)) if kind.to_string() == wanted => {}
        _ => return Err(format!("this derive only works on a {wanted}")),
    }
    let Some(TokenTree::Ident(name)) = tokens.next() else {
        return Err("expected a type name".into());
    };
    match tokens.next() {
        Some(TokenTree::Group(g)) if g.delimiter() == Delimiter::Brace => {
            Ok((name.to_string(), g.stream()))
        }
        Some(TokenTree::Punct(p)) if p.as_char() == '<' => {
            Err(format!("`{name}`: generic types are not supported"))
        }
        _ => Err(format!("`{name}`: expected a body in braces")),
    }
}

/// Read a type up to the next comma outside angle brackets.
fn read_type(tokens: &mut Tokens) -> Vec<TokenTree> {
    let mut ty = Vec::new();
    let mut depth = 0i32;
    while let Some(token) = tokens.peek() {
        if let TokenTree::Punct(p) = token {
            match p.as_char() {
                ',' if depth == 0 => break,
                '<' => depth += 1,
                '>' => depth -= 1,
                _ => {}
            }
        }
        ty.extend(tokens.next());
    }
    ty
}

/// How a field's Rust type maps onto protobuf.
enum Kind {
    Single,
    Optional,
    Repeated,
    Map,
}

/// The shape of a type, from its outermost name: `Option<T>`, `Vec<T>`
/// (except `Vec<u8>`, which is `bytes`) or a map.
fn kind(ty: &[TokenTree]) -> Kind {
    let open = ty.iter().position(|t| is_punct(Some(t), '<'));
    let outer = ty
        .get(..open.unwrap_or(ty.len()))
        .unwrap_or(&[])
        .iter()
        .rev()
        .find_map(|t| match t {
            TokenTree::Ident(i) => Some(i.to_string()),
            _ => None,
        })
        .unwrap_or_default();
    let inner: String = open
        .and_then(|open| ty.get(open + 1..ty.len().saturating_sub(1)))
        .unwrap_or(&[])
        .iter()
        .map(ToString::to_string)
        .collect();
    match outer.as_str() {
        "Option" => Kind::Optional,
        "Vec" if inner != "u8" => Kind::Repeated,
        "HashMap" | "BTreeMap" => Kind::Map,
        _ => Kind::Single,
    }
}

pub(crate) fn message(input: TokenStream) -> Result<String, String> {
    let (name, body) = item(input, "struct")?;
    let mut tokens = body.into_iter().peekable();
    let mut encode = String::new();
    let mut arms = String::new();
    let mut oneofs = String::new();
    let mut seen: Vec<u32> = Vec::new();
    while tokens.peek().is_some() {
        let attr = attributes(&mut tokens)?;
        visibility(&mut tokens);
        let Some(TokenTree::Ident(field)) = tokens.next() else {
            return Err(format!(
                "`{name}`: only structs with named fields are supported"
            ));
        };
        if !is_punct(tokens.next().as_ref(), ':') {
            return Err(format!(
                "`{name}`: only structs with named fields are supported"
            ));
        }
        let ty = read_type(&mut tokens);
        tokens.next();
        let mode = attr.mode();
        let key_mode = attr.key_mode();
        if attr.oneof {
            let _ = writeln!(
                encode,
                "if let ::core::option::Option::Some(v) = &self.{field} \
                 {{ {P}::Oneof::encode(v, out); }}"
            );
            let _ = writeln!(
                oneofs,
                "if {P}::Oneof::merge(&mut self.{field}, tag, wire, reader)? \
                 {{ return ::core::result::Result::Ok(()); }}"
            );
            continue;
        }
        let Some(tag) = attr.tag else {
            return Err(format!(
                "`{name}.{field}`: every field needs its number, as in #[proto(1)]"
            ));
        };
        if seen.contains(&tag) {
            return Err(format!("`{name}`: field number {tag} is used twice"));
        }
        seen.push(tag);
        let _ = match kind(&ty) {
            Kind::Single => {
                let _ = writeln!(
                    encode,
                    "{P}::field::encode_single::<{mode}, _>({tag}u32, &self.{field}, out);"
                );
                writeln!(
                    arms,
                    "{tag}u32 => {P}::field::merge_single::<{mode}, _>\
                     (&mut self.{field}, wire, reader),"
                )
            }
            Kind::Optional => {
                let _ = writeln!(
                    encode,
                    "{P}::field::encode_optional::<{mode}, _>({tag}u32, &self.{field}, out);"
                );
                writeln!(
                    arms,
                    "{tag}u32 => {P}::field::merge_optional::<{mode}, _>\
                     (&mut self.{field}, wire, reader),"
                )
            }
            Kind::Repeated => {
                let _ = writeln!(
                    encode,
                    "{P}::field::encode_repeated::<{mode}, _>({tag}u32, &self.{field}, out);"
                );
                writeln!(
                    arms,
                    "{tag}u32 => {P}::field::merge_repeated::<{mode}, _>\
                     (&mut self.{field}, wire, reader),"
                )
            }
            Kind::Map => {
                let _ = writeln!(
                    encode,
                    "{P}::field::encode_map::<{key_mode}, {mode}, _, _>\
                     ({tag}u32, self.{field}.iter(), out);"
                );
                writeln!(
                    arms,
                    "{tag}u32 => {{ let (k, v) = {P}::field::merge_map_entry::\
                     <{key_mode}, {mode}, _, _>(wire, reader)?; \
                     self.{field}.insert(k, v); ::core::result::Result::Ok(()) }}"
                )
            }
        };
    }
    Ok(format!(
        "impl {P}::Message for {name} {{
            fn encode(&self, out: &mut ::std::vec::Vec<u8>) {{
                let _ = &out;
                {encode}
            }}
            fn merge_field(
                &mut self,
                tag: u32,
                wire: {P}::WireType,
                reader: &mut {P}::Reader<'_>,
            ) -> ::core::result::Result<(), {P}::DecodeError> {{
                match tag {{
                    {arms}
                    _ => {{
                        {oneofs}
                        reader.skip(wire)
                    }}
                }}
            }}
        }}"
    ))
}

pub(crate) fn enumeration(input: TokenStream) -> Result<String, String> {
    let (name, body) = item(input, "enum")?;
    let mut tokens = body.into_iter().peekable();
    let mut to_number = String::new();
    let mut from_number = String::new();
    while tokens.peek().is_some() {
        attributes(&mut tokens)?;
        let Some(TokenTree::Ident(variant)) = tokens.next() else {
            return Err(format!("`{name}`: expected a variant"));
        };
        if !is_punct(tokens.next().as_ref(), '=') {
            return Err(format!(
                "`{name}::{variant}`: every variant needs its number, as in `{variant} = 0`"
            ));
        }
        let mut number = String::new();
        for token in tokens.by_ref() {
            if is_punct(Some(&token), ',') {
                break;
            }
            number.push_str(&token.to_string());
        }
        if number.parse::<i32>().is_err() {
            return Err(format!("`{name}::{variant}`: `{number}` is not an i32"));
        }
        let _ = writeln!(to_number, "{name}::{variant} => {number},");
        let _ = writeln!(
            from_number,
            "{number} => ::core::option::Option::Some({name}::{variant}),"
        );
    }
    Ok(format!(
        "impl {name} {{
            /// The number this value has on the wire.
            #[must_use]
            pub fn number(&self) -> i32 {{
                match self {{ {to_number} }}
            }}
            /// The value with this wire number, if there is one.
            #[must_use]
            pub fn from_number(number: i32) -> ::core::option::Option<{name}> {{
                match number {{ {from_number} _ => ::core::option::Option::None }}
            }}
        }}
        impl {P}::Codec<{name}> for {P}::Plain {{
            const WIRE: {P}::WireType = {P}::WireType::Varint;
            const PACKED: bool = true;
            fn put(value: &{name}, out: &mut ::std::vec::Vec<u8>) {{
                <{P}::Plain as {P}::Codec<i32>>::put(&value.number(), out);
            }}
            fn get(
                wire: {P}::WireType,
                reader: &mut {P}::Reader<'_>,
            ) -> ::core::result::Result<{name}, {P}::DecodeError> {{
                let number = <{P}::Plain as {P}::Codec<i32>>::get(wire, reader)?;
                ::core::result::Result::Ok(
                    {name}::from_number(number).unwrap_or_default(),
                )
            }}
            fn is_default(value: &{name}) -> bool {{
                value.number() == 0
            }}
        }}"
    ))
}

pub(crate) fn oneof(input: TokenStream) -> Result<String, String> {
    let (name, body) = item(input, "enum")?;
    let mut tokens = body.into_iter().peekable();
    let mut encode = String::new();
    let mut merge = String::new();
    while tokens.peek().is_some() {
        let attr = attributes(&mut tokens)?;
        let Some(TokenTree::Ident(variant)) = tokens.next() else {
            return Err(format!("`{name}`: expected a variant"));
        };
        let single = matches!(
            tokens.next(),
            Some(TokenTree::Group(g)) if g.delimiter() == Delimiter::Parenthesis
        );
        if !single {
            return Err(format!(
                "`{name}::{variant}`: a oneof variant holds exactly one value, \
                 as in `{variant}(String)`"
            ));
        }
        let Some(tag) = attr.tag else {
            return Err(format!(
                "`{name}::{variant}`: every variant needs its field number, as in #[proto(1)]"
            ));
        };
        if is_punct(tokens.peek(), ',') {
            tokens.next();
        }
        let mode = attr.mode();
        let _ = writeln!(
            encode,
            "{name}::{variant}(v) => {P}::field::encode_always::<{mode}, _>({tag}u32, v, out),"
        );
        let _ = writeln!(
            merge,
            "{tag}u32 => {{ *slot = ::core::option::Option::Some({name}::{variant}(\
             {P}::field::get::<{mode}, _>(wire, reader)?)); \
             ::core::result::Result::Ok(true) }}"
        );
    }
    Ok(format!(
        "impl {P}::Oneof for {name} {{
            fn encode(&self, out: &mut ::std::vec::Vec<u8>) {{
                match self {{ {encode} }}
            }}
            fn merge(
                slot: &mut ::core::option::Option<Self>,
                tag: u32,
                wire: {P}::WireType,
                reader: &mut {P}::Reader<'_>,
            ) -> ::core::result::Result<bool, {P}::DecodeError> {{
                match tag {{
                    {merge}
                    _ => ::core::result::Result::Ok(false),
                }}
            }}
        }}"
    ))
}
