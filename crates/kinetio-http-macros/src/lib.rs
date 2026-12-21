//! Derive macros for kinetio-http.
//!
//! Written against `proc_macro` alone (no `syn`, no `quote`): the input is
//! walked token by token and the output is generated as source text.
//!
//! The generated code names items as `::kinetio_http::json::...` and
//! `::kinetio_http::protobuf::...`, so these
//! derives are meant to be used through the `kinetio-http` crate, which
//! re-exports them.

#![forbid(unsafe_code)]

use proc_macro::{Delimiter, TokenStream, TokenTree};
use std::fmt::Write;
use std::iter::Peekable;

mod proto;

pub(crate) type Tokens = Peekable<proc_macro::token_stream::IntoIter>;

/// A struct field or enum variant: its Rust identifier and its JSON name.
struct Member {
    ident: String,
    key: String,
}

enum Shape {
    Struct(Vec<Member>),
    Enum(Vec<Member>),
}

struct Input {
    name: String,
    shape: Shape,
}

/// Derive `kinetio_http::json::ToJson`.
///
/// Supported: structs with named fields (written as a JSON object) and
/// enums whose variants carry no data (written as a string). Use
/// `#[json(rename = "name")]` on a field or variant to change its JSON name.
#[proc_macro_derive(ToJson, attributes(json))]
pub fn derive_to_json(input: TokenStream) -> TokenStream {
    expand(input, to_json)
}

/// Derive `kinetio_http::json::FromJson`.
///
/// Supported shapes are the same as for `ToJson`. Unknown object members
/// are skipped, a repeated member is an error, and a missing member is an
/// error unless its type is `Option<T>`.
#[proc_macro_derive(FromJson, attributes(json))]
pub fn derive_from_json(input: TokenStream) -> TokenStream {
    expand(input, from_json)
}

fn expand(input: TokenStream, generate: fn(&Input) -> String) -> TokenStream {
    emit(parse(input).map(|input| generate(&input)))
}

/// Turn generated source, or an error message, into tokens.
fn emit(source: Result<String, String>) -> TokenStream {
    let source = match source {
        Ok(source) => source,
        Err(message) => format!("::core::compile_error!({message:?});"),
    };
    source.parse().unwrap_or_else(|_| {
        "::core::compile_error!(\"kinetio-http derive generated invalid code\");"
            .parse()
            .unwrap_or_default()
    })
}

/// Derive `kinetio_http::protobuf::Message` for a struct with named fields.
///
/// Every field carries its number: `#[proto(1)]`. The Rust type picks the
/// protobuf type: `i32`/`i64`/`u32`/`u64`/`bool`/`f32`/`f64`/`String`,
/// `Vec<u8>` for `bytes`, another message, or an `Enumeration`. Add `sint`
/// or `fixed` for those encodings: `#[proto(2, sint)]`, and `key_sint` or
/// `key_fixed` for map keys. `Option<T>` is an
/// optional field, `Vec<T>` a repeated one, `HashMap`/`BTreeMap` a map, and
/// `#[proto(oneof)]` on an `Option<E>` field embeds a `Oneof` enum. The
/// struct must also implement `Default`.
///
/// The derive also gives the message protobuf's canonical JSON mapping.
/// A field's JSON name is the lowerCamelCase of its Rust name unless
/// `#[proto(1, json = "name")]` says otherwise, and `name = "..."` gives
/// the `.proto` name, also accepted on input. `#[proto(wkt = "...")]` on
/// the struct picks the JSON form of a well-known type: `timestamp`,
/// `duration`, `field_mask`, `wrapper`, `struct`, `list`, `value`, `any`
/// or `empty`. `#[proto(name = "pkg.Msg")]` on the struct gives its full
/// `.proto` name (`Message::TYPE_NAME`), which `Any` needs to show it in
/// JSON. kinetio-http-build writes these options itself.
#[proc_macro_derive(Message, attributes(proto))]
pub fn derive_message(input: TokenStream) -> TokenStream {
    emit(proto::message(input))
}

/// Derive the protobuf encoding of an enum whose variants all have
/// explicit numbers (`Unknown = 0`). The enum must implement `Default`;
/// numbers this enum does not know decode as the default.
///
/// In JSON a value is its name: `#[proto(name = "COLOR_RED")]`, or the
/// variant's name in SHOUTING_SNAKE_CASE. `#[proto(wkt = "null")]` makes
/// it `google.protobuf.NullValue`, written as `null`.
#[proc_macro_derive(Enumeration, attributes(proto))]
pub fn derive_enumeration(input: TokenStream) -> TokenStream {
    emit(proto::enumeration(input))
}

/// Derive `kinetio_http::protobuf::Oneof` for an enum whose variants each hold
/// one value and carry a field number: `#[proto(3)] Name(String)`.
#[proc_macro_derive(Oneof, attributes(proto))]
pub fn derive_oneof(input: TokenStream) -> TokenStream {
    emit(proto::oneof(input))
}

pub(crate) fn is_punct(token: Option<&TokenTree>, ch: char) -> bool {
    matches!(token, Some(TokenTree::Punct(p)) if p.as_char() == ch)
}

/// Skip `#[...]` attributes, returning a `#[json(rename = "...")]` if seen.
fn attributes(tokens: &mut Tokens) -> Result<Option<String>, String> {
    let mut rename = None;
    while is_punct(tokens.peek(), '#') {
        tokens.next();
        let Some(TokenTree::Group(group)) = tokens.next() else {
            return Err("malformed attribute".into());
        };
        let mut inner = group.stream().into_iter();
        if !matches!(inner.next(), Some(TokenTree::Ident(i)) if i.to_string() == "json") {
            continue;
        }
        let Some(TokenTree::Group(args)) = inner.next() else {
            return Err("expected #[json(rename = \"...\")]".into());
        };
        let mut args = args.stream().into_iter();
        let (
            Some(TokenTree::Ident(option)),
            Some(TokenTree::Punct(eq)),
            Some(TokenTree::Literal(value)),
            None,
        ) = (args.next(), args.next(), args.next(), args.next())
        else {
            return Err("expected #[json(rename = \"...\")]".into());
        };
        let value = value.to_string();
        let name = value
            .strip_prefix('"')
            .and_then(|v| v.strip_suffix('"'))
            .filter(|v| !v.contains('\\'));
        match (option.to_string().as_str(), eq.as_char(), name) {
            ("rename", '=', Some(name)) => rename = Some(name.to_owned()),
            _ => return Err("expected #[json(rename = \"...\")] with a plain string".into()),
        }
    }
    Ok(rename)
}

/// Skip `pub`, `pub(crate)` and similar.
pub(crate) fn visibility(tokens: &mut Tokens) {
    if matches!(tokens.peek(), Some(TokenTree::Ident(i)) if i.to_string() == "pub") {
        tokens.next();
        if matches!(tokens.peek(), Some(TokenTree::Group(g)) if g.delimiter() == Delimiter::Parenthesis)
        {
            tokens.next();
        }
    }
}

fn member(ident: String, rename: Option<String>) -> Member {
    let key = rename.unwrap_or_else(|| ident.strip_prefix("r#").unwrap_or(&ident).to_owned());
    Member { ident, key }
}

fn parse(input: TokenStream) -> Result<Input, String> {
    let mut tokens = input.into_iter().peekable();
    attributes(&mut tokens)?;
    visibility(&mut tokens);
    let kind = match tokens.next() {
        Some(TokenTree::Ident(i)) => i.to_string(),
        _ => return Err("expected a struct or enum".into()),
    };
    let Some(TokenTree::Ident(name)) = tokens.next() else {
        return Err("expected a type name".into());
    };
    let name = name.to_string();
    let body = match tokens.next() {
        Some(TokenTree::Group(g)) if g.delimiter() == Delimiter::Brace => g.stream(),
        Some(TokenTree::Punct(p)) if p.as_char() == '<' => {
            return Err(format!(
                "`{name}`: generic types are not supported by this derive"
            ))
        }
        _ => {
            return Err(format!(
                "`{name}`: only structs with named fields and enums are supported"
            ))
        }
    };
    let mut body = body.into_iter().peekable();
    let shape = match kind.as_str() {
        "struct" => Shape::Struct(fields(&mut body)?),
        "enum" => Shape::Enum(variants(&mut body)?),
        _ => return Err("expected a struct or enum".into()),
    };
    Ok(Input { name, shape })
}

fn fields(tokens: &mut Tokens) -> Result<Vec<Member>, String> {
    let mut out = Vec::new();
    loop {
        let rename = attributes(tokens)?;
        visibility(tokens);
        let ident = match tokens.next() {
            None => return Ok(out),
            Some(TokenTree::Ident(i)) => i.to_string(),
            Some(other) => return Err(format!("unexpected token `{other}` in struct")),
        };
        if !is_punct(tokens.next().as_ref(), ':') {
            return Err(format!("expected `:` after field `{ident}`"));
        }
        // Skip the type: everything up to a comma outside angle brackets.
        // (Commas inside parentheses or brackets are already hidden in
        // token groups.)
        let mut depth = 0usize;
        let mut after_dash = false;
        for token in tokens.by_ref() {
            let TokenTree::Punct(p) = &token else {
                after_dash = false;
                continue;
            };
            match p.as_char() {
                '<' => depth += 1,
                // The `>` of `->` in a function type closes nothing.
                '>' if !after_dash => depth = depth.saturating_sub(1),
                ',' if depth == 0 => break,
                _ => {}
            }
            after_dash = p.as_char() == '-';
        }
        out.push(member(ident, rename));
    }
}

fn variants(tokens: &mut Tokens) -> Result<Vec<Member>, String> {
    let mut out = Vec::new();
    loop {
        let rename = attributes(tokens)?;
        let ident = match tokens.next() {
            None => break,
            Some(TokenTree::Ident(i)) => i.to_string(),
            Some(other) => return Err(format!("unexpected token `{other}` in enum")),
        };
        match tokens.next() {
            None => {
                out.push(member(ident, rename));
                break;
            }
            Some(TokenTree::Punct(p)) if p.as_char() == ',' => {}
            Some(TokenTree::Punct(p)) if p.as_char() == '=' => {
                // An explicit discriminant: skip to the next comma.
                for token in tokens.by_ref() {
                    if is_punct(Some(&token), ',') {
                        break;
                    }
                }
            }
            Some(_) => {
                return Err(format!(
                    "variant `{ident}` carries data; only unit variants are supported"
                ))
            }
        }
        out.push(member(ident, rename));
    }
    if out.is_empty() {
        return Err("an enum needs at least one variant".into());
    }
    Ok(out)
}

fn to_json(input: &Input) -> String {
    let name = &input.name;
    let mut body = String::new();
    match &input.shape {
        Shape::Struct(fields) => {
            body.push_str("let mut object = ::kinetio_http::json::ObjectWriter::new(out);");
            for f in fields {
                let _ = write!(body, "object.field({:?}, &self.{});", f.key, f.ident);
            }
            body.push_str("object.end();");
        }
        Shape::Enum(variants) => {
            body.push_str("let name = match self {");
            for v in variants {
                let _ = write!(body, "{name}::{} => {:?},", v.ident, v.key);
            }
            body.push_str("}; ::kinetio_http::json::write_str(out, name);");
        }
    }
    format!(
        "#[automatically_derived] impl ::kinetio_http::json::ToJson for {name} {{ \
            fn write_json(&self, out: &mut ::std::vec::Vec<u8>) {{ {body} }} \
        }}"
    )
}

fn from_json(input: &Input) -> String {
    const SOME: &str = "::core::option::Option::Some";
    const NONE: &str = "::core::option::Option::None";
    const ERR: &str = "::core::result::Result::Err";
    const OK: &str = "::core::result::Result::Ok";
    let name = &input.name;
    let mut body = String::new();
    match &input.shape {
        Shape::Struct(fields) => {
            for i in 0..fields.len() {
                let _ = write!(body, "let mut __f{i} = {NONE};");
            }
            let _ = write!(
                body,
                "let mut __object = parser.object()?; \
                 while let {SOME}(__key) = __object.next_key(parser)? {{ match &*__key {{"
            );
            for (i, f) in fields.iter().enumerate() {
                let _ = write!(
                    body,
                    "{key:?} => {{ \
                        if __f{i}.is_some() {{ \
                            return {ERR}(parser.error(::kinetio_http::json::ErrorKind::DuplicateField({key:?}))); \
                        }} \
                        __f{i} = {SOME}(::kinetio_http::json::FromJson::from_json(parser)?); \
                    }}",
                    key = f.key
                );
            }
            let _ = write!(body, "_ => parser.skip_value()?, }} }} {OK}({name} {{");
            for (i, f) in fields.iter().enumerate() {
                let _ = write!(
                    body,
                    "{}: match __f{i} {{ {SOME}(v) => v, {NONE} => ::kinetio_http::json::missing_field({:?})?, }},",
                    f.ident, f.key
                );
            }
            body.push_str("})");
        }
        Shape::Enum(variants) => {
            body.push_str("let __name = parser.parse_str()?; match &*__name {");
            for v in variants {
                let _ = write!(body, "{:?} => {OK}({name}::{}),", v.key, v.ident);
            }
            let _ = write!(
                body,
                "_ => {ERR}(parser.error(::kinetio_http::json::ErrorKind::UnknownVariant)), }}"
            );
        }
    }
    format!(
        "#[automatically_derived] impl ::kinetio_http::json::FromJson for {name} {{ \
            fn from_json(parser: &mut ::kinetio_http::json::Parser<'_>) \
                -> ::core::result::Result<Self, ::kinetio_http::json::Error> {{ {body} }} \
        }}"
    )
}
