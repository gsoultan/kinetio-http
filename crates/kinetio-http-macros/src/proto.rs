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
    /// `json = "..."`: the field's JSON name.
    json: Option<String>,
    /// `name = "..."`: the field's or enum value's name in the `.proto` file.
    name: Option<String>,
    /// `wkt = "..."`: a well-known type with a JSON form of its own.
    wkt: Option<String>,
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
        let mut args = args.stream().into_iter().peekable();
        while let Some(token) = args.next() {
            if let TokenTree::Ident(key) = &token {
                if is_punct(args.peek(), '=') {
                    args.next();
                    let key = key.to_string();
                    let value = match args.next() {
                        Some(TokenTree::Literal(value)) => string_literal(&value.to_string())
                            .ok_or_else(|| format!("#[proto({key} = ...)] takes a plain string"))?,
                        _ => return Err(format!("#[proto({key} = ...)] takes a plain string")),
                    };
                    match key.as_str() {
                        "json" => attr.json = Some(value),
                        "name" => attr.name = Some(value),
                        "wkt" => attr.wkt = Some(value),
                        other => {
                            return Err(format!(
                                "unknown #[proto] option `{other} = ...`: expected \
                                 `json`, `name` or `wkt`"
                            ))
                        }
                    }
                    continue;
                }
            }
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

/// The text of a string literal without escapes.
fn string_literal(literal: &str) -> Option<String> {
    literal
        .strip_prefix('"')
        .and_then(|v| v.strip_suffix('"'))
        .filter(|v| !v.contains('\\') && !v.contains('"'))
        .map(str::to_owned)
}

/// A Rust identifier without its `r#`.
fn bare(ident: &str) -> &str {
    ident.strip_prefix("r#").unwrap_or(ident)
}

/// The JSON name protoc gives a field: underscores removed and the letter
/// after each one capitalized.
fn json_name(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    let mut upper = false;
    for c in name.chars() {
        if c == '_' {
            upper = true;
        } else if upper {
            out.push(c.to_ascii_uppercase());
            upper = false;
        } else {
            out.push(c);
        }
    }
    out
}

/// `FooBar` as `foo_bar`.
fn snake(name: &str) -> String {
    let mut out = String::with_capacity(name.len() + 4);
    for (i, c) in name.chars().enumerate() {
        if c.is_ascii_uppercase() {
            if i > 0 {
                out.push('_');
            }
            out.push(c.to_ascii_lowercase());
        } else {
            out.push(c);
        }
    }
    out
}

/// A `match` pattern for a JSON member: the JSON name, and the `.proto`
/// name when it differs.
fn key_pattern(json: &str, name: &str) -> String {
    if json == name {
        format!("{json:?}")
    } else {
        format!("{json:?} | {name:?}")
    }
}

const J: &str = "::kinetio_http::protobuf::json";

/// The item's attributes, keyword, name and body.
fn item(input: TokenStream, wanted: &str) -> Result<(Attr, String, TokenStream), String> {
    let mut tokens = input.into_iter().peekable();
    let attr = attributes(&mut tokens)?;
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
            Ok((attr, name.to_string(), g.stream()))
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
    let (item_attr, name, body) = item(input, "struct")?;
    let mut tokens = body.into_iter().peekable();
    let mut encode = String::new();
    let mut arms = String::new();
    let mut oneofs = String::new();
    let mut json_put = String::new();
    let mut json_arms = String::new();
    let mut json_oneofs = String::new();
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
        let field_name = field.to_string();
        let proto_name = attr
            .name
            .clone()
            .unwrap_or_else(|| bare(&field_name).to_owned());
        let json = attr.json.clone().unwrap_or_else(|| json_name(&proto_name));
        let pattern = key_pattern(&json, &proto_name);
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
            let _ = writeln!(
                json_put,
                "if let ::core::option::Option::Some(v) = &self.{field} \
                 {{ {P}::Oneof::encode_json(v, &mut object); }}"
            );
            let _ = writeln!(
                json_oneofs,
                "if {P}::Oneof::merge_json(&mut self.{field}, &key, parser)? {{ continue; }}"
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
                let _ = writeln!(
                    json_put,
                    "{J}::put_single(&mut object, {json:?}, &self.{field});"
                );
                let _ = writeln!(
                    json_arms,
                    "{pattern} => {J}::merge_single(&mut self.{field}, parser)?,"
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
                let _ = writeln!(
                    json_put,
                    "{J}::put_optional(&mut object, {json:?}, &self.{field});"
                );
                let _ = writeln!(
                    json_arms,
                    "{pattern} => {J}::merge_optional(&mut self.{field}, parser)?,"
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
                let _ = writeln!(
                    json_put,
                    "{J}::put_repeated(&mut object, {json:?}, &self.{field});"
                );
                let _ = writeln!(
                    json_arms,
                    "{pattern} => {J}::merge_repeated(&mut self.{field}, parser)?,"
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
                let _ = writeln!(
                    json_put,
                    "{J}::put_map(&mut object, {json:?}, self.{field}.len(), self.{field}.iter());"
                );
                let _ = writeln!(
                    json_arms,
                    "{pattern} => {J}::merge_map(&mut self.{field}, parser)?,"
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
    let ok = "::core::result::Result::Ok(())";
    let (nullable, json_encode, json_merge) = match item_attr.wkt.as_deref() {
        None | Some("empty") => (
            false,
            format!("let mut object = {J}::ObjectOut::new(out);\n{json_put}object.end();"),
            format!(
                "let mut object = parser.object()?;
                while let ::core::option::Option::Some(key) = object.next_key(parser)? {{
                    match &*key {{
                        {json_arms}
                        _ => {{
                            {json_oneofs}
                            parser.skip_value()?;
                        }}
                    }}
                }}
                {ok}"
            ),
        ),
        Some(kind @ ("timestamp" | "duration")) => (
            false,
            format!("{J}::wkt::put_{kind}(out, self.seconds, self.nanos);"),
            format!(
                "let (seconds, nanos) = {J}::wkt::get_{kind}(parser)?;
                self.seconds = seconds;
                self.nanos = nanos;
                {ok}"
            ),
        ),
        Some("field_mask") => (
            false,
            format!("{J}::wkt::put_field_mask(out, &self.paths);"),
            format!("{J}::wkt::get_field_mask(parser, &mut self.paths)"),
        ),
        Some("wrapper") => (
            false,
            format!("{J}::JsonValue::put_json(&self.value, out);"),
            format!("{J}::JsonValue::merge_json_value(&mut self.value, parser)"),
        ),
        Some("struct") => (
            false,
            format!("{J}::put_entries(out, self.fields.iter());"),
            format!("{J}::read_entries(&mut self.fields, parser)"),
        ),
        Some("list") => (
            false,
            format!("{J}::put_array(out, &self.values);"),
            format!("{J}::read_array(&mut self.values, parser)"),
        ),
        Some("value") => (
            true,
            format!(
                "match &self.kind {{
                    ::core::option::Option::Some(kind) => {P}::Oneof::encode_json_value(kind, out),
                    ::core::option::Option::None => out.extend_from_slice(b\"null\"),
                }}"
            ),
            format!(
                "self.kind = ::core::option::Option::Some({P}::Oneof::get_json_value(parser)?);
                {ok}"
            ),
        ),
        // Without a registry of message types, `Any` keeps its bytes:
        // `{"@type": url, "value": base64}`.
        Some("any") => (
            false,
            format!(
                "let mut object = {J}::ObjectOut::new(out);
                {J}::put_always(&mut object, \"@type\", &self.type_url);
                {J}::put_single(&mut object, \"value\", &self.value);
                object.end();"
            ),
            format!(
                "let mut object = parser.object()?;
                while let ::core::option::Option::Some(key) = object.next_key(parser)? {{
                    match &*key {{
                        \"@type\" => {J}::merge_single(&mut self.type_url, parser)?,
                        \"value\" => {J}::merge_single(&mut self.value, parser)?,
                        _ => parser.skip_value()?,
                    }}
                }}
                {ok}"
            ),
        ),
        Some(other) => return Err(format!("`{name}`: unknown well-known type `{other}`")),
    };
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
            const JSON_NULLABLE: bool = {nullable};
            const HAS_JSON: bool = true;
            fn encode_json(&self, out: &mut ::std::vec::Vec<u8>) {{
                {json_encode}
            }}
            #[allow(clippy::match_single_binding)]
            fn merge_json(
                &mut self,
                parser: &mut {J}::Parser<'_>,
            ) -> ::core::result::Result<(), {J}::Error> {{
                {json_merge}
            }}
        }}"
    ))
}

pub(crate) fn enumeration(input: TokenStream) -> Result<String, String> {
    let (item_attr, name, body) = item(input, "enum")?;
    let null = match item_attr.wkt.as_deref() {
        None => false,
        Some("null") => true,
        Some(other) => return Err(format!("`{name}`: unknown well-known type `{other}`")),
    };
    let mut tokens = body.into_iter().peekable();
    let mut to_number = String::new();
    let mut from_number = String::new();
    let mut to_name = String::new();
    let mut from_name = String::new();
    while tokens.peek().is_some() {
        let attr = attributes(&mut tokens)?;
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
        let value_name = attr
            .name
            .unwrap_or_else(|| snake(bare(&variant.to_string())).to_ascii_uppercase());
        let _ = writeln!(to_number, "{name}::{variant} => {number},");
        let _ = writeln!(
            from_number,
            "{number} => ::core::option::Option::Some({name}::{variant}),"
        );
        let _ = writeln!(to_name, "{name}::{variant} => {value_name:?},");
        let _ = writeln!(from_name, "{value_name:?} => {name}::{variant},");
    }
    let (nullable, put) = if null {
        (
            "const NULLABLE: bool = true;",
            "out.extend_from_slice(b\"null\");".to_owned(),
        )
    } else {
        (
            "",
            format!("{J}::write_str(out, match self {{ {to_name} }});"),
        )
    };
    let take_null = if null {
        "if parser.parse_null()? { return ::core::result::Result::Ok(Self::default()); }"
    } else {
        ""
    };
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
        }}
        /// Written as the value's name; read from a name or a number.
        /// Names and numbers this enum does not know read as the default.
        impl {J}::JsonValue for {name} {{
            {nullable}
            fn put_json(&self, out: &mut ::std::vec::Vec<u8>) {{
                {put}
            }}
            fn get_json(
                parser: &mut {J}::Parser<'_>,
            ) -> ::core::result::Result<{name}, {J}::Error> {{
                {take_null}
                if parser.peek()? == b'\"' {{
                    let text = parser.parse_str()?;
                    return ::core::result::Result::Ok(match &*text {{
                        {from_name}
                        _ => {name}::default(),
                    }});
                }}
                let number: i32 = {J}::get(parser)?;
                ::core::result::Result::Ok({name}::from_number(number).unwrap_or_default())
            }}
            fn is_json_default(&self) -> bool {{
                self.number() == 0
            }}
        }}"
    ))
}

pub(crate) fn oneof(input: TokenStream) -> Result<String, String> {
    let (item_attr, name, body) = item(input, "enum")?;
    let value = match item_attr.wkt.as_deref() {
        None => false,
        Some("value") => true,
        Some(other) => return Err(format!("`{name}`: unknown well-known type `{other}`")),
    };
    let mut tokens = body.into_iter().peekable();
    let mut encode = String::new();
    let mut merge = String::new();
    let mut json_put = String::new();
    let mut json_merge = String::new();
    let mut json_value_put = String::new();
    let mut by_tag: Vec<(u32, String)> = Vec::new();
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
        let proto_name = attr
            .name
            .clone()
            .unwrap_or_else(|| snake(bare(&variant.to_string())));
        let json = attr.json.clone().unwrap_or_else(|| json_name(&proto_name));
        let pattern = key_pattern(&json, &proto_name);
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
        let _ = writeln!(
            json_put,
            "{name}::{variant}(v) => {J}::put_always(object, {json:?}, v),"
        );
        let _ = writeln!(
            json_merge,
            "{pattern} => {{
                if let ::core::option::Option::Some(v) = {J}::get_member(parser)? {{
                    *slot = ::core::option::Option::Some({name}::{variant}(v));
                }}
                ::core::result::Result::Ok(true)
            }}"
        );
        let _ = writeln!(
            json_value_put,
            "{name}::{variant}(v) => {J}::JsonValue::put_json(v, out),"
        );
        by_tag.push((tag, variant.to_string()));
    }
    let json_value = if value {
        let variant = |tag: u32| {
            by_tag
                .iter()
                .find(|(t, _)| *t == tag)
                .map(|(_, v)| v.clone())
                .ok_or_else(|| format!("`{name}`: google.protobuf.Value needs field {tag}"))
        };
        let (null, number, string, boolean, object, list) = (
            variant(1)?,
            variant(2)?,
            variant(3)?,
            variant(4)?,
            variant(5)?,
            variant(6)?,
        );
        format!(
            "fn encode_json_value(&self, out: &mut ::std::vec::Vec<u8>) {{
                match self {{ {json_value_put} }}
            }}
            fn get_json_value(
                parser: &mut {J}::Parser<'_>,
            ) -> ::core::result::Result<Self, {J}::Error> {{
                ::core::result::Result::Ok(match parser.peek()? {{
                    b'n' => {name}::{null}({J}::get(parser)?),
                    b'\"' => {name}::{string}({J}::get(parser)?),
                    b't' | b'f' => {name}::{boolean}({J}::get(parser)?),
                    b'{{' => {name}::{object}({J}::get(parser)?),
                    b'[' => {name}::{list}({J}::get(parser)?),
                    _ => {name}::{number}({J}::get(parser)?),
                }})
            }}"
        )
    } else {
        String::new()
    };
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
            fn encode_json(&self, object: &mut {J}::ObjectOut<'_>) {{
                match self {{ {json_put} }}
            }}
            fn merge_json(
                slot: &mut ::core::option::Option<Self>,
                key: &str,
                parser: &mut {J}::Parser<'_>,
            ) -> ::core::result::Result<bool, {J}::Error> {{
                match key {{
                    {json_merge}
                    _ => ::core::result::Result::Ok(false),
                }}
            }}
            {json_value}
        }}"
    ))
}
