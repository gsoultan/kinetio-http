//! A parser for proto2 and proto3 files.
//!
//! It reads everything code generation and reflection need: messages,
//! enums, services, nesting, oneofs, maps and labels. Options other than
//! `packed` and `json_name` are read and ignored; `extend` blocks and
//! extension ranges are skipped. Groups are refused.

use crate::ast::{
    Enum, EnumValue, Field, File, Label, Message, Method, Nested, Oneof, Scalar, Service, Type,
};
use crate::lex::{lex, Tok, Token};
use crate::Error;

/// Number ranges and names, as `reserved` lists them.
type Ranges<T> = (Vec<(T, T)>, Vec<String>);

struct Parser<'a> {
    file: &'a str,
    tokens: Vec<Token>,
    pos: usize,
    proto3: bool,
}

/// Parse the source of the file imported as `name`.
pub(crate) fn parse(name: &str, source: &str) -> Result<File, Error> {
    let mut p = Parser {
        file: name,
        tokens: lex(name, source)?,
        pos: 0,
        proto3: false,
    };
    let mut file = File {
        name: name.to_owned(),
        ..File::default()
    };
    if p.peek_ident("syntax") || p.peek_ident("edition") {
        let edition = p.peek_ident("edition");
        p.next();
        p.expect('=')?;
        let syntax = p.string()?;
        p.expect(';')?;
        if edition {
            return Err(p.error("protobuf editions are not supported; use proto2 or proto3"));
        }
        match syntax.as_str() {
            "proto3" => p.proto3 = true,
            "proto2" => {}
            other => return Err(p.error(&format!("unknown syntax \"{other}\""))),
        }
    }
    file.proto3 = p.proto3;
    while p.pos < p.tokens.len() {
        if p.eat(';') {
            continue;
        }
        let word = p.ident()?;
        match word.as_str() {
            "package" => {
                file.package = p.ident()?;
                p.expect(';')?;
            }
            "import" => {
                if p.peek_ident("public") || p.peek_ident("weak") {
                    p.next();
                }
                let path = p.string()?;
                p.expect(';')?;
                file.imports.push(path);
            }
            "option" => p.skip_option()?,
            "message" => {
                let doc = p.doc_before();
                file.messages.push(p.message(doc)?);
            }
            "enum" => {
                let doc = p.doc_before();
                file.enums.push(p.enumeration(doc)?);
            }
            "service" => {
                let doc = p.doc_before();
                file.services.push(p.service(doc)?);
            }
            "extend" => {
                p.ident()?;
                p.skip_block()?;
            }
            other => return Err(p.error(&format!("unexpected `{other}`"))),
        }
    }
    Ok(file)
}

impl Parser<'_> {
    fn error(&self, msg: &str) -> Error {
        let line = self
            .tokens
            .get(self.pos.min(self.tokens.len().saturating_sub(1)))
            .map_or(0, |t| t.line);
        Error::new(format!("{}:{line}: {msg}", self.file))
    }

    fn peek(&self) -> Option<&Tok> {
        self.tokens.get(self.pos).map(|t| &t.tok)
    }

    fn peek_ident(&self, word: &str) -> bool {
        matches!(self.peek(), Some(Tok::Ident(w)) if w == word)
    }

    fn next(&mut self) -> Option<Tok> {
        let tok = self.tokens.get(self.pos).map(|t| t.tok.clone());
        self.pos += 1;
        tok
    }

    /// The line of the token just consumed.
    fn line_before(&self) -> usize {
        self.tokens
            .get(self.pos.wrapping_sub(1))
            .map_or(0, |t| t.line)
    }

    /// The comment above the token just consumed.
    fn doc_before(&self) -> Option<String> {
        self.tokens
            .get(self.pos.wrapping_sub(1))
            .and_then(|t| t.doc.clone())
    }

    fn eat(&mut self, c: char) -> bool {
        if self.peek() == Some(&Tok::Punct(c)) {
            self.pos += 1;
            true
        } else {
            false
        }
    }

    fn expect(&mut self, c: char) -> Result<(), Error> {
        if self.eat(c) {
            Ok(())
        } else {
            Err(self.error(&format!("expected `{c}`")))
        }
    }

    fn ident(&mut self) -> Result<String, Error> {
        match self.next() {
            Some(Tok::Ident(word)) => Ok(word),
            _ => {
                self.pos = self.pos.saturating_sub(1);
                Err(self.error("expected a name"))
            }
        }
    }

    fn string(&mut self) -> Result<String, Error> {
        let mut out = Vec::new();
        let mut any = false;
        // Adjacent string literals are concatenated.
        while let Some(Tok::Str(s)) = self.peek() {
            out.extend_from_slice(s);
            self.pos += 1;
            any = true;
        }
        if !any {
            return Err(self.error("expected a string"));
        }
        String::from_utf8(out).map_err(|_| self.error("string is not UTF-8"))
    }

    fn int(&mut self) -> Result<i64, Error> {
        let negative = self.eat('-');
        match self.next() {
            Some(Tok::Int(v)) => {
                let v = i64::try_from(v).map_err(|_| self.error("number out of range"))?;
                Ok(if negative { -v } else { v })
            }
            _ => Err(self.error("expected a number")),
        }
    }

    fn field_number(&mut self) -> Result<u32, Error> {
        let n = self.int()?;
        u32::try_from(n)
            .ok()
            .filter(|n| (1..=536_870_911).contains(n))
            .ok_or_else(|| self.error("field numbers run from 1 to 536870911"))
    }

    /// Skip a constant: a literal, a name, or an aggregate `{ ... }`.
    fn skip_constant(&mut self) -> Result<(), Error> {
        if self.peek() == Some(&Tok::Punct('{')) {
            return self.skip_block();
        }
        self.eat('-');
        self.eat('+');
        if matches!(self.peek(), Some(Tok::Str(_))) {
            self.string()?;
            return Ok(());
        }
        match self.next() {
            Some(Tok::Int(_) | Tok::Float(_) | Tok::Ident(_)) => Ok(()),
            _ => Err(self.error("expected a constant")),
        }
    }

    /// Skip a balanced `{ ... }`.
    fn skip_block(&mut self) -> Result<(), Error> {
        self.expect('{')?;
        let mut depth = 1;
        while depth > 0 {
            match self.next() {
                Some(Tok::Punct('{')) => depth += 1,
                Some(Tok::Punct('}')) => depth -= 1,
                None => return Err(self.error("unbalanced braces")),
                _ => {}
            }
        }
        Ok(())
    }

    /// The option name: `foo`, `(foo.bar)`, `(foo).bar`.
    fn option_name(&mut self) -> Result<String, Error> {
        let mut name = String::new();
        loop {
            if self.eat('(') {
                name.push('(');
                name.push_str(&self.ident()?);
                self.expect(')')?;
                name.push(')');
            } else {
                name.push_str(&self.ident()?);
            }
            // `(ext).field` lexes as `)` then the identifier `.field`.
            if let Some(Tok::Ident(w)) = self.peek() {
                if w.starts_with('.') {
                    continue;
                }
            }
            break;
        }
        Ok(name)
    }

    /// After `option`: `name = constant;`.
    fn skip_option(&mut self) -> Result<(), Error> {
        self.option_name()?;
        self.expect('=')?;
        self.skip_constant()?;
        self.expect(';')
    }

    /// `[a = 1, b = 2]` after a field; returns packed and json_name.
    fn field_options(&mut self) -> Result<(Option<bool>, Option<String>), Error> {
        let (mut packed, mut json_name) = (None, None);
        if !self.eat('[') {
            return Ok((packed, json_name));
        }
        loop {
            let name = self.option_name()?;
            self.expect('=')?;
            match name.as_str() {
                "packed" => match self.next() {
                    Some(Tok::Ident(v)) if v == "true" => packed = Some(true),
                    Some(Tok::Ident(v)) if v == "false" => packed = Some(false),
                    _ => return Err(self.error("packed takes true or false")),
                },
                "json_name" => json_name = Some(self.string()?),
                _ => self.skip_constant()?,
            }
            if self.eat(']') {
                break;
            }
            self.expect(',')?;
        }
        Ok((packed, json_name))
    }

    /// After `reserved` or `extensions`: numbers and ranges (`1, 2 to 5,
    /// 9 to max`), or names. Ranges come back inclusive.
    fn ranges(&mut self, max: i64) -> Result<Ranges<i64>, Error> {
        let (mut ranges, mut names) = (Vec::new(), Vec::new());
        loop {
            if matches!(self.peek(), Some(Tok::Str(_))) {
                names.push(self.string()?);
            } else if matches!(self.peek(), Some(Tok::Ident(_))) && !self.peek_ident("max") {
                // Editions spell reserved names as identifiers.
                names.push(self.ident()?);
            } else {
                let start = self.int()?;
                let end = if self.peek_ident("to") {
                    self.next();
                    if self.peek_ident("max") {
                        self.next();
                        max
                    } else {
                        self.int()?
                    }
                } else {
                    start
                };
                ranges.push((start, end));
            }
            if self.eat(';') {
                break;
            }
            if self.peek() == Some(&Tok::Punct('[')) {
                self.field_options()?;
                self.expect(';')?;
                break;
            }
            self.expect(',')?;
        }
        Ok((ranges, names))
    }

    fn field_ranges(&mut self) -> Result<Ranges<u32>, Error> {
        let (ranges, names) = self.ranges(536_870_911)?;
        let mut out = Vec::new();
        for (start, end) in ranges {
            let (Ok(start), Ok(end)) = (u32::try_from(start), u32::try_from(end)) else {
                return Err(self.error("field numbers run from 1 to 536870911"));
            };
            out.push((start, end.saturating_add(1)));
        }
        Ok((out, names))
    }

    fn message(&mut self, doc: Option<String>) -> Result<Message, Error> {
        let mut message = Message {
            name: self.ident()?,
            doc,
            ..Message::default()
        };
        self.expect('{')?;
        while !self.eat('}') {
            self.message_item(&mut message, None)?;
        }
        Ok(message)
    }

    /// One statement inside a message body, or inside a oneof when `oneof`
    /// is its index.
    fn message_item(&mut self, message: &mut Message, oneof: Option<usize>) -> Result<(), Error> {
        if self.eat(';') {
            return Ok(());
        }
        let word = self.ident()?;
        let doc = self.doc_before();
        let line = self.line_before();
        match word.as_str() {
            "message" if oneof.is_none() => {
                let nested = self.message(doc)?;
                message
                    .nested_order
                    .push(Nested::Message(message.messages.len()));
                message.messages.push(nested);
            }
            "enum" if oneof.is_none() => {
                let nested = self.enumeration(doc)?;
                message.enums.push(nested);
            }
            "option" => self.skip_option()?,
            "reserved" if oneof.is_none() => {
                let (ranges, names) = self.field_ranges()?;
                message.reserved.extend(ranges);
                message.reserved_names.extend(names);
            }
            "extensions" if oneof.is_none() => {
                let (ranges, _) = self.field_ranges()?;
                message.extensions.extend(ranges);
            }
            "extend" if oneof.is_none() => {
                self.ident()?;
                self.skip_block()?;
            }
            "oneof" if oneof.is_none() => {
                let name = self.ident()?;
                let index = message.oneofs.len();
                message.oneofs.push(Oneof { name, doc });
                self.expect('{')?;
                while !self.eat('}') {
                    self.message_item(message, Some(index))?;
                }
            }
            "map" if oneof.is_none() => {
                self.expect('<')?;
                let key = self.ident()?;
                let key = Scalar::parse(&key)
                    .filter(|k| !matches!(k, Scalar::Double | Scalar::Float | Scalar::Bytes))
                    .ok_or_else(|| self.error("map keys are integers, bool or string"))?;
                self.expect(',')?;
                let value = self.ident()?;
                self.expect('>')?;
                let value = match Scalar::parse(&value) {
                    Some(s) => Type::Scalar(s),
                    None => Type::Named(value),
                };
                let name = self.ident()?;
                self.expect('=')?;
                let number = self.field_number()?;
                let (_, json_name) = self.field_options()?;
                self.expect(';')?;
                message.nested_order.push(Nested::MapEntry);
                message.fields.push(Field {
                    name,
                    line,
                    doc,
                    label: Label::Repeated,
                    ty: Type::Map(key, Box::new(value)),
                    number,
                    oneof: None,
                    required: false,
                    packed: None,
                    json_name,
                });
            }
            "group" => return Err(self.error("groups are not supported")),
            _ => {
                let (label, ty, required) = match word.as_str() {
                    "repeated" if oneof.is_none() => (Label::Repeated, self.ident()?, false),
                    "optional" if oneof.is_none() => (Label::Optional, self.ident()?, false),
                    "required" if oneof.is_none() => (Label::None, self.ident()?, true),
                    _ => (Label::None, word, false),
                };
                if ty == "group" {
                    return Err(self.error("groups are not supported"));
                }
                // proto2 fields without presence semantics do not exist:
                // every singular field there is optional.
                let label = match (label, oneof, self.proto3) {
                    (Label::None, None, false) if !required => {
                        return Err(self
                            .error("proto2 fields need a label: optional, required or repeated"))
                    }
                    (Label::None, None, false) => Label::Optional,
                    (label, _, _) => label,
                };
                let ty = match Scalar::parse(&ty) {
                    Some(s) => Type::Scalar(s),
                    None => Type::Named(ty),
                };
                let name = self.ident()?;
                self.expect('=')?;
                let number = self.field_number()?;
                let (packed, json_name) = self.field_options()?;
                self.expect(';')?;
                message.fields.push(Field {
                    name,
                    line,
                    doc,
                    label,
                    ty,
                    number,
                    oneof,
                    required,
                    packed,
                    json_name,
                });
            }
        }
        Ok(())
    }

    fn enumeration(&mut self, doc: Option<String>) -> Result<Enum, Error> {
        let mut e = Enum {
            name: self.ident()?,
            doc,
            ..Enum::default()
        };
        self.expect('{')?;
        while !self.eat('}') {
            if self.eat(';') {
                continue;
            }
            let word = self.ident()?;
            let doc = self.doc_before();
            match word.as_str() {
                "option" => self.skip_option()?,
                "reserved" => {
                    let (ranges, names) = self.ranges(i64::from(i32::MAX))?;
                    for (start, end) in ranges {
                        let (Ok(start), Ok(end)) = (i32::try_from(start), i32::try_from(end))
                        else {
                            return Err(self.error("enum values are 32-bit"));
                        };
                        e.reserved.push((start, end));
                    }
                    e.reserved_names.extend(names);
                }
                _ => {
                    self.expect('=')?;
                    let number = i32::try_from(self.int()?)
                        .map_err(|_| self.error("enum values are 32-bit"))?;
                    self.field_options()?;
                    self.expect(';')?;
                    e.values.push(EnumValue {
                        name: word,
                        doc,
                        number,
                    });
                }
            }
        }
        if e.values.is_empty() {
            return Err(self.error(&format!("enum `{}` has no values", e.name)));
        }
        Ok(e)
    }

    fn service(&mut self, doc: Option<String>) -> Result<Service, Error> {
        let mut service = Service {
            name: self.ident()?,
            doc,
            ..Service::default()
        };
        self.expect('{')?;
        while !self.eat('}') {
            if self.eat(';') {
                continue;
            }
            let word = self.ident()?;
            let doc = self.doc_before();
            match word.as_str() {
                "option" => self.skip_option()?,
                "rpc" => {
                    let line = self.line_before();
                    let name = self.ident()?;
                    self.expect('(')?;
                    let client_streaming = self.peek_ident("stream") && {
                        self.next();
                        true
                    };
                    let input = self.ident()?;
                    self.expect(')')?;
                    if self.ident()? != "returns" {
                        return Err(self.error("expected `returns`"));
                    }
                    self.expect('(')?;
                    let server_streaming = self.peek_ident("stream") && {
                        self.next();
                        true
                    };
                    let output = self.ident()?;
                    self.expect(')')?;
                    if self.peek() == Some(&Tok::Punct('{')) {
                        self.skip_block()?;
                    } else {
                        self.expect(';')?;
                    }
                    service.methods.push(Method {
                        name,
                        line,
                        doc,
                        input,
                        output,
                        client_streaming,
                        server_streaming,
                    });
                }
                other => return Err(self.error(&format!("unexpected `{other}` in a service"))),
            }
        }
        Ok(service)
    }
}
