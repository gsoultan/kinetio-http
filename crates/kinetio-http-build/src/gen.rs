//! Rust source for a set of parsed files.

use std::collections::{BTreeMap, HashMap};
use std::fmt::Write;

use crate::ast::{Enum, Field, File, Label, Message, Service, Type};
use crate::names::{ident, literal, shouting, snake, upper_camel};
use crate::Error;

const P: &str = "::kinetio_http::protobuf";
const G: &str = "::kinetio_http::grpc";

/// What a fully qualified protobuf name refers to.
#[derive(Clone, Debug)]
pub(crate) struct Symbol {
    pub(crate) kind: Kind,
    /// The Rust module path it lives in.
    pub(crate) module: Vec<String>,
    /// Its Rust name.
    pub(crate) name: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Kind {
    Message,
    Enum,
}

/// Every message and enum of every file, by full name (`.pkg.Outer.Inner`).
pub(crate) struct Symbols {
    pub(crate) by_name: HashMap<String, Symbol>,
    /// Singular message fields, for finding recursion: message full name
    /// to the full names of the messages it holds inline.
    inline: HashMap<String, Vec<String>>,
}

fn package_module(package: &str) -> Vec<String> {
    package
        .split('.')
        .filter(|p| !p.is_empty())
        .map(ident)
        .collect()
}

impl Symbols {
    pub(crate) fn new(files: &[File]) -> Result<Symbols, Error> {
        let mut symbols = Symbols {
            by_name: HashMap::new(),
            inline: HashMap::new(),
        };
        for file in files {
            let scope = if file.package.is_empty() {
                String::new()
            } else {
                format!(".{}", file.package)
            };
            let module = package_module(&file.package);
            for m in &file.messages {
                symbols.add_message(&file.name, &scope, &module, m)?;
            }
            for e in &file.enums {
                symbols.add(&file.name, &scope, &module, &e.name, Kind::Enum)?;
            }
        }
        for file in files {
            let scope = if file.package.is_empty() {
                String::new()
            } else {
                format!(".{}", file.package)
            };
            for m in &file.messages {
                symbols
                    .collect_inline(&scope, m)
                    .map_err(|e| e.context(&file.name))?;
            }
        }
        Ok(symbols)
    }

    fn add(
        &mut self,
        file: &str,
        scope: &str,
        module: &[String],
        name: &str,
        kind: Kind,
    ) -> Result<(), Error> {
        let full = format!("{scope}.{name}");
        let symbol = Symbol {
            kind,
            module: module.to_vec(),
            name: ident(name),
        };
        if self.by_name.insert(full.clone(), symbol).is_some() {
            return Err(Error::new(format!(
                "{file}: `{}` is defined twice",
                full.trim_start_matches('.')
            )));
        }
        Ok(())
    }

    fn add_message(
        &mut self,
        file: &str,
        scope: &str,
        module: &[String],
        m: &Message,
    ) -> Result<(), Error> {
        self.add(file, scope, module, &m.name, Kind::Message)?;
        let inner_scope = format!("{scope}.{}", m.name);
        let mut inner_module = module.to_vec();
        inner_module.push(ident(&snake(&m.name)));
        for n in &m.messages {
            self.add_message(file, &inner_scope, &inner_module, n)?;
        }
        for e in &m.enums {
            self.add(file, &inner_scope, &inner_module, &e.name, Kind::Enum)?;
        }
        Ok(())
    }

    fn collect_inline(&mut self, scope: &str, m: &Message) -> Result<(), Error> {
        let full = format!("{scope}.{}", m.name);
        let mut held = Vec::new();
        for f in &m.fields {
            if f.label == Label::Repeated {
                continue;
            }
            if let Type::Named(name) = &f.ty {
                let (target, symbol) = self.resolve(&full, name).map_err(|e| e.at(f.line))?;
                if symbol.kind == Kind::Message {
                    held.push(target);
                }
            }
        }
        self.inline.insert(full.clone(), held);
        for n in &m.messages {
            self.collect_inline(&full, n)?;
        }
        Ok(())
    }

    /// Find what `name` refers to from inside `scope`, by protobuf's rules:
    /// innermost scope first, then each enclosing one.
    pub(crate) fn resolve(&self, scope: &str, name: &str) -> Result<(String, Symbol), Error> {
        if name.starts_with('.') {
            return self
                .by_name
                .get(name)
                .map(|s| (name.to_owned(), s.clone()))
                .ok_or_else(|| {
                    Error::new(format!("unknown type `{}`", name.trim_start_matches('.')))
                });
        }
        let mut scope = scope.to_owned();
        loop {
            let candidate = format!("{scope}.{name}");
            if let Some(s) = self.by_name.get(&candidate) {
                return Ok((candidate, s.clone()));
            }
            match scope.rfind('.') {
                Some(dot) => scope.truncate(dot),
                None => break,
            }
            if scope.is_empty() {
                let candidate = format!(".{name}");
                return self
                    .by_name
                    .get(&candidate)
                    .map(|s| (candidate.clone(), s.clone()))
                    .ok_or_else(|| Error::new(format!("unknown type `{name}`")));
            }
        }
        Err(Error::new(format!("unknown type `{name}`")))
    }

    /// Whether `from` holds `to` inline, directly or through other
    /// messages, so that a field of type `to` inside `from` needs a `Box`.
    fn reaches(&self, from: &str, to: &str) -> bool {
        let mut seen = vec![from.to_owned()];
        let mut stack = vec![from.to_owned()];
        while let Some(m) = stack.pop() {
            for next in self.inline.get(&m).into_iter().flatten() {
                if next == to {
                    return true;
                }
                if !seen.contains(next) {
                    seen.push(next.clone());
                    stack.push(next.clone());
                }
            }
        }
        false
    }
}

/// The Rust path from module `from` to `symbol`.
fn path(from: &[String], module: &[String], name: &str) -> String {
    let common = from.iter().zip(module).take_while(|(a, b)| a == b).count();
    let mut out = String::new();
    for _ in common..from.len() {
        out.push_str("super::");
    }
    for part in module.iter().skip(common) {
        out.push_str(part);
        out.push_str("::");
    }
    out.push_str(name);
    out
}

/// Rust modules, built up as items are generated.
#[derive(Default)]
struct Module {
    code: String,
    children: BTreeMap<String, Module>,
    /// At the root: the path of every message, for `register_types`.
    types: Vec<String>,
}

impl Module {
    fn at(&mut self, path: &[String]) -> &mut Module {
        let mut m = self;
        for part in path {
            m = m.children.entry(part.clone()).or_default();
        }
        m
    }

    fn render(&self, out: &mut String, depth: usize) {
        out.push_str(&self.code);
        for (name, child) in &self.children {
            let _ = writeln!(out, "\npub mod {name} {{");
            if depth == 0 {
                out.push_str(ALLOWS);
            }
            child.render(out, depth + 1);
            out.push_str("}\n");
        }
    }
}

const ALLOWS: &str = "#![allow(missing_docs, non_camel_case_types, unused_imports, clippy::all, clippy::pedantic, clippy::nursery)]\n";

/// What to generate for services.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Options {
    pub(crate) server: bool,
    pub(crate) client: bool,
}

/// Generate the code for `files`; `generate` names those to emit (their
/// imports are only resolved against).
pub(crate) fn generate(
    files: &[File],
    generate: &[String],
    options: Options,
) -> Result<String, Error> {
    let symbols = Symbols::new(files)?;
    let mut root = Module::default();
    for file in files.iter().filter(|f| generate.contains(&f.name)) {
        let scope = if file.package.is_empty() {
            String::new()
        } else {
            format!(".{}", file.package)
        };
        let module = package_module(&file.package);
        for m in &file.messages {
            message(&symbols, &mut root, &scope, &module, m, file.proto3)
                .map_err(|e| e.context(&file.name))?;
        }
        for e in &file.enums {
            enumeration(root.at(&module), &scope, e);
        }
        for s in &file.services {
            service(
                &symbols,
                root.at(&module),
                &scope,
                &module,
                &file.package,
                s,
                options,
            )
            .map_err(|e| e.context(&file.name))?;
        }
    }
    let mut out = String::from("// Generated by kinetio-http-build. Do not edit.\n");
    let set = crate::descriptor::file_descriptor_set(files, &symbols)?;
    let mut literal = String::with_capacity(set.len() * 4 + 3);
    literal.push_str("b\"");
    for byte in set {
        let _ = write!(literal, "\\x{byte:02x}");
    }
    literal.push('"');
    let _ = writeln!(
        out,
        "/// Every compiled file as an encoded `google.protobuf.FileDescriptorSet`,\n\
         /// for `kinetio_http::grpc::Reflection`.\npub const FILE_DESCRIPTOR_SET: &[u8] = {literal};"
    );
    out.push_str(
        "/// Make every message compiled here known to `google.protobuf.Any`'s\n\
         /// JSON form, so an `Any` holding one is written as that message.\n\
         /// Call it once, from any thread, before serving or calling.\n\
         pub fn register_types() {\n",
    );
    for ty in &root.types {
        let _ = writeln!(out, "    {P}::json::register::<{ty}>();");
    }
    out.push_str("}\n");
    root.render(&mut out, 0);
    Ok(out)
}

fn doc(out: &mut String, doc: Option<&String>, indent: &str) {
    if let Some(doc) = doc {
        for line in doc.lines() {
            let _ = writeln!(out, "{indent}#[doc = {}]", literal(&format!(" {line}")));
        }
    }
}

/// The Rust type of a field's value (without `Option`/`Vec`), and the
/// `#[proto]` mode it needs.
fn value_type(
    symbols: &Symbols,
    scope: &str,
    from: &[String],
    ty: &Type,
) -> Result<(String, Option<&'static str>, Option<Kind>), Error> {
    match ty {
        Type::Scalar(s) => Ok((s.rust().to_owned(), s.mode(), None)),
        Type::Named(name) => {
            let (_, symbol) = symbols.resolve(scope, name)?;
            Ok((
                path(from, &symbol.module, &symbol.name),
                None,
                Some(symbol.kind),
            ))
        }
        Type::Map(..) => Err(Error::new("a map cannot be a map's value")),
    }
}

fn message(
    symbols: &Symbols,
    root: &mut Module,
    scope: &str,
    module: &[String],
    m: &Message,
    proto3: bool,
) -> Result<(), Error> {
    let full = format!("{scope}.{}", m.name);
    let inner: Vec<String> = module
        .iter()
        .cloned()
        .chain(std::iter::once(ident(&snake(&m.name))))
        .collect();
    let mut out = String::new();
    doc(&mut out, m.doc.as_ref(), "");
    let _ = writeln!(
        out,
        "#[derive(Clone, Debug, PartialEq, Default, {P}::Message)]\n#[proto(name = {}{})]\npub struct {} {{",
        literal(full.trim_start_matches('.')),
        wkt_attr(&full)
            .map(|w| format!(", wkt = {}", literal(w)))
            .unwrap_or_default(),
        ident(&m.name)
    );
    root.types.push(path(&[], module, &ident(&m.name)));
    for f in m.fields.iter().filter(|f| f.oneof.is_none()) {
        field(symbols, &full, module, f, &mut out, proto3).map_err(|e| e.at(f.line))?;
    }
    let mut oneofs = String::new();
    for (index, o) in m.oneofs.iter().enumerate() {
        let enum_name = upper_camel(&o.name);
        doc(&mut out, o.doc.as_ref(), "    ");
        let _ = writeln!(
            out,
            "    #[proto(oneof)]\n    pub {}: ::core::option::Option<{}::{enum_name}>,",
            ident(&snake(&o.name)),
            ident(&snake(&m.name)),
        );
        doc(&mut oneofs, o.doc.as_ref(), "");
        let value_kind = full == ".google.protobuf.Value" && o.name == "kind";
        let _ = writeln!(
            oneofs,
            "#[derive(Clone, Debug, PartialEq, {P}::Oneof)]{}\npub enum {enum_name} {{",
            if value_kind {
                "\n#[proto(wkt = \"value\")]"
            } else {
                ""
            }
        );
        for f in m.fields.iter().filter(|f| f.oneof == Some(index)) {
            let (mut ty, mode, kind) =
                value_type(symbols, &full, &inner, &f.ty).map_err(|e| e.at(f.line))?;
            if kind == Some(Kind::Message) {
                let (target, _) = symbols.resolve(&full, name_of(&f.ty))?;
                if symbols.reaches(&target, &full) || target == full {
                    ty = format!("::std::boxed::Box<{ty}>");
                }
            }
            doc(&mut oneofs, f.doc.as_ref(), "    ");
            let _ = writeln!(
                oneofs,
                "    #[proto({}{}{})]\n    {}({ty}),",
                f.number,
                mode.map(|m| format!(", {m}")).unwrap_or_default(),
                json_attr(f),
                ident(&upper_camel(&f.name)),
            );
        }
        oneofs.push_str("}\n");
    }
    out.push_str("}\n");
    root.at(module).code.push_str(&out);
    if !oneofs.is_empty() {
        root.at(&inner).code.push_str(&oneofs);
    }
    for n in &m.messages {
        message(symbols, root, &full, &inner, n, proto3)?;
    }
    for e in &m.enums {
        enumeration(root.at(&inner), &full, e);
    }
    Ok(())
}

/// The `json` and `name` options of a field's `#[proto]` attribute.
fn json_attr(f: &Field) -> String {
    let json = f
        .json_name
        .clone()
        .unwrap_or_else(|| crate::descriptor::json_name(&f.name));
    format!(", json = {}, name = {}", literal(&json), literal(&f.name))
}

/// The JSON form a well-known message has, by full name.
fn wkt_attr(full: &str) -> Option<&'static str> {
    Some(match full {
        ".google.protobuf.Timestamp" => "timestamp",
        ".google.protobuf.Duration" => "duration",
        ".google.protobuf.FieldMask" => "field_mask",
        ".google.protobuf.Struct" => "struct",
        ".google.protobuf.ListValue" => "list",
        ".google.protobuf.Value" => "value",
        ".google.protobuf.Any" => "any",
        ".google.protobuf.Empty" => "empty",
        ".google.protobuf.DoubleValue"
        | ".google.protobuf.FloatValue"
        | ".google.protobuf.Int64Value"
        | ".google.protobuf.UInt64Value"
        | ".google.protobuf.Int32Value"
        | ".google.protobuf.UInt32Value"
        | ".google.protobuf.BoolValue"
        | ".google.protobuf.StringValue"
        | ".google.protobuf.BytesValue" => "wrapper",
        _ => return None,
    })
}

fn name_of(ty: &Type) -> &str {
    match ty {
        Type::Named(n) => n,
        _ => "",
    }
}

fn field(
    symbols: &Symbols,
    scope: &str,
    module: &[String],
    f: &Field,
    out: &mut String,
    proto3: bool,
) -> Result<(), Error> {
    let name = ident(&snake(&f.name));
    doc(out, f.doc.as_ref(), "    ");
    let (ty, attr) = match &f.ty {
        Type::Map(key, value) => {
            let (v, vmode, _) = value_type(symbols, scope, module, value)?;
            let mut attr = format!("{}", f.number);
            if let Some(m) = vmode {
                let _ = write!(attr, ", {m}");
            }
            match key.mode() {
                Some("sint") => attr.push_str(", key_sint"),
                Some(_) => attr.push_str(", key_fixed"),
                None => {}
            }
            (
                format!("::std::collections::HashMap<{}, {v}>", key.rust()),
                attr,
            )
        }
        ty => {
            let (mut v, mode, kind) = value_type(symbols, scope, module, ty)?;
            let attr = format!(
                "{}{}",
                f.number,
                mode.map(|m| format!(", {m}")).unwrap_or_default()
            );
            let ty = match (f.label, kind) {
                (Label::Repeated, _) => format!("::std::vec::Vec<{v}>"),
                (_, Some(Kind::Message)) => {
                    let (target, _) = symbols.resolve(scope, name_of(ty))?;
                    if target == scope || symbols.reaches(&target, scope) {
                        v = format!("::std::boxed::Box<{v}>");
                    }
                    format!("::core::option::Option<{v}>")
                }
                (Label::Optional, _) => format!("::core::option::Option<{v}>"),
                (Label::None, _) if !proto3 => format!("::core::option::Option<{v}>"),
                (Label::None, _) => v,
            };
            (ty, attr)
        }
    };
    let _ = writeln!(
        out,
        "    #[proto({attr}{})]\n    pub {name}: {ty},",
        json_attr(f)
    );
    Ok(())
}

fn enumeration(module: &mut Module, scope: &str, e: &Enum) {
    let out = &mut module.code;
    doc(out, e.doc.as_ref(), "");
    let _ = writeln!(
        out,
        "#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Default, {P}::Enumeration)]{}\n#[repr(i32)]\npub enum {} {{",
        if format!("{scope}.{}", e.name) == ".google.protobuf.NullValue" {
            "\n#[proto(wkt = \"null\")]"
        } else {
            ""
        },
        ident(&e.name)
    );
    // Strip the enum's name from its values (`PHONE_TYPE_MOBILE` in
    // `PhoneType` is `Mobile`) unless that would make two values clash.
    let prefix = format!("{}_", shouting(&e.name));
    let stripped: Vec<String> = e
        .values
        .iter()
        .map(|v| match v.name.strip_prefix(&prefix) {
            Some(rest) if rest.starts_with(|c: char| c.is_ascii_alphabetic()) => upper_camel(rest),
            _ => upper_camel(&v.name),
        })
        .collect();
    let mut names = stripped.clone();
    names.sort();
    names.dedup();
    let unique = names.len() == stripped.len();
    let mut numbers = Vec::new();
    for (i, v) in e.values.iter().enumerate() {
        // Aliases (`allow_alias`) share a number; Rust needs each once.
        if numbers.contains(&v.number) {
            continue;
        }
        numbers.push(v.number);
        let name = if unique {
            stripped.get(i).cloned().unwrap_or_default()
        } else {
            upper_camel(&v.name)
        };
        doc(out, v.doc.as_ref(), "    ");
        if i == 0 {
            out.push_str("    #[default]\n");
        }
        let _ = writeln!(
            out,
            "    #[proto(name = {})]\n    {} = {},",
            literal(&v.name),
            ident(&name),
            v.number
        );
    }
    out.push_str("}\n");
    let _ = writeln!(
        out,
        "impl {} {{\n    /// The value's name in the `.proto` file.\n    #[must_use]\n    pub fn as_str_name(&self) -> &'static str {{\n        match self {{",
        ident(&e.name)
    );
    let mut seen = Vec::new();
    for (i, v) in e.values.iter().enumerate() {
        if seen.contains(&v.number) {
            continue;
        }
        seen.push(v.number);
        let name = if unique {
            stripped.get(i).cloned().unwrap_or_default()
        } else {
            upper_camel(&v.name)
        };
        let _ = writeln!(
            out,
            "            Self::{} => {},",
            ident(&name),
            literal(&v.name)
        );
    }
    out.push_str("        }\n    }\n}\n");
}

fn service(
    symbols: &Symbols,
    module: &mut Module,
    scope: &str,
    from: &[String],
    package: &str,
    s: &Service,
    options: Options,
) -> Result<(), Error> {
    let full = if package.is_empty() {
        s.name.clone()
    } else {
        format!("{package}.{}", s.name)
    };
    let trait_name = ident(&s.name);
    let mut methods = Vec::new();
    for m in &s.methods {
        let input = symbols.resolve(scope, &m.input).map_err(|e| e.at(m.line))?;
        let output = symbols
            .resolve(scope, &m.output)
            .map_err(|e| e.at(m.line))?;
        if input.1.kind != Kind::Message || output.1.kind != Kind::Message {
            return Err(Error::new(format!(
                "{full}.{}: requests and responses are messages",
                m.name
            )));
        }
        methods.push((
            m,
            path(from, &input.1.module, &input.1.name),
            path(from, &output.1.module, &output.1.name),
        ));
    }
    let out = &mut module.code;
    if options.server {
        doc(out, s.doc.as_ref(), "");
        let _ = writeln!(
            out,
            "///\n/// Serve it by wrapping an implementation in [`{trait_name}Server`].\npub trait {trait_name} {{"
        );
        for (m, input, output) in &methods {
            doc(out, m.doc.as_ref(), "    ");
            let name = ident(&snake(&m.name));
            let sig = match (m.client_streaming, m.server_streaming) {
                (false, false) => format!(
                    "fn {name}(&self, ctx: {G}::Context<'_>, request: {input}) -> impl ::core::future::Future<Output = ::core::result::Result<{output}, {G}::Status>>;"
                ),
                (false, true) => format!(
                    "fn {name}(&self, ctx: {G}::Context<'_>, request: {input}, responses: &mut {G}::Sink<'_, {output}>) -> impl ::core::future::Future<Output = ::core::result::Result<(), {G}::Status>>;"
                ),
                (true, false) => format!(
                    "fn {name}(&self, ctx: {G}::Context<'_>, requests: &mut {G}::Streaming<{input}>) -> impl ::core::future::Future<Output = ::core::result::Result<{output}, {G}::Status>>;"
                ),
                (true, true) => format!(
                    "fn {name}(&self, ctx: {G}::Context<'_>, requests: &mut {G}::Streaming<{input}>, responses: &mut {G}::Sink<'_, {output}>) -> impl ::core::future::Future<Output = ::core::result::Result<(), {G}::Status>>;"
                ),
            };
            let _ = writeln!(out, "    {sig}");
        }
        out.push_str("}\n");
        let _ = writeln!(
            out,
            "/// [`{trait_name}`] as a gRPC service, for `kinetio_http::grpc::Routes::add_service`.\n#[derive(Clone, Debug, Default)]\npub struct {trait_name}Server<T>(pub T);\n\
             impl<T: {trait_name}> {G}::GrpcService for {trait_name}Server<T> {{\n    const NAME: &'static str = {};\n    \
             async fn call(&self, method: &str, call: {G}::Call<'_>) -> ::core::result::Result<(), {G}::Status> {{\n        \
             let ctx = call.context();\n        match method {{",
            literal(&full)
        );
        for (m, input, output) in &methods {
            let name = ident(&snake(&m.name));
            let arm = match (m.client_streaming, m.server_streaming) {
                (false, false) => format!(
                    "call.unary(async |request: {input}| self.0.{name}(ctx, request).await).await"
                ),
                (false, true) => format!(
                    "call.server_streaming(async |request: {input}, responses: &mut {G}::Sink<'_, {output}>| self.0.{name}(ctx, request, responses).await).await"
                ),
                (true, false) => format!(
                    "call.client_streaming(async |requests: &mut {G}::Streaming<{input}>| self.0.{name}(ctx, requests).await).await"
                ),
                (true, true) => format!(
                    "call.bidi(async |requests: &mut {G}::Streaming<{input}>, responses: &mut {G}::Sink<'_, {output}>| self.0.{name}(ctx, requests, responses).await).await"
                ),
            };
            let _ = writeln!(out, "            {} => {arm},", literal(&m.name));
        }
        let _ = writeln!(
            out,
            "            _ => ::core::result::Result::Err({G}::Status::unimplemented(\"unknown method\")),\n        }}\n    }}\n}}"
        );
    }
    if options.client {
        let _ = writeln!(
            out,
            "/// Calls [`{trait_name}`] on a server: `{full}`.\n#[derive(Clone, Debug)]\npub struct {trait_name}Client {{\n    channel: {G}::Channel,\n}}\n\
             impl {trait_name}Client {{\n    /// A client that calls over `channel`.\n    #[must_use]\n    pub fn new(channel: {G}::Channel) -> Self {{\n        Self {{ channel }}\n    }}\n\n    \
             /// The channel calls go over.\n    #[must_use]\n    pub fn channel(&self) -> &{G}::Channel {{\n        &self.channel\n    }}"
        );
        for (m, input, output) in &methods {
            out.push('\n');
            doc(out, m.doc.as_ref(), "    ");
            let name = ident(&snake(&m.name));
            let route = literal(&format!("/{full}/{}", m.name));
            let method = match (m.client_streaming, m.server_streaming) {
                (false, false) => format!(
                    "pub async fn {name}(&self, request: &{input}) -> ::core::result::Result<{output}, {G}::Status> {{\n        self.channel.unary({route}, request).await\n    }}"
                ),
                (false, true) => format!(
                    "///\n    /// Read the responses with `message`.\n    pub async fn {name}(&self, request: &{input}) -> ::core::result::Result<{G}::ClientCall<{input}, {output}>, {G}::Status> {{\n        self.channel.server_streaming({route}, request).await\n    }}"
                ),
                (true, false) => format!(
                    "///\n    /// Send the requests with `send`, then await `response`.\n    pub async fn {name}(&self) -> ::core::result::Result<{G}::ClientCall<{input}, {output}>, {G}::Status> {{\n        self.channel.call({route}).await\n    }}"
                ),
                (true, true) => format!(
                    "///\n    /// Send with `send` and `close_send`; read with `message`.\n    pub async fn {name}(&self) -> ::core::result::Result<{G}::ClientCall<{input}, {output}>, {G}::Status> {{\n        self.channel.call({route}).await\n    }}"
                ),
            };
            let _ = writeln!(out, "    {method}");
        }
        out.push_str("}\n");
    }
    Ok(())
}
