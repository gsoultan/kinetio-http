//! `google.protobuf.FileDescriptorProto` for each file, encoded by hand,
//! for gRPC server reflection.

use crate::ast::{Enum, File, Label, Message, Nested, Scalar, Service, Type};
use crate::gen::{Kind, Symbols};
use crate::names::upper_camel;
use crate::Error;

fn varint(out: &mut Vec<u8>, mut v: u64) {
    while v >= 0x80 {
        out.push((v as u8) | 0x80);
        v >>= 7;
    }
    out.push(v as u8);
}

fn key(out: &mut Vec<u8>, tag: u64, wire: u64) {
    varint(out, tag << 3 | wire);
}

fn uint(out: &mut Vec<u8>, tag: u64, v: u64) {
    key(out, tag, 0);
    varint(out, v);
}

fn bytes(out: &mut Vec<u8>, tag: u64, v: &[u8]) {
    key(out, tag, 2);
    varint(out, v.len() as u64);
    out.extend_from_slice(v);
}

fn string(out: &mut Vec<u8>, tag: u64, v: &str) {
    bytes(out, tag, v.as_bytes());
}

/// `foo_bar` as JSON names it: `fooBar`.
pub(crate) fn json_name(name: &str) -> String {
    let mut out = String::new();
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

/// A `FileDescriptorSet` holding every file.
pub(crate) fn file_descriptor_set(files: &[File], symbols: &Symbols) -> Result<Vec<u8>, Error> {
    let mut set = Vec::new();
    for file in files {
        let encoded = file_descriptor(file, symbols).map_err(|e| e.context(&file.name))?;
        bytes(&mut set, 1, &encoded);
    }
    Ok(set)
}

fn file_descriptor(file: &File, symbols: &Symbols) -> Result<Vec<u8>, Error> {
    let mut out = Vec::new();
    string(&mut out, 1, &file.name);
    if !file.package.is_empty() {
        string(&mut out, 2, &file.package);
    }
    for dep in &file.imports {
        string(&mut out, 3, dep);
    }
    let scope = if file.package.is_empty() {
        String::new()
    } else {
        format!(".{}", file.package)
    };
    for m in &file.messages {
        bytes(&mut out, 4, &message(m, &scope, symbols, file.proto3)?);
    }
    for e in &file.enums {
        bytes(&mut out, 5, &enumeration(e));
    }
    for s in &file.services {
        bytes(&mut out, 6, &service(s, &scope, symbols)?);
    }
    if file.proto3 {
        string(&mut out, 12, "proto3");
    }
    Ok(out)
}

fn type_ref(out: &mut Vec<u8>, scope: &str, symbols: &Symbols, name: &str) -> Result<(), Error> {
    let (full, symbol) = symbols.resolve(scope, name)?;
    uint(out, 5, if symbol.kind == Kind::Enum { 14 } else { 11 });
    string(out, 6, &full);
    Ok(())
}

fn message(m: &Message, scope: &str, symbols: &Symbols, proto3: bool) -> Result<Vec<u8>, Error> {
    let full = format!("{scope}.{}", m.name);
    let mut out = Vec::new();
    string(&mut out, 1, &m.name);
    // proto3 `optional` fields sit in synthetic oneofs, after the real ones.
    let mut synthetic = Vec::new();
    let mut entries = Vec::new();
    for f in &m.fields {
        let mut fd = Vec::new();
        string(&mut fd, 1, &f.name);
        uint(&mut fd, 3, u64::from(f.number));
        let label = match f.label {
            Label::Repeated => 3,
            _ if f.required => 2,
            _ => 1,
        };
        uint(&mut fd, 4, label);
        match &f.ty {
            Type::Scalar(s) => {
                uint(&mut fd, 5, s.descriptor_type());
                if let (Label::Repeated, true, Some(packed)) = (f.label, s.packable(), f.packed) {
                    let mut options = Vec::new();
                    uint(&mut options, 2, u64::from(packed));
                    bytes(&mut fd, 8, &options);
                }
            }
            Type::Named(name) => {
                type_ref(&mut fd, &full, symbols, name).map_err(|e| e.at(f.line))?
            }
            Type::Map(k, v) => {
                let entry = format!("{}Entry", upper_camel(&f.name));
                uint(&mut fd, 5, 11);
                string(&mut fd, 6, &format!("{full}.{entry}"));
                entries.push(map_entry(&entry, *k, v, &full, symbols).map_err(|e| e.at(f.line))?);
            }
        }
        if let Some(index) = f.oneof {
            uint(&mut fd, 9, index as u64);
        } else if proto3 && f.label == Label::Optional {
            uint(&mut fd, 9, (m.oneofs.len() + synthetic.len()) as u64);
            synthetic.push(format!("_{}", f.name));
            uint(&mut fd, 17, 1);
        }
        string(
            &mut fd,
            10,
            f.json_name.as_deref().unwrap_or(&json_name(&f.name)),
        );
        bytes(&mut out, 2, &fd);
    }
    let mut entries = entries.into_iter();
    for nested in &m.nested_order {
        match nested {
            Nested::Message(i) => {
                if let Some(n) = m.messages.get(*i) {
                    bytes(&mut out, 3, &message(n, &full, symbols, proto3)?);
                }
            }
            Nested::MapEntry => {
                if let Some(entry) = entries.next() {
                    bytes(&mut out, 3, &entry);
                }
            }
        }
    }
    for e in &m.enums {
        bytes(&mut out, 4, &enumeration(e));
    }
    for &(start, end) in &m.extensions {
        let mut r = Vec::new();
        uint(&mut r, 1, u64::from(start));
        uint(&mut r, 2, u64::from(end));
        bytes(&mut out, 5, &r);
    }
    for name in m
        .oneofs
        .iter()
        .map(|o| o.name.as_str())
        .chain(synthetic.iter().map(String::as_str))
    {
        let mut o = Vec::new();
        string(&mut o, 1, name);
        bytes(&mut out, 8, &o);
    }
    for &(start, end) in &m.reserved {
        let mut r = Vec::new();
        uint(&mut r, 1, u64::from(start));
        uint(&mut r, 2, u64::from(end));
        bytes(&mut out, 9, &r);
    }
    for name in &m.reserved_names {
        string(&mut out, 10, name);
    }
    Ok(out)
}

fn map_entry(
    name: &str,
    key: Scalar,
    value: &Type,
    scope: &str,
    symbols: &Symbols,
) -> Result<Vec<u8>, Error> {
    let mut out = Vec::new();
    string(&mut out, 1, name);
    let mut k = Vec::new();
    string(&mut k, 1, "key");
    uint(&mut k, 3, 1);
    uint(&mut k, 4, 1);
    uint(&mut k, 5, key.descriptor_type());
    string(&mut k, 10, "key");
    bytes(&mut out, 2, &k);
    let mut v = Vec::new();
    string(&mut v, 1, "value");
    uint(&mut v, 3, 2);
    uint(&mut v, 4, 1);
    match value {
        Type::Scalar(s) => uint(&mut v, 5, s.descriptor_type()),
        Type::Named(n) => type_ref(&mut v, scope, symbols, n)?,
        Type::Map(..) => return Err(Error::new("a map cannot be a map's value")),
    }
    string(&mut v, 10, "value");
    bytes(&mut out, 2, &v);
    let mut options = Vec::new();
    uint(&mut options, 7, 1);
    bytes(&mut out, 7, &options);
    Ok(out)
}

fn enumeration(e: &Enum) -> Vec<u8> {
    let mut out = Vec::new();
    string(&mut out, 1, &e.name);
    for v in &e.values {
        let mut value = Vec::new();
        string(&mut value, 1, &v.name);
        // Negative numbers are ten-byte varints, as int32 fields are.
        uint(&mut value, 2, i64::from(v.number) as u64);
        bytes(&mut out, 2, &value);
    }
    for &(start, end) in &e.reserved {
        let mut r = Vec::new();
        uint(&mut r, 1, i64::from(start) as u64);
        uint(&mut r, 2, i64::from(end) as u64);
        bytes(&mut out, 4, &r);
    }
    for name in &e.reserved_names {
        string(&mut out, 5, name);
    }
    out
}

fn service(s: &Service, scope: &str, symbols: &Symbols) -> Result<Vec<u8>, Error> {
    let mut out = Vec::new();
    string(&mut out, 1, &s.name);
    for m in &s.methods {
        let mut md = Vec::new();
        string(&mut md, 1, &m.name);
        let (input, _) = symbols.resolve(scope, &m.input).map_err(|e| e.at(m.line))?;
        let (output, _) = symbols
            .resolve(scope, &m.output)
            .map_err(|e| e.at(m.line))?;
        string(&mut md, 2, &input);
        string(&mut md, 3, &output);
        if m.client_streaming {
            uint(&mut md, 5, 1);
        }
        if m.server_streaming {
            uint(&mut md, 6, 1);
        }
        bytes(&mut out, 2, &md);
    }
    Ok(out)
}
