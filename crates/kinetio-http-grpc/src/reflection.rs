//! gRPC server reflection (`grpc.reflection.v1.ServerReflection`, and the
//! older `v1alpha` name), so that tools such as grpcurl can call a server
//! without its `.proto` files.

use std::collections::HashMap;
use std::rc::Rc;

use kinetio_http_protobuf::{
    field, put_key, put_len_prefixed, DecodeError, Message, Plain, Reader, WireType,
};

use crate::{Call, GrpcService, Status};

/// The descriptors a reflection service answers from.
#[derive(Debug, Default)]
struct Index {
    /// Each file's name and encoded `FileDescriptorProto`.
    files: Vec<(String, Vec<u8>)>,
    /// Each file's imports, as indexes into `files`.
    deps: Vec<Vec<usize>>,
    /// Fully qualified names (without a leading dot) to the file defining them.
    symbols: HashMap<String, usize>,
    services: Vec<String>,
}

/// Iterate the length-delimited fields of `bytes` with tag `tag`.
fn each(bytes: &[u8], mut f: impl FnMut(u32, &[u8])) -> Result<(), DecodeError> {
    let mut reader = Reader::new(bytes);
    while !reader.is_empty() {
        let (tag, wire) = reader.key()?;
        if wire == WireType::Len {
            f(tag, reader.bytes()?);
        } else {
            reader.skip(wire)?;
        }
    }
    Ok(())
}

fn name_of(bytes: &[u8]) -> Result<String, DecodeError> {
    let mut name = String::new();
    each(bytes, |tag, value| {
        if tag == 1 {
            name = String::from_utf8_lossy(value).into_owned();
        }
    })?;
    Ok(name)
}

fn join(scope: &str, name: &str) -> String {
    if scope.is_empty() {
        name.to_owned()
    } else {
        format!("{scope}.{name}")
    }
}

impl Index {
    fn add_set(&mut self, set: &[u8]) -> Result<(), DecodeError> {
        let mut files = Vec::new();
        each(set, |tag, file| {
            if tag == 1 {
                files.push(file.to_vec());
            }
        })?;
        let mut pending_deps = Vec::new();
        for file in files {
            let index = self.files.len();
            let (mut name, mut package, mut deps) = (String::new(), String::new(), Vec::new());
            each(&file, |tag, value| match tag {
                1 => name = String::from_utf8_lossy(value).into_owned(),
                2 => package = String::from_utf8_lossy(value).into_owned(),
                3 => deps.push(String::from_utf8_lossy(value).into_owned()),
                _ => {}
            })?;
            if self.files.iter().any(|(n, _)| *n == name) {
                continue;
            }
            let mut symbols = Vec::new();
            let mut services = Vec::new();
            let mut nested = Vec::new();
            each(&file, |tag, value| {
                if (4..=6).contains(&tag) {
                    nested.push((tag, value.to_vec()));
                }
            })?;
            for (tag, value) in nested {
                match tag {
                    4 => message_symbols(&package, &value, &mut symbols)?,
                    5 => enum_symbols(&package, &value, &mut symbols)?,
                    _ => {
                        let service = join(&package, &name_of(&value)?);
                        each(&value, |tag, method| {
                            if tag == 2 {
                                if let Ok(m) = name_of(method) {
                                    symbols.push(join(&service, &m));
                                }
                            }
                        })?;
                        symbols.push(service.clone());
                        services.push(service);
                    }
                }
            }
            for symbol in symbols {
                self.symbols.entry(symbol).or_insert(index);
            }
            self.services.extend(services);
            self.files.push((name, file));
            pending_deps.push((index, deps));
        }
        self.deps.resize(self.files.len(), Vec::new());
        for (index, deps) in pending_deps {
            let resolved = deps
                .iter()
                .filter_map(|d| self.files.iter().position(|(n, _)| n == d))
                .collect();
            if let Some(slot) = self.deps.get_mut(index) {
                *slot = resolved;
            }
        }
        Ok(())
    }

    /// `file` and everything it imports, each once.
    fn with_deps(&self, file: usize) -> Vec<Vec<u8>> {
        let mut order = vec![file];
        let mut i = 0;
        while let Some(&f) = order.get(i) {
            for &d in self.deps.get(f).into_iter().flatten() {
                if !order.contains(&d) {
                    order.push(d);
                }
            }
            i += 1;
        }
        order
            .into_iter()
            .filter_map(|f| self.files.get(f).map(|(_, bytes)| bytes.clone()))
            .collect()
    }
}

fn message_symbols(scope: &str, bytes: &[u8], out: &mut Vec<String>) -> Result<(), DecodeError> {
    let full = join(scope, &name_of(bytes)?);
    let mut nested = Vec::new();
    each(bytes, |tag, value| nested.push((tag, value.to_vec())))?;
    for (tag, value) in nested {
        match tag {
            2 | 8 => out.push(join(&full, &name_of(&value)?)),
            3 => message_symbols(&full, &value, out)?,
            4 => enum_symbols(&full, &value, out)?,
            _ => {}
        }
    }
    out.push(full);
    Ok(())
}

fn enum_symbols(scope: &str, bytes: &[u8], out: &mut Vec<String>) -> Result<(), DecodeError> {
    out.push(join(scope, &name_of(bytes)?));
    let mut values = Vec::new();
    each(bytes, |tag, value| {
        if tag == 2 {
            values.push(value.to_vec());
        }
    })?;
    // Enum values are scoped beside their enum, not inside it.
    for value in values {
        out.push(join(scope, &name_of(&value)?));
    }
    Ok(())
}

/// What a reflection request asks for.
#[derive(Clone, Debug, Default)]
enum Ask {
    #[default]
    Nothing,
    FileByName(String),
    FileContaining(String),
    Extension(String, i32),
    ExtensionNumbers(String),
    ListServices,
}

#[derive(Debug, Default)]
struct ReflectionRequest {
    host: String,
    ask: Ask,
    /// The request as received, echoed in the response.
    raw: Vec<u8>,
}

impl Message for ReflectionRequest {
    fn encode(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.raw);
    }

    fn merge_field(
        &mut self,
        tag: u32,
        wire: WireType,
        reader: &mut Reader<'_>,
    ) -> Result<(), DecodeError> {
        let text = |r: &mut Reader<'_>| -> Result<String, DecodeError> {
            field::get::<Plain, String>(wire, r)
        };
        match tag {
            1 => self.host = text(reader)?,
            3 => self.ask = Ask::FileByName(text(reader)?),
            4 => self.ask = Ask::FileContaining(text(reader)?),
            5 => {
                if wire != WireType::Len {
                    return Err(DecodeError::WireType);
                }
                let mut inner = Reader::new(reader.bytes()?);
                let (mut ty, mut number) = (String::new(), 0i32);
                while !inner.is_empty() {
                    let (t, w) = inner.key()?;
                    match t {
                        1 => ty = field::get::<Plain, String>(w, &mut inner)?,
                        2 => number = field::get::<Plain, i32>(w, &mut inner)?,
                        _ => inner.skip(w)?,
                    }
                }
                self.ask = Ask::Extension(ty, number);
            }
            6 => self.ask = Ask::ExtensionNumbers(text(reader)?),
            7 => {
                text(reader)?;
                self.ask = Ask::ListServices;
            }
            _ => reader.skip(wire)?,
        }
        Ok(())
    }

    fn merge(&mut self, reader: &mut Reader<'_>) -> Result<(), DecodeError> {
        self.raw.extend_from_slice(reader.rest());
        while !reader.is_empty() {
            let (tag, wire) = reader.key()?;
            self.merge_field(tag, wire, reader)?;
        }
        Ok(())
    }
}

/// A reflection response, encoded as it is built.
#[derive(Default)]
struct ReflectionResponse(Vec<u8>);

impl Message for ReflectionResponse {
    fn encode(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.0);
    }

    fn merge_field(
        &mut self,
        _: u32,
        wire: WireType,
        reader: &mut Reader<'_>,
    ) -> Result<(), DecodeError> {
        reader.skip(wire)
    }
}

fn put_str(out: &mut Vec<u8>, tag: u32, value: &str) {
    field::encode_always::<Plain, String>(tag, &value.to_owned(), out);
}

/// The reflection service. Build it from the `FILE_DESCRIPTOR_SET` that
/// `kinetio-http-build` generates and add it next to the services it
/// describes; [`Reflection::v1alpha`] serves the older name, which some
/// tools still ask for first.
#[derive(Clone, Debug)]
pub struct Reflection {
    index: Rc<Index>,
}

/// [`Reflection`] under its `grpc.reflection.v1alpha` name.
#[derive(Clone, Debug)]
pub struct ReflectionV1Alpha(Reflection);

impl Reflection {
    /// A reflection service describing every file in these encoded
    /// `FileDescriptorSet`s.
    ///
    /// # Errors
    /// If a set is malformed.
    pub fn new(sets: &[&[u8]]) -> Result<Reflection, DecodeError> {
        let mut index = Index::default();
        for set in sets {
            index.add_set(set)?;
        }
        Ok(Reflection {
            index: Rc::new(index),
        })
    }

    /// The same service under the `v1alpha` name.
    #[must_use]
    pub fn v1alpha(&self) -> ReflectionV1Alpha {
        ReflectionV1Alpha(self.clone())
    }

    fn answer(&self, request: &ReflectionRequest) -> ReflectionResponse {
        let mut out = Vec::new();
        put_str(&mut out, 1, &request.host);
        put_key(&mut out, 2, WireType::Len);
        put_len_prefixed(&mut out, |o| o.extend_from_slice(&request.raw));
        let error = |out: &mut Vec<u8>, code: i32, message: &str| {
            put_key(out, 7, WireType::Len);
            put_len_prefixed(out, |o| {
                field::encode_always::<Plain, i32>(1, &code, o);
                put_str(o, 2, message);
            });
        };
        let files = |out: &mut Vec<u8>, files: Vec<Vec<u8>>| {
            put_key(out, 4, WireType::Len);
            put_len_prefixed(out, |o| {
                for f in &files {
                    field::encode_always::<Plain, Vec<u8>>(1, f, o);
                }
            });
        };
        let index = &self.index;
        match &request.ask {
            Ask::FileByName(name) => match index.files.iter().position(|(n, _)| n == name) {
                Some(f) => files(&mut out, index.with_deps(f)),
                None => error(&mut out, 5, &format!("file {name} not found")),
            },
            Ask::FileContaining(symbol) => {
                let symbol = symbol.trim_start_matches('.');
                match index.symbols.get(symbol) {
                    Some(&f) => files(&mut out, index.with_deps(f)),
                    None => error(&mut out, 5, &format!("symbol {symbol} not found")),
                }
            }
            Ask::Extension(ty, number) => {
                error(
                    &mut out,
                    5,
                    &format!("extension {number} of {ty} not found"),
                );
            }
            Ask::ExtensionNumbers(ty) => {
                if index.symbols.contains_key(ty.trim_start_matches('.')) {
                    put_key(&mut out, 5, WireType::Len);
                    put_len_prefixed(&mut out, |o| put_str(o, 1, ty.trim_start_matches('.')));
                } else {
                    error(&mut out, 5, &format!("type {ty} not found"));
                }
            }
            Ask::ListServices => {
                put_key(&mut out, 6, WireType::Len);
                put_len_prefixed(&mut out, |o| {
                    for s in &index.services {
                        put_key(o, 1, WireType::Len);
                        put_len_prefixed(o, |o| put_str(o, 1, s));
                    }
                });
            }
            Ask::Nothing => error(&mut out, 3, "empty reflection request"),
        }
        ReflectionResponse(out)
    }

    async fn serve(&self, method: &str, call: Call<'_>) -> Result<(), Status> {
        if method != "ServerReflectionInfo" {
            return Err(Status::unimplemented("unknown method"));
        }
        call.bidi(async |requests, responses| {
            while let Some(request) = requests.message().await? {
                responses.send(&self.answer(&request)).await?;
            }
            Ok(())
        })
        .await
    }
}

impl GrpcService for Reflection {
    const NAME: &'static str = "grpc.reflection.v1.ServerReflection";

    async fn call(&self, method: &str, call: Call<'_>) -> Result<(), Status> {
        self.serve(method, call).await
    }
}

impl GrpcService for ReflectionV1Alpha {
    const NAME: &'static str = "grpc.reflection.v1alpha.ServerReflection";

    async fn call(&self, method: &str, call: Call<'_>) -> Result<(), Status> {
        self.0.serve(method, call).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The answer repeats the request as it was sent, however it was read.
    #[test]
    fn a_request_is_kept_as_it_came() {
        // The host "h", list_services, and a field this version lacks.
        let bytes = [0x0a, 1, b'h', 0x3a, 0, 0x98, 0x06, 1];
        let whole = ReflectionRequest::decode(&bytes).unwrap();
        let mut bounded = ReflectionRequest::default();
        bounded
            .merge(&mut Reader::new(&bytes).with_memory(0))
            .unwrap();
        for request in [whole, bounded] {
            assert_eq!(request.raw, bytes);
            assert_eq!(request.host, "h");
            assert!(matches!(request.ask, Ask::ListServices));
        }
    }
}
