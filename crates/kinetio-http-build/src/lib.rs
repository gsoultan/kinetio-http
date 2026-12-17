//! Generate Rust types and gRPC services for kinetio-http from `.proto` files.
//!
//! Call it from `build.rs`:
//!
//! ```no_run
//! // in build.rs, from `fn main`:
//! kinetio_http_build::compile_protos("proto/helloworld.proto").unwrap();
//! ```
//!
//! and include the result once, at the root of a module:
//!
//! ```ignore
//! kinetio_http::include_protos!();
//! use helloworld::{Greeter, GreeterServer, HelloReply, HelloRequest};
//! ```
//!
//! Each protobuf package becomes a module (`foo.bar` is `foo::bar`), each
//! message a struct deriving `kinetio_http::protobuf::Message`, each enum a
//! Rust enum, each `oneof` an enum in a module named after its message,
//! and each service a trait plus a `…Server` wrapper that serves it.
//!
//! The parser is written here, with no dependencies, and reads proto2 and
//! proto3. The usual well-known types (`google/protobuf/empty.proto`,
//! `timestamp`, `duration`, `wrappers`, `any`, `field_mask`, `struct`)
//! can be imported without being on the include path.

mod ast;
mod descriptor;
mod gen;
mod lex;
mod names;
mod parse;
mod wkt;

use std::path::{Path, PathBuf};

use ast::File;

/// Why code generation failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Error {
    message: String,
}

impl Error {
    pub(crate) fn new(message: impl Into<String>) -> Error {
        Error {
            message: message.into(),
        }
    }

    /// Mark the error as found on `line` of a file named later.
    pub(crate) fn at(self, line: usize) -> Error {
        if self.message.starts_with(|c: char| c.is_ascii_digit()) {
            self
        } else {
            Error::new(format!("{line}: {}", self.message))
        }
    }

    /// Name the file the error is in.
    pub(crate) fn context(self, file: &str) -> Error {
        if self.message.starts_with(file) {
            self
        } else if self.message.starts_with(|c: char| c.is_ascii_digit()) {
            Error::new(format!("{file}:{}", self.message))
        } else {
            Error::new(format!("{file}: {}", self.message))
        }
    }
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for Error {}

/// The name of the generated file in `OUT_DIR`, which
/// `kinetio_http::include_protos!()` includes.
pub const OUTPUT_FILE: &str = "kinetio_http_protos.rs";

/// Compile one `.proto` file, with its directory as the include path, into
/// `$OUT_DIR/kinetio_http_protos.rs`.
///
/// # Errors
/// If a file cannot be read or parsed, a type cannot be resolved, or the
/// output cannot be written.
pub fn compile_protos(proto: impl AsRef<Path>) -> Result<(), Error> {
    Builder::new().compile(&[proto])
}

/// Options for code generation.
#[derive(Debug, Clone)]
pub struct Builder {
    includes: Vec<PathBuf>,
    out_dir: Option<PathBuf>,
    server: bool,
    client: bool,
}

impl Default for Builder {
    fn default() -> Builder {
        Builder::new()
    }
}

impl Builder {
    /// Generate servers and clients, writing to `$OUT_DIR`.
    #[must_use]
    pub fn new() -> Builder {
        Builder {
            includes: Vec::new(),
            out_dir: None,
            server: true,
            client: true,
        }
    }

    /// Add a directory imports are looked up in. Each compiled file's own
    /// directory is searched too.
    #[must_use]
    pub fn include(mut self, dir: impl Into<PathBuf>) -> Builder {
        self.includes.push(dir.into());
        self
    }

    /// Write to this directory instead of `$OUT_DIR`.
    #[must_use]
    pub fn out_dir(mut self, dir: impl Into<PathBuf>) -> Builder {
        self.out_dir = Some(dir.into());
        self
    }

    /// Whether to generate service traits and their `…Server` wrappers.
    #[must_use]
    pub fn server(mut self, yes: bool) -> Builder {
        self.server = yes;
        self
    }

    /// Whether to generate `…Client` types.
    #[must_use]
    pub fn client(mut self, yes: bool) -> Builder {
        self.client = yes;
        self
    }

    /// Compile `protos` into `kinetio_http_protos.rs` in the output directory,
    /// and tell Cargo to rerun when any file read changes.
    ///
    /// # Errors
    /// As for [`compile_protos`].
    pub fn compile<P: AsRef<Path>>(&self, protos: &[P]) -> Result<(), Error> {
        let (code, read) = self.generate(protos)?;
        for path in read {
            println!("cargo:rerun-if-changed={}", path.display());
        }
        let dir = match &self.out_dir {
            Some(dir) => dir.clone(),
            None => std::env::var_os("OUT_DIR")
                .map(PathBuf::from)
                .ok_or_else(|| Error::new("OUT_DIR is not set; call this from build.rs"))?,
        };
        let path = dir.join(OUTPUT_FILE);
        std::fs::write(&path, code)
            .map_err(|e| Error::new(format!("cannot write {}: {e}", path.display())))
    }

    /// The generated source for `protos`, and every file read from disk.
    fn generate<P: AsRef<Path>>(&self, protos: &[P]) -> Result<(String, Vec<PathBuf>), Error> {
        let mut includes = self.includes.clone();
        let mut roots = Vec::new();
        for proto in protos {
            let proto = proto.as_ref();
            let dir = proto.parent().map(Path::to_path_buf).unwrap_or_default();
            let name = self
                .includes
                .iter()
                .find_map(|inc| proto.strip_prefix(inc).ok())
                .map(Path::to_path_buf)
                .or_else(|| proto.file_name().map(PathBuf::from))
                .unwrap_or_default();
            if !includes.contains(&dir) {
                includes.push(dir);
            }
            roots.push(name.to_string_lossy().replace('\\', "/"));
        }
        let mut loader = Loader {
            includes,
            files: Vec::new(),
            read: Vec::new(),
        };
        for name in &roots {
            loader.load(name, &mut Vec::new())?;
        }
        // Imported files are generated too, since the roots' types refer
        // to theirs.
        let all: Vec<String> = loader.files.iter().map(|f| f.name.clone()).collect();
        let code = gen::generate(
            &loader.files,
            &all,
            gen::Options {
                server: self.server,
                client: self.client,
            },
        )?;
        Ok((code, loader.read))
    }
}

/// Generate code from sources held in memory, as `(name, source)` pairs;
/// imports are looked up among them and the well-known types. Every file
/// given is generated, with everything it imports.
///
/// # Errors
/// If a file cannot be parsed or a type cannot be resolved.
pub fn generate_from_sources(sources: &[(&str, &str)]) -> Result<String, Error> {
    let mut files = Vec::new();
    let mut names = Vec::new();
    for (name, source) in sources {
        files.push(parse::parse(name, source)?);
        names.push((*name).to_owned());
    }
    let mut pending: Vec<String> = files.iter().flat_map(|f| f.imports.clone()).collect();
    while let Some(import) = pending.pop() {
        if files.iter().any(|f| f.name == import) {
            continue;
        }
        let source = wkt::source(&import)
            .ok_or_else(|| Error::new(format!("import \"{import}\" not found")))?;
        let file = parse::parse(&import, source)?;
        pending.extend(file.imports.clone());
        files.push(file);
    }
    let _ = names;
    let all: Vec<String> = files.iter().map(|f| f.name.clone()).collect();
    gen::generate(
        &files,
        &all,
        gen::Options {
            server: true,
            client: true,
        },
    )
}

struct Loader {
    includes: Vec<PathBuf>,
    files: Vec<File>,
    read: Vec<PathBuf>,
}

impl Loader {
    fn load(&mut self, name: &str, stack: &mut Vec<String>) -> Result<(), Error> {
        if self.files.iter().any(|f| f.name == name) {
            return Ok(());
        }
        if stack.iter().any(|s| s == name) {
            return Err(Error::new(format!("import cycle through \"{name}\"")));
        }
        let mut source = None;
        for dir in &self.includes {
            let path = dir.join(name);
            if let Ok(text) = std::fs::read_to_string(&path) {
                self.read.push(path);
                source = Some(text);
                break;
            }
        }
        let source = match source {
            Some(s) => s,
            None => wkt::source(name)
                .map(str::to_owned)
                .ok_or_else(|| Error::new(format!("\"{name}\" not found on the include path")))?,
        };
        let file = parse::parse(name, &source)?;
        stack.push(name.to_owned());
        for import in &file.imports {
            self.load(import, stack)?;
        }
        stack.pop();
        self.files.push(file);
        Ok(())
    }
}
