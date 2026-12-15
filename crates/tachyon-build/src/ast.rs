//! What a `.proto` file declares.

/// A parsed `.proto` file.
#[derive(Debug, Default)]
pub(crate) struct File {
    /// The name it was imported by, such as `google/protobuf/empty.proto`.
    pub(crate) name: String,
    pub(crate) proto3: bool,
    pub(crate) package: String,
    pub(crate) imports: Vec<String>,
    pub(crate) messages: Vec<Message>,
    pub(crate) enums: Vec<Enum>,
    pub(crate) services: Vec<Service>,
}

#[derive(Debug, Default)]
pub(crate) struct Message {
    pub(crate) name: String,
    pub(crate) doc: Option<String>,
    pub(crate) fields: Vec<Field>,
    pub(crate) oneofs: Vec<Oneof>,
    pub(crate) messages: Vec<Message>,
    pub(crate) enums: Vec<Enum>,
    /// Nested messages and map entries in the order they were declared,
    /// which is the order descriptors list them in.
    pub(crate) nested_order: Vec<Nested>,
    /// `reserved` numbers, as half-open ranges.
    pub(crate) reserved: Vec<(u32, u32)>,
    pub(crate) reserved_names: Vec<String>,
    /// `extensions` ranges, half-open.
    pub(crate) extensions: Vec<(u32, u32)>,
}

/// A nested type of a message, by index.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Nested {
    Message(usize),
    /// The entry message of the next map field.
    MapEntry,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Label {
    /// No label: proto3 implicit presence, or a proto2 required field.
    None,
    Optional,
    Repeated,
}

#[derive(Debug)]
pub(crate) struct Field {
    pub(crate) name: String,
    pub(crate) line: usize,
    pub(crate) doc: Option<String>,
    pub(crate) label: Label,
    pub(crate) ty: Type,
    pub(crate) number: u32,
    /// The oneof this field belongs to, as an index into `Message::oneofs`.
    pub(crate) oneof: Option<usize>,
    /// Whether the field was declared `required` (proto2).
    pub(crate) required: bool,
    /// An explicit `[packed = ...]`.
    pub(crate) packed: Option<bool>,
    pub(crate) json_name: Option<String>,
}

#[derive(Debug)]
pub(crate) struct Oneof {
    pub(crate) name: String,
    pub(crate) doc: Option<String>,
}

/// A field's type.
#[derive(Clone, Debug, PartialEq)]
pub(crate) enum Type {
    Scalar(Scalar),
    /// A message or enum, as written; resolved to its full name later.
    Named(String),
    /// `map<K, V>`.
    Map(Scalar, Box<Type>),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Scalar {
    Double,
    Float,
    Int32,
    Int64,
    Uint32,
    Uint64,
    Sint32,
    Sint64,
    Fixed32,
    Fixed64,
    Sfixed32,
    Sfixed64,
    Bool,
    String,
    Bytes,
}

impl Scalar {
    pub(crate) fn parse(name: &str) -> Option<Scalar> {
        Some(match name {
            "double" => Scalar::Double,
            "float" => Scalar::Float,
            "int32" => Scalar::Int32,
            "int64" => Scalar::Int64,
            "uint32" => Scalar::Uint32,
            "uint64" => Scalar::Uint64,
            "sint32" => Scalar::Sint32,
            "sint64" => Scalar::Sint64,
            "fixed32" => Scalar::Fixed32,
            "fixed64" => Scalar::Fixed64,
            "sfixed32" => Scalar::Sfixed32,
            "sfixed64" => Scalar::Sfixed64,
            "bool" => Scalar::Bool,
            "string" => Scalar::String,
            "bytes" => Scalar::Bytes,
            _ => return None,
        })
    }

    /// The Rust type that holds it.
    pub(crate) fn rust(self) -> &'static str {
        match self {
            Scalar::Double => "f64",
            Scalar::Float => "f32",
            Scalar::Int32 | Scalar::Sint32 | Scalar::Sfixed32 => "i32",
            Scalar::Int64 | Scalar::Sint64 | Scalar::Sfixed64 => "i64",
            Scalar::Uint32 | Scalar::Fixed32 => "u32",
            Scalar::Uint64 | Scalar::Fixed64 => "u64",
            Scalar::Bool => "bool",
            Scalar::String => "::std::string::String",
            Scalar::Bytes => "::std::vec::Vec<u8>",
        }
    }

    /// The `#[proto]` encoding option it needs, if any.
    pub(crate) fn mode(self) -> Option<&'static str> {
        match self {
            Scalar::Sint32 | Scalar::Sint64 => Some("sint"),
            Scalar::Fixed32 | Scalar::Fixed64 | Scalar::Sfixed32 | Scalar::Sfixed64 => {
                Some("fixed")
            }
            _ => None,
        }
    }

    /// Whether repeated values of it are packed by default in proto3.
    pub(crate) fn packable(self) -> bool {
        !matches!(self, Scalar::String | Scalar::Bytes)
    }

    /// The `FieldDescriptorProto.Type` number.
    pub(crate) fn descriptor_type(self) -> u64 {
        match self {
            Scalar::Double => 1,
            Scalar::Float => 2,
            Scalar::Int64 => 3,
            Scalar::Uint64 => 4,
            Scalar::Int32 => 5,
            Scalar::Fixed64 => 6,
            Scalar::Fixed32 => 7,
            Scalar::Bool => 8,
            Scalar::String => 9,
            Scalar::Bytes => 12,
            Scalar::Uint32 => 13,
            Scalar::Sfixed32 => 15,
            Scalar::Sfixed64 => 16,
            Scalar::Sint32 => 17,
            Scalar::Sint64 => 18,
        }
    }
}

#[derive(Debug, Default)]
pub(crate) struct Enum {
    pub(crate) name: String,
    pub(crate) doc: Option<String>,
    pub(crate) values: Vec<EnumValue>,
    /// `reserved` numbers, as inclusive ranges.
    pub(crate) reserved: Vec<(i32, i32)>,
    pub(crate) reserved_names: Vec<String>,
}

#[derive(Debug)]
pub(crate) struct EnumValue {
    pub(crate) name: String,
    pub(crate) doc: Option<String>,
    pub(crate) number: i32,
}

#[derive(Debug, Default)]
pub(crate) struct Service {
    pub(crate) name: String,
    pub(crate) doc: Option<String>,
    pub(crate) methods: Vec<Method>,
}

#[derive(Debug)]
pub(crate) struct Method {
    pub(crate) name: String,
    pub(crate) line: usize,
    pub(crate) doc: Option<String>,
    pub(crate) input: String,
    pub(crate) output: String,
    pub(crate) client_streaming: bool,
    pub(crate) server_streaming: bool,
}
