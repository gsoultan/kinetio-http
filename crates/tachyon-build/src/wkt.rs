//! The well-known types, so that importing them needs no include path.
//! Field numbers and names match google/protobuf.

/// The source of the well-known file imported as `name`, if it is one.
pub(crate) fn source(name: &str) -> Option<&'static str> {
    Some(match name {
        "google/protobuf/empty.proto" => {
            "syntax = \"proto3\"; package google.protobuf;
             // A generic empty message.
             message Empty {}"
        }
        "google/protobuf/timestamp.proto" => {
            "syntax = \"proto3\"; package google.protobuf;
             // A point in time: seconds and nanoseconds since the Unix epoch, UTC.
             message Timestamp { int64 seconds = 1; int32 nanos = 2; }"
        }
        "google/protobuf/duration.proto" => {
            "syntax = \"proto3\"; package google.protobuf;
             // A signed span of time in seconds and nanoseconds.
             message Duration { int64 seconds = 1; int32 nanos = 2; }"
        }
        "google/protobuf/wrappers.proto" => {
            "syntax = \"proto3\"; package google.protobuf;
             message DoubleValue { double value = 1; }
             message FloatValue { float value = 1; }
             message Int64Value { int64 value = 1; }
             message UInt64Value { uint64 value = 1; }
             message Int32Value { int32 value = 1; }
             message UInt32Value { uint32 value = 1; }
             message BoolValue { bool value = 1; }
             message StringValue { string value = 1; }
             message BytesValue { bytes value = 1; }"
        }
        "google/protobuf/any.proto" => {
            "syntax = \"proto3\"; package google.protobuf;
             // Any message, with a URL naming its type.
             message Any { string type_url = 1; bytes value = 2; }"
        }
        "google/protobuf/field_mask.proto" => {
            "syntax = \"proto3\"; package google.protobuf;
             // A set of field paths.
             message FieldMask { repeated string paths = 1; }"
        }
        "google/protobuf/struct.proto" => {
            "syntax = \"proto3\"; package google.protobuf;
             // A JSON object.
             message Struct { map<string, Value> fields = 1; }
             // A JSON value.
             message Value {
               oneof kind {
                 NullValue null_value = 1;
                 double number_value = 2;
                 string string_value = 3;
                 bool bool_value = 4;
                 Struct struct_value = 5;
                 ListValue list_value = 6;
               }
             }
             // JSON null.
             enum NullValue { NULL_VALUE = 0; }
             // A JSON array.
             message ListValue { repeated Value values = 1; }"
        }
        _ => return None,
    })
}
