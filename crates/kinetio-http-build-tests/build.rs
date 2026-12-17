//! Generate the test protos.

#![allow(clippy::expect_used)]

fn main() {
    kinetio_http_build::Builder::new()
        .include("proto")
        .compile(&[
            "proto/routeguide.proto",
            "proto/kitchen.proto",
            "proto/legacy.proto",
        ])
        .expect("kinetio-http-build failed");
}
