//! Generate the test protos.

#![allow(clippy::expect_used)]

fn main() {
    tachyon_build::Builder::new()
        .include("proto")
        .compile(&[
            "proto/routeguide.proto",
            "proto/kitchen.proto",
            "proto/legacy.proto",
        ])
        .expect("tachyon-build failed");
}
