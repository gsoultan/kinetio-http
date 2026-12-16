fn main() {
    tonic_prost_build::configure()
        .build_client(false)
        .compile_protos(&["proto/helloworld.proto"], &["proto"])
        .expect("compile helloworld.proto (needs protoc)");
}
