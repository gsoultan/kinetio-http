//! tachyon's gRPC server for the comparison with tonic: the helloworld
//! Greeter. Usage: tachyon-grpc-server PORT WORKERS

#[path = "../allocs.rs"]
mod allocs;

#[global_allocator]
static ALLOC: allocs::Counting = allocs::Counting;

use tachyon::grpc::{Call, GrpcService, Routes, Status};
use tachyon::protobuf::Message;
use tachyon::Server;

#[derive(Message, Default)]
struct HelloRequest {
    #[proto(1)]
    name: String,
}

#[derive(Message, Default)]
struct HelloReply {
    #[proto(1)]
    message: String,
}

struct Greeter;

impl GrpcService for Greeter {
    const NAME: &'static str = "helloworld.Greeter";

    async fn call(&self, method: &str, call: Call<'_>) -> Result<(), Status> {
        match method {
            "SayHello" => {
                call.unary(async |req: HelloRequest| {
                    Ok(HelloReply {
                        message: format!("Hello {}", req.name),
                    })
                })
                .await
            }
            _ => Err(Status::unimplemented("unknown method")),
        }
    }
}

fn main() -> std::io::Result<()> {
    allocs::start();
    let mut args = std::env::args().skip(1);
    let port: u16 = args.next().and_then(|a| a.parse().ok()).unwrap_or(50051);
    let workers: usize = args.next().and_then(|a| a.parse().ok()).unwrap_or(2);
    // TACHYON_IDLE_SPIN_US overrides how long an idle core polls before
    // sleeping; the comparison uses the default.
    let mut config = tachyon::Config::default();
    if let Some(us) = std::env::var("TACHYON_IDLE_SPIN_US").ok().and_then(|v| v.parse().ok()) {
        config.idle_spin = std::time::Duration::from_micros(us);
    }
    Server::bind(("127.0.0.1", port))?
        .config(config)
        .workers(workers)
        .serve(|_core| Routes::new().add_service(Greeter))
}
