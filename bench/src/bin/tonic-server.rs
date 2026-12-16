//! tonic's side of the gRPC comparison: the helloworld Greeter on tokio's
//! multi-threaded runtime. Usage: tonic-server PORT WORKERS

#[path = "../allocs.rs"]
mod allocs;

#[global_allocator]
static ALLOC: allocs::Counting = allocs::Counting;

use tonic::{Request, Response, Status};

pub mod helloworld {
    tonic::include_proto!("helloworld");
}

use helloworld::greeter_server::{Greeter, GreeterServer};
use helloworld::{HelloReply, HelloRequest};

#[derive(Default)]
struct MyGreeter;

#[tonic::async_trait]
impl Greeter for MyGreeter {
    async fn say_hello(
        &self,
        request: Request<HelloRequest>,
    ) -> Result<Response<HelloReply>, Status> {
        Ok(Response::new(HelloReply {
            message: format!("Hello {}", request.into_inner().name),
        }))
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    allocs::start();
    let mut args = std::env::args().skip(1);
    let port: u16 = args.next().and_then(|a| a.parse().ok()).unwrap_or(50052);
    let workers: usize = args.next().and_then(|a| a.parse().ok()).unwrap_or(2);
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(workers)
        .enable_all()
        .build()?
        .block_on(async move {
            tonic::transport::Server::builder()
                .add_service(GreeterServer::new(MyGreeter))
                .serve(([127, 0, 0, 1], port).into())
                .await?;
            Ok(())
        })
}
