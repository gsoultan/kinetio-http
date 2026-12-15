//! gRPC end to end: grpc-go, an independent implementation, calls a
//! tachyon server over a real socket. Skipped where Go is not installed.

#![allow(
    missing_docs,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, PoisonError};
use std::time::Duration;

use common::TestServer;
use tachyon::grpc::{Call, Code, GrpcService, Health, Routes, Status};
use tachyon::protobuf::Message;
use tachyon::routing::get;
use tachyon::{Config, Request, Router};

// The well-known wrapper types, which grpc-go ships generated code for.
#[derive(Message, Default, Debug, PartialEq)]
pub struct StringValue {
    #[proto(1)]
    value: String,
}

#[derive(Message, Default, Debug, PartialEq)]
pub struct Int32Value {
    #[proto(1)]
    value: i32,
}

#[derive(Message, Default, Debug, PartialEq)]
pub struct Int64Value {
    #[proto(1)]
    value: i64,
}

static CANCELLED: AtomicBool = AtomicBool::new(false);

/// Records that the handler holding it was dropped before finishing.
struct OnDrop;

impl Drop for OnDrop {
    fn drop(&mut self) {
        CANCELLED.store(true, Ordering::SeqCst);
    }
}

struct Echo {
    health: Health,
}

impl Echo {
    async fn say(&self, token: Option<&str>, request: StringValue) -> Result<StringValue, Status> {
        let value = match request.value.as_str() {
            "fail" => return Err(Status::not_found("no such thing: \u{fc}n\u{ef} 100%")),
            "meta" => token.unwrap_or("none").to_owned(),
            "slow" => {
                let guard = OnDrop;
                tachyon::time::sleep(Duration::from_secs(20)).await;
                std::mem::forget(guard);
                "late".to_owned()
            }
            "was-cancelled" => CANCELLED.load(Ordering::SeqCst).to_string(),
            "db-up" => {
                self.health.set_serving("db", true);
                "ok".to_owned()
            }
            "db-down" => {
                self.health.set_serving("db", false);
                "ok".to_owned()
            }
            name => format!("hello {name}"),
        };
        Ok(StringValue { value })
    }
}

impl GrpcService for Echo {
    const NAME: &'static str = "tachyon.test.Echo";

    async fn call(&self, method: &str, call: Call<'_>) -> Result<(), Status> {
        match method {
            "Say" => {
                let token = call.request().header("x-token");
                call.unary(async |request| self.say(token, request).await)
                    .await
            }
            "Count" => {
                call.server_streaming(async |request: Int32Value, sink| {
                    if request.value < 0 {
                        sink.send(&Int32Value { value: 0 }).await?;
                        return Err(Status::new(Code::OutOfRange, "negative count"));
                    }
                    for value in 1..=request.value {
                        sink.send(&Int32Value { value }).await?;
                    }
                    Ok(())
                })
                .await
            }
            "Sum" => {
                call.client_streaming(async |requests| {
                    let mut value = 0;
                    while let Some(Int64Value { value: n }) = requests.message().await? {
                        value += n;
                    }
                    Ok(Int64Value { value })
                })
                .await
            }
            "Chat" => {
                call.bidi(async |requests, sink| {
                    while let Some(StringValue { value }) = requests.message().await? {
                        let value = format!("echo {value}");
                        sink.send(&StringValue { value }).await?;
                    }
                    Ok(())
                })
                .await
            }
            _ => Err(Status::unimplemented("unknown method")),
        }
    }
}

fn app() -> impl tachyon::Service {
    let health = Health::new();
    Routes::new()
        .send_gzip(true)
        .add_service(health.clone())
        .add_service(Echo { health })
        .fallback(Router::new().route("/", get(async |_: Request<'_>| "plain http")))
}

#[test]
fn plain_http_shares_the_port() {
    let server = TestServer::start(Config::default(), app);
    let reply = server
        .connect()
        .request(b"GET / HTTP/1.1\r\nhost: x\r\n\r\n");
    assert_eq!(reply.status, 200);
    assert_eq!(reply.body, b"plain http");
    server.stop();
}

/// Build the Go client, or explain why the test is skipped.
fn go_client() -> Option<PathBuf> {
    if Command::new("go").arg("version").output().is_err() {
        eprintln!("skipped: go is not installed");
        return None;
    }
    let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/grpc-go");
    let client = Path::new(env!("CARGO_TARGET_TMPDIR")).join("grpc-go-client");
    // Tests run in parallel; build once.
    static BUILD: Mutex<()> = Mutex::new(());
    let _guard = BUILD.lock().unwrap_or_else(PoisonError::into_inner);
    let build = Command::new("go")
        .args(["build", "-o"])
        .arg(&client)
        .arg(".")
        .current_dir(&source)
        .output()
        .unwrap();
    if !build.status.success() {
        // Without network access the Go modules cannot be fetched.
        eprintln!(
            "skipped: could not build the Go client: {}",
            String::from_utf8_lossy(&build.stderr)
        );
        return None;
    }
    Some(client)
}

fn run_go_client(client: &Path, args: &[&str]) {
    let run = Command::new(client)
        .args(args)
        .env("NO_PROXY", "127.0.0.1,localhost")
        .env("no_proxy", "127.0.0.1,localhost")
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&run.stdout);
    assert!(
        run.status.success() && stdout.trim_end().ends_with("PASS"),
        "grpc-go client failed:\n{stdout}\n{}",
        String::from_utf8_lossy(&run.stderr)
    );
}

#[test]
fn grpc_go_interop() {
    let Some(client) = go_client() else {
        return;
    };
    let server = TestServer::start(Config::default(), app);
    run_go_client(&client, &[&server.addr.to_string()]);
    server.stop();
}

/// The same calls over TLS 1.3, with HTTP/2 chosen by ALPN.
#[test]
fn grpc_go_interop_over_tls() {
    let Some(client) = go_client() else {
        return;
    };
    let server = TestServer::start_tls(Config::default(), app);
    run_go_client(
        &client,
        &[
            &format!("localhost:{}", server.addr.port()),
            common::fixture("cert.pem").to_str().unwrap(),
        ],
    );
    server.stop();
}
