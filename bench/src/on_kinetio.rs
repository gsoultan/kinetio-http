//! Serves HTTP/1.1 with hyper on kinetio, shared by the hyper and axum
//! servers when they run with `RUNTIME=kinetio`.

use hyper::body::{Body, Incoming};
use hyper::server::conn::http1;
use hyper::service::HttpService;

type Error = Box<dyn std::error::Error + Send + Sync>;

/// PORT and WORKERS from the command line.
pub fn args() -> (u16, usize) {
    let mut args = std::env::args().skip(1);
    let port = args.next().and_then(|a| a.parse().ok()).unwrap_or(8081);
    let workers = args.next().and_then(|a| a.parse().ok()).unwrap_or(2);
    (port, workers)
}

/// Whether this server was asked to run on kinetio.
pub fn wanted() -> bool {
    std::env::var("RUNTIME").is_ok_and(|r| r == "kinetio")
}

/// Serve on `workers` cores, each with its own listener on `port` and its
/// own `service`.
pub fn serve<S>(
    port: u16,
    workers: usize,
    service: impl Fn() -> S + Send + Sync,
) -> std::io::Result<()>
where
    S: HttpService<Incoming> + Clone + 'static,
    S::Error: Into<Error>,
    S::ResBody: Body + 'static,
    <S::ResBody as Body>::Error: Into<Error>,
{
    let service = &service;
    kinetio::Builder::new()
        .workers(workers)
        .run(|_| async move {
            let service = service();
            let listener = kinetio::net::TcpListener::bind_reuseport(("127.0.0.1", port))?;
            loop {
                let (stream, _) = listener.accept().await?;
                let _ = stream.set_nodelay(true);
                let service = service.clone();
                kinetio::spawn(async move {
                    let _ = http1::Builder::new()
                        .serve_connection(kinetio::io::PollStream::new(stream), service)
                        .await;
                });
            }
        })?
        .into_iter()
        .collect()
}
