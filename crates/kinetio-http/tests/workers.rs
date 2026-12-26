//! A server with several workers uses all of them.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use std::net::{SocketAddr, TcpListener};
use std::sync::mpsc;
use std::time::Duration;

use common::Client;
use kinetio_http::routing::get;
use kinetio_http::{Request, Router, Server, Shutdown};

const WORKERS: usize = 4;
const CONNECTIONS: usize = 64;

/// Run `f` against a server that answers with the number of the core
/// serving the connection.
fn with_server(f: impl FnOnce(SocketAddr)) {
    // `Server` does not report its address, so find a free port first.
    let addr = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap();
    let shutdown = Shutdown::new();
    let handle = shutdown.clone();
    let (ready, started) = mpsc::channel();
    let server = std::thread::spawn(move || {
        Server::bind(addr)
            .unwrap()
            .workers(WORKERS)
            .with_shutdown(handle)
            .serve(move |core| {
                ready.send(core).unwrap();
                Router::new().route("/", get(async move |_: Request<'_>| core.to_string()))
            })
    });
    // Every core has its listener before it makes its service.
    for _ in 0..WORKERS {
        started.recv_timeout(Duration::from_secs(10)).unwrap();
    }
    f(addr);
    shutdown.shutdown();
    server.join().unwrap().unwrap();
}

/// How many of `clients` each core serves.
fn spread(clients: &mut [Client]) -> [usize; WORKERS] {
    let mut served = [0; WORKERS];
    for client in clients {
        let reply = client.request(b"GET / HTTP/1.1\r\nHost: t\r\n\r\n");
        served[reply.text().parse::<usize>().unwrap()] += 1;
    }
    served
}

#[test]
fn connections_opened_together_reach_every_core() {
    with_server(|addr| {
        let mut clients: Vec<_> = (0..CONNECTIONS).map(|_| Client::connect(addr)).collect();
        let served = spread(&mut clients);
        assert!(served.iter().all(|&n| n > 0), "served per core: {served:?}");
        println!("{served:?}");
    });
}

#[test]
fn connections_opened_one_by_one_reach_every_core() {
    with_server(|addr| {
        let mut clients = Vec::new();
        let mut served = [0; WORKERS];
        for _ in 0..CONNECTIONS {
            let mut client = Client::connect(addr);
            for (sum, n) in served
                .iter_mut()
                .zip(spread(std::slice::from_mut(&mut client)))
            {
                *sum += n;
            }
            clients.push(client);
            std::thread::sleep(Duration::from_millis(1));
        }
        assert!(served.iter().all(|&n| n > 0), "served per core: {served:?}");
        println!("{served:?}");
    });
}
