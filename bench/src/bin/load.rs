//! A closed-loop HTTP/1.1 load generator on kinetio: every connection
//! sends one request (or DEPTH pipelined requests in one write), waits
//! for the whole of every response, and repeats.
//!
//! Usage: load ADDR PATH CONNECTIONS SECONDS THREADS [DEPTH]
//!
//! With DEPTH above 1 each request's latency is that of the batch it was
//! sent in.
//!
//! Prints one line: requests, requests per second, and latency
//! percentiles in microseconds.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use kinetio::net::TcpStream;

static STOP: AtomicBool = AtomicBool::new(false);
/// Latency histogram, merged from every connection: bucket `i` counts
/// requests that took between `i` and `i + 1` units of 10 microseconds.
static HISTOGRAM: Mutex<Vec<u64>> = Mutex::new(Vec::new());
const BUCKETS: usize = 100_000;

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

/// The length of the whole response whose head `buf` starts with, once
/// the head is complete.
fn response_len(buf: &[u8]) -> Option<usize> {
    let head = find(buf, b"\r\n\r\n")? + 4;
    let text = std::str::from_utf8(&buf[..head]).ok()?;
    let body = text
        .lines()
        .find_map(|line| {
            let (name, value) = line.split_once(':')?;
            name.eq_ignore_ascii_case("content-length")
                .then(|| value.trim().parse::<usize>().ok())?
        })
        .unwrap_or(0);
    Some(head + body)
}

async fn connection(addr: SocketAddr, request: &'static [u8], depth: usize) -> Vec<u64> {
    let mut histogram = vec![0u64; BUCKETS];
    let Ok(stream) = TcpStream::connect(addr).await else {
        eprintln!("connect failed");
        return histogram;
    };
    let _ = stream.set_nodelay(true);
    // Room for a whole batch of responses, since it is only read into.
    let mut buf = Vec::with_capacity(4096.max(512 * depth));
    // The length of one response; every response to the same path has it.
    let mut one = None;
    while !STOP.load(Ordering::Relaxed) {
        let start = Instant::now();
        if stream.write_all(request).await.0.is_err() {
            break;
        }
        buf.clear();
        loop {
            let (result, back) = stream.read(buf).await;
            buf = back;
            match result {
                Ok(n) if n > 0 => {}
                _ => return histogram,
            }
            if one.is_none() {
                one = response_len(&buf);
            }
            if one.is_some_and(|len| buf.len() >= len * depth) {
                break;
            }
        }
        let bucket = (start.elapsed().as_micros() / 10) as usize;
        histogram[bucket.min(BUCKETS - 1)] += depth as u64;
    }
    histogram
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let (addr, path, connections, seconds, threads, depth) = match args.as_slice() {
        [a, p, c, s, t] => (a, p, c, s, t, 1),
        [a, p, c, s, t, d] => (a, p, c, s, t, d.parse().expect("depth")),
        _ => {
            eprintln!("usage: load ADDR PATH CONNECTIONS SECONDS THREADS [DEPTH]");
            std::process::exit(2);
        }
    };
    let depth: usize = depth.max(1);
    let addr: SocketAddr = addr.parse().expect("address");
    let connections: usize = connections.parse().expect("connections");
    let seconds: u64 = seconds.parse().expect("seconds");
    let threads: usize = threads.parse().expect("threads");
    let request: &'static [u8] =
        format!("GET {path} HTTP/1.1\r\nhost: bench\r\naccept: */*\r\n\r\n")
            .repeat(depth)
            .into_bytes()
            .leak();
    *HISTOGRAM.lock().unwrap() = vec![0; BUCKETS];

    let timer = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_secs(seconds));
        STOP.store(true, Ordering::Relaxed);
    });
    // LOAD_SPIN_US=0 keeps an idle thread from polling, for when it shares
    // its CPU with the server.
    let spin = std::env::var("LOAD_SPIN_US")
        .ok()
        .and_then(|us| us.parse().ok())
        .unwrap_or(50);
    let spin = Duration::from_micros(spin);
    let started = Instant::now();
    kinetio::Builder::new()
        .workers(threads)
        .spin(spin)
        .run(move |core| async move {
            // Spread the connections over the cores.
            let share = connections / threads + usize::from(core < connections % threads);
            let tasks: Vec<_> = (0..share)
                .map(|_| kinetio::spawn(connection(addr, request, depth)))
                .collect();
            for task in tasks {
                if let Ok(histogram) = task.await {
                    let mut total = HISTOGRAM.lock().unwrap();
                    for (sum, count) in total.iter_mut().zip(histogram) {
                        *sum += count;
                    }
                }
            }
        })
        .expect("runtime");
    let elapsed = started.elapsed().as_secs_f64();
    timer.join().unwrap();

    let histogram = HISTOGRAM.lock().unwrap();
    let requests: u64 = histogram.iter().sum();
    let percentile = |p: f64| {
        let target = (requests as f64 * p) as u64;
        let mut seen = 0;
        for (bucket, count) in histogram.iter().enumerate() {
            seen += count;
            if seen >= target {
                return bucket * 10;
            }
        }
        BUCKETS * 10
    };
    println!(
        "requests={requests} rps={:.0} p50_us={} p99_us={} p999_us={}",
        requests as f64 / elapsed,
        percentile(0.50),
        percentile(0.99),
        percentile(0.999),
    );
}
