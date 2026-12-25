#!/usr/bin/env python3
"""Run kinetio-http and its competitors under the same load and print tables.

    cargo build --release
    python3 run.py [--seconds N] [--suite http1,h2,grpc] [--allocs]

Suites:

* http1: kinetio-http against hyper and axum, each on kinetio and on tokio,
  and Go's net/http, over HTTP/1.1, with the closed-loop
  load generator in src/bin/load.rs.
* h2: kinetio-http against axum (hyper) and Go's net/http over cleartext HTTP/2, with h2load.
* grpc: kinetio-http's gRPC server against tonic and grpc-go, unary helloworld.Greeter,
  with h2load sending a fixed gRPC request.

Each server gets cores 0-1 and two workers (kinetio-http) or two worker threads
(tokio); the load generator gets cores 2-3 and two threads. For each case
the table shows requests per second, latency percentiles, the server's CPU
time per request (user + system, from /proc) and its peak memory.

With --allocs every case is run a second time, shorter, with the servers'
counting allocator switched on, and heap allocations per request are
added to the table. Counting is never on during the timed runs.

Needs taskset, and h2load (nghttp2-client) for the h2 and grpc suites.
"""

import argparse
import os
import socket
import subprocess
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
BIN = os.path.join(HERE, "target", "release")
TICK = os.sysconf("SC_CLK_TCK")
SERVER_CPUS = "0,1"
LOAD_CPUS = "2,3"

# The body of a unary helloworld.Greeter/SayHello call: the 5 byte gRPC
# prefix and HelloRequest { name: "world" }.
GRPC_BODY = b"\x00\x00\x00\x00\x07\x0a\x05world"
GRPC_PATH = "/helloworld.Greeter/SayHello"

SUITES = {
    "http1": {
        "servers": [("kinetio-http", "kinetio-http-server", 18080),
                    ("hyper on kinetio", "hyper-server", 18083, {"RUNTIME": "kinetio"}),
                    ("axum on kinetio", "axum-server", 18084, {"RUNTIME": "kinetio"}),
                    ("hyper on tokio", "hyper-server", 18085),
                    ("axum on tokio", "axum-server", 18081),
                    ("go net/http", "go-http-server", 18082)],
        # (label, path, connections, streams per connection)
        # For http1 the streams column is the pipelining depth.
        "cases": [(p, p, c, 1) for p in ["/", "/json", "/hello/bench"] for c in [1, 64, 512]]
        + [("/", "/", 64, 16), ("/", "/", 512, 16)],
    },
    "h2": {
        "servers": [("kinetio-http", "kinetio-http-server", 18080), ("axum on tokio", "axum-server", 18081),
                    ("go net/http", "go-http-server", 18082)],
        "cases": [("/", "/", 1, 1), ("/", "/", 64, 1), ("/", "/", 64, 10),
                  ("/", "/", 512, 1), ("/json", "/json", 64, 10)],
    },
    "grpc": {
        "servers": [("kinetio-http", "kinetio-http-grpc-server", 18090), ("tonic", "tonic-server", 18091),
                    ("grpc-go", "go-grpc-server", 18092)],
        "cases": [("SayHello", GRPC_PATH, 1, 1), ("SayHello", GRPC_PATH, 64, 1),
                  ("SayHello", GRPC_PATH, 64, 10), ("SayHello", GRPC_PATH, 512, 1)],
    },
}


def cpu_seconds(pid):
    with open(f"/proc/{pid}/stat") as stat:
        fields = stat.read().rsplit(")", 1)[1].split()
    return (int(fields[11]) + int(fields[12])) / TICK


def peak_rss_mb(pid):
    with open(f"/proc/{pid}/status") as status:
        for line in status:
            if line.startswith("VmHWM"):
                return int(line.split()[1]) / 1024
    return 0.0


def wait_for(port):
    for _ in range(200):
        try:
            socket.create_connection(("127.0.0.1", port), timeout=1).close()
            return
        except OSError:
            time.sleep(0.05)
    raise SystemExit(f"nothing listening on {port}")


def load_http1(port, path, connections, seconds, depth=1):
    out = subprocess.run(
        ["taskset", "-c", LOAD_CPUS, os.path.join(BIN, "load"),
         f"127.0.0.1:{port}", path, str(connections), str(seconds), "2", str(depth)],
        capture_output=True, text=True, check=True).stdout
    r = dict(pair.split("=") for pair in out.split())
    return int(r["requests"]), float(r["rps"]), int(r["p50_us"]), int(r["p99_us"])


def percentile(sorted_values, p):
    if not sorted_values:
        return 0
    return sorted_values[min(len(sorted_values) - 1, int(len(sorted_values) * p))]


def load_h2(port, path, connections, streams, seconds, grpc):
    """h2load for `seconds`, after a second of warm-up; latency from its
    per-request log."""
    with tempfile.TemporaryDirectory() as tmp:
        log = os.path.join(tmp, "log")
        cmd = ["taskset", "-c", LOAD_CPUS, "h2load", "-t", str(min(2, connections)),
               "-c", str(connections), "-m", str(streams),
               "-D", str(seconds), "--warm-up-time", "1", "--log-file", log]
        if grpc:
            body = os.path.join(tmp, "body")
            with open(body, "wb") as f:
                f.write(GRPC_BODY)
            cmd += ["-d", body, "-H", "content-type: application/grpc",
                    "-H", "te: trailers"]
        cmd.append(f"http://127.0.0.1:{port}{path}")
        out = subprocess.run(cmd, capture_output=True, text=True, check=True).stdout
        done = failed = 0
        for line in out.splitlines():
            if line.startswith("requests:"):
                words = line.split()
                done = int(words[words.index("succeeded,") - 1])
                failed = int(words[words.index("failed,") - 1]) + \
                    int(words[words.index("errored,") - 1])
        if failed:
            raise SystemExit(f"{failed} requests failed:\n{out}")
        durations = []
        with open(log) as f:
            for line in f:
                fields = line.split()
                if len(fields) >= 3:
                    durations.append(int(fields[2]))
        durations.sort()
        return done, done / seconds, percentile(durations, 0.50), percentile(durations, 0.99)


def ask_allocs(server):
    server.stdin.write("\n")
    server.stdin.flush()
    line = server.stdout.readline()
    return int(line.strip().split("=")[1])


def run_case(suite, binary, port, path, connections, streams, seconds, count_allocs,
             extra_env=None):
    env = dict(os.environ, **(extra_env or {}))
    if count_allocs:
        env["BENCH_ALLOCS"] = "1"
    server = subprocess.Popen(
        ["taskset", "-c", SERVER_CPUS, os.path.join(BIN, binary), str(port), "2"],
        env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
    try:
        wait_for(port)

        def go(secs):
            if suite == "http1":
                return load_http1(port, path, connections, secs, streams)
            return load_h2(port, path, connections, streams, secs, suite == "grpc")

        go(2)  # Warm up.
        before_allocs = ask_allocs(server) if count_allocs else 0
        before = cpu_seconds(server.pid)
        requests, rps, p50, p99 = go(seconds)
        cpu = cpu_seconds(server.pid) - before
        allocs = (ask_allocs(server) - before_allocs) if count_allocs else 0
        return {
            "requests": requests, "rps": rps, "p50": p50, "p99": p99,
            "cpu_us": cpu / max(requests, 1) * 1e6,
            "rss": peak_rss_mb(server.pid),
            "allocs": allocs / max(requests, 1),
        }
    finally:
        server.kill()
        server.wait()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--seconds", type=int, default=10)
    parser.add_argument("--suite", default="http1,h2,grpc")
    parser.add_argument("--allocs", action="store_true")
    parser.add_argument("--servers", default="",
                        help="comma-separated server names to run (default: all)")
    parser.add_argument("--rounds", type=int, default=1,
                        help="runs per case, taken in turn; the table shows the "
                             "run with the median requests/s, and the range")
    parser.add_argument("--depth1", action="store_true",
                        help="leave out the cases with more than one stream or "
                             "pipelined request per connection")
    parser.add_argument("--no-spin-variant", action="store_true",
                        help="also run kinetio-http with idle polling off (idle_spin = 0)")
    args = parser.parse_args()

    for suite in args.suite.split(","):
        spec = SUITES[suite]
        print(f"\n### {suite}\n")
        extra = " Allocations per request |" if args.allocs else ""
        print("| Case | Connections | Streams | Server | Requests/s | p50 | p99 "
              f"| Server CPU per request | Peak memory |{extra}")
        print("|---|---|---|---|---|---|---|---|---|" + ("---|" if args.allocs else ""))
        servers = [(name, binary, port, env[0] if env else {})
                   for name, binary, port, *env in spec["servers"]
                   if not args.servers or name in args.servers.split(",")]
        if args.no_spin_variant:
            name, binary, port = spec["servers"][0][:3]
            servers.insert(1, (f"{name}, idle_spin 0", binary, port,
                               {"TACHYON_IDLE_SPIN_US": "0"}))
        for label, path, connections, streams in spec["cases"]:
            if args.depth1 and streams != 1:
                continue
            # One round of every server, then the next round, so that a slow
            # spell of the machine does not land on one server.
            runs = [[] for _ in servers]
            for _ in range(args.rounds):
                for (_, binary, port, env), results in zip(servers, runs):
                    results.append(run_case(suite, binary, port, path, connections,
                                            streams, args.seconds, False, env))
            for (name, binary, port, env), results in zip(servers, runs):
                results.sort(key=lambda r: r["rps"])
                r = results[len(results) // 2]
                spread = ""
                if args.rounds > 1:
                    spread = f" ({results[0]['rps'] / 1e3:.0f}k to {results[-1]['rps'] / 1e3:.0f}k)"
                cell = ""
                if args.allocs:
                    a = run_case(suite, binary, port, path, connections, streams,
                                 max(2, args.seconds // 3), True, env)
                    cell = f" {a['allocs']:.2f} |"
                print(f"| `{label}` | {connections} | {streams} | {name} "
                      f"| {int(r['rps']):,}{spread} | {r['p50']} µs | {r['p99']} µs "
                      f"| {r['cpu_us']:.2f} µs | {r['rss']:.1f} MB |{cell}",
                      flush=True)


if __name__ == "__main__":
    main()
