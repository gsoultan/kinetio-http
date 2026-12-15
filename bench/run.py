#!/usr/bin/env python3
"""Run the tachyon and axum servers under the same load and print a table.

    cargo build --release && python3 run.py [SECONDS]

The server gets cores 0-1 and two workers; the load generator gets cores
2-3 and two threads. For each case it reports requests per second, latency,
and the server's CPU time per request (user + system, from /proc), which
is the figure least distorted by the load generator sharing the machine.
"""

import os
import socket
import subprocess
import sys
import time

SECONDS = sys.argv[1] if len(sys.argv) > 1 else "10"
BIN = os.path.join(os.path.dirname(os.path.abspath(__file__)), "target", "release")
TICK = os.sysconf("SC_CLK_TCK")
SERVERS = [("tachyon", "tachyon-server", 18080), ("axum", "axum-server", 18081)]
PATHS = ["/", "/json", "/hello/bench"]
CONNECTIONS = [1, 64, 512]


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


def load(port, path, connections, seconds):
    out = subprocess.run(
        ["taskset", "-c", "2,3", os.path.join(BIN, "load"),
         f"127.0.0.1:{port}", path, str(connections), seconds, "2"],
        capture_output=True, text=True, check=True).stdout
    return dict(pair.split("=") for pair in out.split())


print("| Route | Connections | Server | Requests/s | p50 | p99 | Server CPU per request | Peak memory |")
print("|---|---|---|---|---|---|---|---|")
for path in PATHS:
    for connections in CONNECTIONS:
        for name, binary, port in SERVERS:
            server = subprocess.Popen(
                ["taskset", "-c", "0,1", os.path.join(BIN, binary), str(port), "2"])
            try:
                wait_for(port)
                load(port, path, connections, "2")  # Warm up.
                before = cpu_seconds(server.pid)
                result = load(port, path, connections, SECONDS)
                cpu = cpu_seconds(server.pid) - before
                requests = int(result["requests"])
                print(f"| `{path}` | {connections} | {name} | {int(result['rps']):,} "
                      f"| {result['p50_us']} µs | {result['p99_us']} µs "
                      f"| {cpu / requests * 1e6:.2f} µs | {peak_rss_mb(server.pid):.1f} MB |",
                      flush=True)
            finally:
                server.kill()
                server.wait()
