#!/bin/sh
# Builds the Go servers (net/http and grpc-go) next to the Rust ones, where
# run.py looks for them.
set -e
cd "$(dirname "$0")/go"
go build -trimpath -o ../target/release/ ./cmd/...
