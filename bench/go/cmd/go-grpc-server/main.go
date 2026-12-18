// grpc-go's side of the gRPC comparison: the helloworld Greeter.
// Usage: go-grpc-server PORT WORKERS
package main

import (
	"context"
	"net"
	"os"
	"runtime"
	"strconv"

	"google.golang.org/grpc"
	pb "google.golang.org/grpc/examples/helloworld/helloworld"

	bench "kinetio-http-bench/go"
)

type greeter struct {
	pb.UnimplementedGreeterServer
}

func (greeter) SayHello(_ context.Context, req *pb.HelloRequest) (*pb.HelloReply, error) {
	return &pb.HelloReply{Message: "Hello " + req.GetName()}, nil
}

func main() {
	port, workers := "50053", 2
	if len(os.Args) > 1 {
		port = os.Args[1]
	}
	if len(os.Args) > 2 {
		if n, err := strconv.Atoi(os.Args[2]); err == nil && n > 0 {
			workers = n
		}
	}
	runtime.GOMAXPROCS(workers)
	bench.ServeAllocCounts()

	lis, err := net.Listen("tcp", "127.0.0.1:"+port)
	if err != nil {
		panic(err)
	}
	s := grpc.NewServer()
	pb.RegisterGreeterServer(s, greeter{})
	if err := s.Serve(lis); err != nil {
		panic(err)
	}
}
