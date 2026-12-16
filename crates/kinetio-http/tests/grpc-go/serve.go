// The same program also serves: with "serve" as its argument it runs a
// grpc-go server of tachyon.test.Echo, for tachyon's own client to call.
// It prints the address it listens on, then serves until killed.
// With a second and third argument it serves TLS with that certificate
// and key.

package main

import (
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/wrapperspb"
)

func sayHandler(_ any, ctx context.Context, dec func(any) error, _ grpc.UnaryServerInterceptor) (any, error) {
	in := &wrapperspb.StringValue{}
	if err := dec(in); err != nil {
		return nil, err
	}
	switch v := in.GetValue(); v {
	case "fail":
		return nil, status.Error(codes.NotFound, "no such thing: ünï 100%")
	case "meta":
		md, _ := metadata.FromIncomingContext(ctx)
		return wrapperspb.String(fmt.Sprint(md.Get("x-token"))), nil
	case "slow":
		<-ctx.Done()
		return nil, ctx.Err()
	case "deadline":
		_, ok := ctx.Deadline()
		return wrapperspb.String(fmt.Sprint(ok)), nil
	default:
		// Report the trailing metadata path too.
		grpc.SetHeader(ctx, metadata.Pairs("x-served-by", "grpc-go"))
		return wrapperspb.String("hello " + v), nil
	}
}

func countHandler(_ any, stream grpc.ServerStream) error {
	in := &wrapperspb.Int32Value{}
	if err := stream.RecvMsg(in); err != nil {
		return err
	}
	if in.GetValue() < 0 {
		if err := stream.SendMsg(wrapperspb.Int32(0)); err != nil {
			return err
		}
		return status.Error(codes.OutOfRange, "negative count")
	}
	for i := int32(1); i <= in.GetValue(); i++ {
		if err := stream.SendMsg(wrapperspb.Int32(i)); err != nil {
			return err
		}
	}
	return nil
}

func sumHandler(_ any, stream grpc.ServerStream) error {
	var sum int64
	for {
		in := &wrapperspb.Int64Value{}
		err := stream.RecvMsg(in)
		if err == io.EOF {
			return stream.SendMsg(wrapperspb.Int64(sum))
		}
		if err != nil {
			return err
		}
		sum += in.GetValue()
	}
}

func chatHandler(_ any, stream grpc.ServerStream) error {
	for {
		in := &wrapperspb.StringValue{}
		err := stream.RecvMsg(in)
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		if err := stream.SendMsg(wrapperspb.String("echo " + in.GetValue())); err != nil {
			return err
		}
	}
}

var echoDesc = grpc.ServiceDesc{
	ServiceName: "tachyon.test.Echo",
	HandlerType: (*any)(nil),
	Methods:     []grpc.MethodDesc{{MethodName: "Say", Handler: sayHandler}},
	Streams: []grpc.StreamDesc{
		{StreamName: "Count", Handler: countHandler, ServerStreams: true},
		{StreamName: "Sum", Handler: sumHandler, ClientStreams: true},
		{StreamName: "Chat", Handler: chatHandler, ClientStreams: true, ServerStreams: true},
	},
}

func serve(args []string) {
	var opts []grpc.ServerOption
	if len(args) >= 2 {
		creds, err := credentials.NewServerTLSFromFile(args[0], args[1])
		must(err, "load certificate")
		opts = append(opts, grpc.Creds(creds))
	}
	opts = append(opts, grpc.ConnectionTimeout(10*time.Second))
	server := grpc.NewServer(opts...)
	server.RegisterService(&echoDesc, struct{}{})
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	must(err, "listen")
	fmt.Println(listener.Addr().String())
	os.Stdout.Sync()
	must(server.Serve(listener), "serve")
}
