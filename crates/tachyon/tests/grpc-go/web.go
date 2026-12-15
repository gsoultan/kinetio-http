// With "web" as its first argument the program is a gRPC-Web client
// instead: connect-go, an independent implementation, calls a tachyon
// server over HTTP/1.1 with the gRPC-Web protocol.

package main

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/types/known/wrapperspb"
)

func web(base string) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	// HTTP/1.1 only: gRPC-Web is what lets gRPC cross it.
	httpClient := &http.Client{Transport: &http.Transport{ForceAttemptHTTP2: false}}
	for _, gzip := range []bool{false, true} {
		opts := []connect.ClientOption{connect.WithGRPCWeb()}
		if gzip {
			opts = append(opts, connect.WithSendGzip())
		}
		say := connect.NewClient[wrapperspb.StringValue, wrapperspb.StringValue](
			httpClient, base+svc+"Say", opts...)

		res, err := say.CallUnary(ctx, connect.NewRequest(wrapperspb.String("world")))
		must(err, "web say")
		if res.Msg.GetValue() != "hello world" {
			fail("web say: got %q", res.Msg.GetValue())
		}

		big := strings.Repeat("x", 1<<20)
		res, err = say.CallUnary(ctx, connect.NewRequest(wrapperspb.String(big)))
		must(err, "web say big")
		if res.Msg.GetValue() != "hello "+big {
			fail("web say big: got %d bytes", len(res.Msg.GetValue()))
		}

		_, err = say.CallUnary(ctx, connect.NewRequest(wrapperspb.String("fail")))
		var cerr *connect.Error
		if !errors.As(err, &cerr) || cerr.Code() != connect.CodeNotFound || cerr.Message() != "no such thing: ünï 100%" {
			fail("web say fail: got %v", err)
		}

		req := connect.NewRequest(wrapperspb.String("meta"))
		req.Header().Set("x-token", "s3cret")
		res, err = say.CallUnary(ctx, req)
		must(err, "web say meta")
		if res.Msg.GetValue() != "s3cret" {
			fail("web say meta: got %q", res.Msg.GetValue())
		}

		count := connect.NewClient[wrapperspb.Int32Value, wrapperspb.Int32Value](
			httpClient, base+svc+"Count", opts...)
		stream, err := count.CallServerStream(ctx, connect.NewRequest(wrapperspb.Int32(5)))
		must(err, "web count")
		want := int32(1)
		for stream.Receive() {
			if stream.Msg().GetValue() != want {
				fail("web count: want %d, got %d", want, stream.Msg().GetValue())
			}
			want++
		}
		must(stream.Err(), "web count end")
		if want != 6 {
			fail("web count: stopped at %d", want)
		}

		stream, err = count.CallServerStream(ctx, connect.NewRequest(wrapperspb.Int32(-1)))
		must(err, "web count -1")
		n := 0
		for stream.Receive() {
			n++
		}
		if !errors.As(stream.Err(), &cerr) || cerr.Code() != connect.CodeOutOfRange || n != 1 {
			fail("web count -1: %d messages, then %v", n, stream.Err())
		}
	}
	fmt.Println("PASS")
}
