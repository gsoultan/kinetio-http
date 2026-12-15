// An independent gRPC client (grpc-go) that exercises a tachyon server.
// Run by tests/grpc.rs with the server address and, to use TLS, the
// certificate to trust.
// Prints "PASS" and exits 0 when every check holds.
package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/encoding"
	"google.golang.org/grpc/encoding/gzip"
	healthpb "google.golang.org/grpc/health/grpc_health_v1"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/wrapperspb"
)

const svc = "/tachyon.test.Echo/"

// decompressed counts the messages this client has gunzipped, to show
// that the server really compresses.
var decompressed atomic.Int64

type countingGzip struct{ encoding.Compressor }

func (c countingGzip) Decompress(r io.Reader) (io.Reader, error) {
	decompressed.Add(1)
	return c.Compressor.Decompress(r)
}

func init() {
	encoding.RegisterCompressor(countingGzip{encoding.GetCompressor(gzip.Name)})
}

func fail(format string, args ...any) {
	fmt.Printf("FAIL: "+format+"\n", args...)
	os.Exit(1)
}

func must(err error, what string) {
	if err != nil {
		fail("%s: %v", what, err)
	}
}

func wantCode(err error, code codes.Code, what string) *status.Status {
	st, _ := status.FromError(err)
	if err == nil || st.Code() != code {
		fail("%s: want %v, got %v", what, code, err)
	}
	return st
}

func say(ctx context.Context, conn *grpc.ClientConn, text string, opts ...grpc.CallOption) (string, error) {
	out := &wrapperspb.StringValue{}
	err := conn.Invoke(ctx, svc+"Say", wrapperspb.String(text), out, opts...)
	return out.GetValue(), err
}

func main() {
	if len(os.Args) > 1 && os.Args[1] == "serve" {
		serve(os.Args[2:])
		return
	}
	if len(os.Args) > 2 && os.Args[1] == "web" {
		web(os.Args[2])
		return
	}
	// With a second argument, speak TLS and trust that certificate.
	creds := insecure.NewCredentials()
	target := os.Args[1]
	if len(os.Args) > 2 {
		var err error
		creds, err = credentials.NewClientTLSFromFile(os.Args[2], "localhost")
		must(err, "load certificate")
	}
	conn, err := grpc.NewClient(target, grpc.WithTransportCredentials(creds))
	must(err, "dial")
	defer conn.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	// Unary.
	got, err := say(ctx, conn, "world")
	must(err, "say")
	if got != "hello world" {
		fail("say: got %q", got)
	}

	// A status with a non-ASCII message, sent trailers-only.
	_, err = say(ctx, conn, "fail")
	if st := wantCode(err, codes.NotFound, "say fail"); st.Message() != "no such thing: ünï 100%" {
		fail("say fail: message %q", st.Message())
	}

	// Metadata reaches the handler.
	got, err = say(metadata.AppendToOutgoingContext(ctx, "x-token", "s3cret"), conn, "meta")
	must(err, "say meta")
	if got != "s3cret" {
		fail("say meta: got %q", got)
	}

	// Unknown method and unknown service.
	err = conn.Invoke(ctx, svc+"Nope", wrapperspb.String(""), &wrapperspb.StringValue{})
	wantCode(err, codes.Unimplemented, "unknown method")
	err = conn.Invoke(ctx, "/no.Such/Say", wrapperspb.String(""), &wrapperspb.StringValue{})
	wantCode(err, codes.Unimplemented, "unknown service")

	// A megabyte each way, through flow control.
	big := strings.Repeat("x", 1<<20)
	got, err = say(ctx, conn, big)
	must(err, "say big")
	if got != "hello "+big {
		fail("say big: got %d bytes", len(got))
	}

	// Over the server's message limit.
	_, err = say(ctx, conn, strings.Repeat("y", 5<<20))
	wantCode(err, codes.ResourceExhausted, "say huge")

	// Compressed requests are read, and large responses come back
	// compressed (the server sends gzip and this client accepts it).
	got, err = say(ctx, conn, "world", grpc.UseCompressor(gzip.Name))
	must(err, "say gzip")
	if got != "hello world" {
		fail("say gzip: got %q", got)
	}
	before := decompressed.Load()
	got, err = say(ctx, conn, big, grpc.UseCompressor(gzip.Name))
	must(err, "say gzip big")
	if got != "hello "+big {
		fail("say gzip big: got %d bytes", len(got))
	}
	if decompressed.Load() == before {
		fail("say gzip big: the response was not compressed")
	}

	// The message limit holds after decompression: five megabytes that
	// compress to a few kilobytes are still refused.
	_, err = say(ctx, conn, strings.Repeat("y", 5<<20), grpc.UseCompressor(gzip.Name))
	wantCode(err, codes.ResourceExhausted, "say gzip huge")

	// A deadline cancels the handler on the server.
	short, cancelShort := context.WithTimeout(ctx, 300*time.Millisecond)
	_, err = say(short, conn, "slow")
	cancelShort()
	wantCode(err, codes.DeadlineExceeded, "say slow")
	time.Sleep(300 * time.Millisecond)
	got, err = say(ctx, conn, "was-cancelled")
	must(err, "say was-cancelled")
	if got != "true" {
		fail("the slow handler was not cancelled: %q", got)
	}

	// Server streaming.
	stream, err := conn.NewStream(ctx, &grpc.StreamDesc{ServerStreams: true}, svc+"Count")
	must(err, "count")
	must(stream.SendMsg(wrapperspb.Int32(5)), "count send")
	must(stream.CloseSend(), "count close")
	for want := int32(1); want <= 5; want++ {
		out := &wrapperspb.Int32Value{}
		must(stream.RecvMsg(out), "count recv")
		if out.GetValue() != want {
			fail("count: want %d, got %d", want, out.GetValue())
		}
	}
	if err := stream.RecvMsg(&wrapperspb.Int32Value{}); err != io.EOF {
		fail("count: want EOF, got %v", err)
	}

	// A server stream that ends with an error after some messages.
	stream, err = conn.NewStream(ctx, &grpc.StreamDesc{ServerStreams: true}, svc+"Count")
	must(err, "count -1")
	must(stream.SendMsg(wrapperspb.Int32(-1)), "count -1 send")
	must(stream.CloseSend(), "count -1 close")
	must(stream.RecvMsg(&wrapperspb.Int32Value{}), "count -1 first")
	wantCode(stream.RecvMsg(&wrapperspb.Int32Value{}), codes.OutOfRange, "count -1 end")

	// Client streaming.
	stream, err = conn.NewStream(ctx, &grpc.StreamDesc{ClientStreams: true}, svc+"Sum")
	must(err, "sum")
	for i := int64(1); i <= 100; i++ {
		must(stream.SendMsg(wrapperspb.Int64(i)), "sum send")
	}
	must(stream.CloseSend(), "sum close")
	sum := &wrapperspb.Int64Value{}
	must(stream.RecvMsg(sum), "sum recv")
	if sum.GetValue() != 5050 {
		fail("sum: got %d", sum.GetValue())
	}

	// Bidirectional, one message at a time in each direction.
	stream, err = conn.NewStream(ctx, &grpc.StreamDesc{ClientStreams: true, ServerStreams: true}, svc+"Chat")
	must(err, "chat")
	for _, word := range []string{"a", "b", "c"} {
		must(stream.SendMsg(wrapperspb.String(word)), "chat send")
		out := &wrapperspb.StringValue{}
		must(stream.RecvMsg(out), "chat recv")
		if out.GetValue() != "echo "+word {
			fail("chat: got %q", out.GetValue())
		}
	}
	must(stream.CloseSend(), "chat close")
	if err := stream.RecvMsg(&wrapperspb.StringValue{}); err != io.EOF {
		fail("chat: want EOF, got %v", err)
	}

	// Many calls at once on one connection.
	var wg sync.WaitGroup
	errs := make(chan error, 200)
	for i := 0; i < 200; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			name := fmt.Sprintf("n%d", i)
			got, err := say(ctx, conn, name)
			if err == nil && got != "hello "+name {
				err = fmt.Errorf("got %q for %q", got, name)
			}
			errs <- err
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		must(err, "concurrent say")
	}

	// The standard health service, with the stock generated client.
	health := healthpb.NewHealthClient(conn)
	res, err := health.Check(ctx, &healthpb.HealthCheckRequest{})
	must(err, "health check")
	if res.GetStatus() != healthpb.HealthCheckResponse_SERVING {
		fail("health: %v", res.GetStatus())
	}
	_, err = health.Check(ctx, &healthpb.HealthCheckRequest{Service: "nope"})
	wantCode(err, codes.NotFound, "health unknown")

	watchCtx, cancelWatch := context.WithCancel(ctx)
	watch, err := health.Watch(watchCtx, &healthpb.HealthCheckRequest{Service: "db"})
	must(err, "watch")
	for _, step := range []struct {
		trigger string
		want    healthpb.HealthCheckResponse_ServingStatus
	}{
		{"", healthpb.HealthCheckResponse_SERVICE_UNKNOWN},
		{"db-up", healthpb.HealthCheckResponse_SERVING},
		{"db-down", healthpb.HealthCheckResponse_NOT_SERVING},
	} {
		if step.trigger != "" {
			_, err := say(ctx, conn, step.trigger)
			must(err, step.trigger)
		}
		res, err := watch.Recv()
		must(err, "watch recv")
		if res.GetStatus() != step.want {
			fail("watch: want %v, got %v", step.want, res.GetStatus())
		}
	}
	cancelWatch()
	_, err = watch.Recv()
	wantCode(err, codes.Canceled, "watch cancel")

	// The connection is still healthy after all of that.
	got, err = say(ctx, conn, "again")
	must(err, "say again")
	if got != "hello again" {
		fail("say again: got %q", got)
	}
	fmt.Println("PASS")
}
