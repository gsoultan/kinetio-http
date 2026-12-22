// An independent client for the code tachyon-build generates. It compiles
// the same .proto files with protocompile, builds messages dynamically,
// and calls a tachyon server through grpc-go: every field type of
// kitchen.Sink must survive a round trip through the generated Rust, and
// all four call shapes of routeguide.RouteGuide must behave.
// Prints "PASS" and exits 0 when every check holds.
package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/bufbuild/protocompile"
	"github.com/bufbuild/protocompile/linker"
	"google.golang.org/genproto/googleapis/rpc/errdetails"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	reflectionpb "google.golang.org/grpc/reflection/grpc_reflection_v1"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protodesc"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/types/descriptorpb"
	"google.golang.org/protobuf/types/dynamicpb"
	"google.golang.org/protobuf/types/known/emptypb"
)

func fail(format string, args ...any) {
	fmt.Printf("FAIL: "+format+"\n", args...)
	os.Exit(1)
}

func must(err error, what string) {
	if err != nil {
		fail("%s: %v", what, err)
	}
}

// scalar returns a value for a non-message field, varied by n.
func scalar(fd protoreflect.FieldDescriptor, n int) protoreflect.Value {
	switch fd.Kind() {
	case protoreflect.BoolKind:
		return protoreflect.ValueOfBool(n%2 == 0)
	case protoreflect.EnumKind:
		values := fd.Enum().Values()
		return protoreflect.ValueOfEnum(values.Get((n + 1) % values.Len()).Number())
	case protoreflect.Int32Kind, protoreflect.Sint32Kind, protoreflect.Sfixed32Kind:
		return protoreflect.ValueOfInt32(int32(-1000*n - 7))
	case protoreflect.Int64Kind, protoreflect.Sint64Kind, protoreflect.Sfixed64Kind:
		return protoreflect.ValueOfInt64(-1<<40 - int64(n))
	case protoreflect.Uint32Kind, protoreflect.Fixed32Kind:
		return protoreflect.ValueOfUint32(4000000000 - uint32(n))
	case protoreflect.Uint64Kind, protoreflect.Fixed64Kind:
		return protoreflect.ValueOfUint64(1<<63 + uint64(n))
	case protoreflect.FloatKind:
		return protoreflect.ValueOfFloat32(1.5 + float32(n))
	case protoreflect.DoubleKind:
		return protoreflect.ValueOfFloat64(-2.25e100 + float64(n))
	case protoreflect.StringKind:
		return protoreflect.ValueOfString(fmt.Sprintf("héllo %d", n))
	case protoreflect.BytesKind:
		return protoreflect.ValueOfBytes([]byte{0, byte(n), 255})
	}
	fail("unexpected kind %v", fd.Kind())
	return protoreflect.Value{}
}

// fill sets every field of m outside oneofs, recursing into messages
// until depth runs out.
func fill(m protoreflect.Message, depth int) {
	fields := m.Descriptor().Fields()
	for i := 0; i < fields.Len(); i++ {
		fd := fields.Get(i)
		if fd.ContainingOneof() != nil && !fd.HasOptionalKeyword() {
			continue
		}
		switch {
		case fd.IsMap():
			mp := m.Mutable(fd).Map()
			for n := 0; n < 2; n++ {
				key := scalar(fd.MapKey(), n).MapKey()
				if fd.MapValue().Kind() == protoreflect.MessageKind {
					v := mp.NewValue()
					if depth > 0 {
						fill(v.Message(), depth-1)
					}
					mp.Set(key, v)
				} else {
					mp.Set(key, scalar(fd.MapValue(), n))
				}
			}
		case fd.IsList():
			list := m.Mutable(fd).List()
			for n := 0; n < 3; n++ {
				if fd.Kind() == protoreflect.MessageKind {
					v := list.NewElement()
					if depth > 0 {
						fill(v.Message(), depth-1)
					}
					list.Append(v)
				} else {
					list.Append(scalar(fd, n))
				}
			}
		case fd.Kind() == protoreflect.MessageKind:
			if depth > 0 {
				fill(m.Mutable(fd).Message(), depth-1)
			}
		default:
			m.Set(fd, scalar(fd, 1))
		}
	}
}

type harness struct {
	conn  *grpc.ClientConn
	files linker.Files
}

func (h *harness) message(name string) protoreflect.MessageDescriptor {
	d, err := h.files.AsResolver().FindDescriptorByName(protoreflect.FullName(name))
	must(err, "find "+name)
	md, ok := d.(protoreflect.MessageDescriptor)
	if !ok {
		fail("%s is not a message", name)
	}
	return md
}

func (h *harness) new(name string) *dynamicpb.Message {
	return dynamicpb.NewMessage(h.message(name))
}

func (h *harness) echo(ctx context.Context, in *dynamicpb.Message, what string) {
	out := h.new("kitchen.Sink")
	must(h.conn.Invoke(ctx, "/kitchen.Kitchen/Echo", in, out), what)
	if !proto.Equal(in, out) {
		fail("%s: echoed message differs\n sent: %v\n got:  %v", what, in, out)
	}
}

func main() {
	if len(os.Args) == 4 && os.Args[1] == "connect" {
		connectMain(os.Args[2], os.Args[3])
		return
	}
	target, protoDir := os.Args[1], os.Args[2]
	compiler := protocompile.Compiler{
		Resolver: protocompile.WithStandardImports(&protocompile.SourceResolver{
			ImportPaths: []string{protoDir},
		}),
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	compiled, err := compiler.Compile(ctx, "kitchen.proto", "routeguide.proto", "nested/common.proto")
	must(err, "compile protos")
	h := &harness{files: compiled}
	conn, err := grpc.NewClient(target, grpc.WithTransportCredentials(insecure.NewCredentials()))
	must(err, "dial")
	h.conn = conn

	// Every field set, and each oneof variant in turn.
	sink := h.message("kitchen.Sink")
	choice := sink.Oneofs().ByName("choice")
	for i := 0; i < choice.Fields().Len(); i++ {
		in := h.new("kitchen.Sink")
		fill(in, 2)
		fd := choice.Fields().Get(i)
		if fd.Kind() == protoreflect.MessageKind {
			fill(in.Mutable(fd).Message(), 1)
		} else {
			in.Set(fd, scalar(fd, 3))
		}
		h.echo(ctx, in, "echo with "+string(fd.Name()))
	}
	// Explicit presence: an optional field set to zero is still sent.
	zero := h.new("kitchen.Sink")
	zero.Set(sink.Fields().ByName("maybe"), protoreflect.ValueOfInt32(0))
	h.echo(ctx, zero, "echo optional zero")
	h.echo(ctx, h.new("kitchen.Sink"), "echo empty")
	must(conn.Invoke(ctx, "/kitchen.Kitchen/Ping", &emptypb.Empty{}, &emptypb.Empty{}), "ping")

	// The handler's header and trailers, and an error with a detail.
	var header, trailer metadata.MD
	failing := h.new("kitchen.Sink")
	failing.Set(sink.Fields().ByName("f_string"), protoreflect.ValueOfString("fail"))
	err = conn.Invoke(ctx, "/kitchen.Kitchen/Echo", failing, h.new("kitchen.Sink"), grpc.Header(&header), grpc.Trailer(&trailer))
	st := status.Convert(err)
	if st.Code() != codes.FailedPrecondition || st.Message() != "asked to fail" {
		fail("failing echo: %v", err)
	}
	if details := st.Details(); len(details) != 1 {
		fail("failing echo details: %v", details)
	} else if info, ok := details[0].(*errdetails.ErrorInfo); !ok || info.Reason != "FAIL" || info.Domain != "kitchen" {
		fail("failing echo detail: %v", details[0])
	}
	// Nothing was sent before the error, so the response is trailers
	// only, and the header travels with the trailers.
	if fmt.Sprint(trailer.Get("x-echo-len"), trailer.Get("x-trailer")) != "[4] [done twice]" {
		fail("failing echo metadata: %v %v", header, trailer)
	}
	header, trailer = nil, nil
	must(conn.Invoke(ctx, "/kitchen.Kitchen/Echo", zero, h.new("kitchen.Sink"), grpc.Header(&header), grpc.Trailer(&trailer)), "echo metadata")
	if fmt.Sprint(header.Get("x-echo-len"), trailer.Get("x-trailer")) != "[0] [done twice]" {
		fail("echo metadata: %v %v", header, trailer)
	}

	// RouteGuide: the server answers from the request alone.
	point := func(lat, lng int32) *dynamicpb.Message {
		p := h.new("routeguide.Point")
		p.Set(p.Descriptor().Fields().ByName("latitude"), protoreflect.ValueOfInt32(lat))
		p.Set(p.Descriptor().Fields().ByName("longitude"), protoreflect.ValueOfInt32(lng))
		return p
	}
	feature := h.new("routeguide.Feature")
	must(conn.Invoke(ctx, "/routeguide.RouteGuide/GetFeature", point(10, -20), feature), "GetFeature")
	if got := feature.Get(feature.Descriptor().Fields().ByName("name")).String(); got != "10,-20" {
		fail("GetFeature name: %q", got)
	}

	rect := h.new("routeguide.Rectangle")
	rect.Set(rect.Descriptor().Fields().ByName("lo"), protoreflect.ValueOfMessage(point(1, 1)))
	rect.Set(rect.Descriptor().Fields().ByName("hi"), protoreflect.ValueOfMessage(point(3, 1)))
	stream, err := conn.NewStream(ctx, &grpc.StreamDesc{ServerStreams: true}, "/routeguide.RouteGuide/ListFeatures")
	must(err, "ListFeatures")
	must(stream.SendMsg(rect), "ListFeatures send")
	must(stream.CloseSend(), "ListFeatures close")
	var names []string
	for {
		f := h.new("routeguide.Feature")
		if err := stream.RecvMsg(f); err == io.EOF {
			break
		} else {
			must(err, "ListFeatures recv")
		}
		names = append(names, f.Get(f.Descriptor().Fields().ByName("name")).String())
	}
	if fmt.Sprint(names) != "[1,1 2,1 3,1]" {
		fail("ListFeatures: %v", names)
	}

	stream, err = conn.NewStream(ctx, &grpc.StreamDesc{ClientStreams: true}, "/routeguide.RouteGuide/RecordRoute")
	must(err, "RecordRoute")
	for i := int32(0); i < 5; i++ {
		must(stream.SendMsg(point(i, i)), "RecordRoute send")
	}
	must(stream.CloseSend(), "RecordRoute close")
	summary := h.new("routeguide.RouteSummary")
	must(stream.RecvMsg(summary), "RecordRoute recv")
	if got := summary.Get(summary.Descriptor().Fields().ByName("point_count")).Int(); got != 5 {
		fail("RecordRoute point_count: %d", got)
	}

	stream, err = conn.NewStream(ctx, &grpc.StreamDesc{ClientStreams: true, ServerStreams: true}, "/routeguide.RouteGuide/RouteChat")
	must(err, "RouteChat")
	for _, text := range []string{"a", "bc", "def"} {
		note := h.new("routeguide.RouteNote")
		note.Set(note.Descriptor().Fields().ByName("message"), protoreflect.ValueOfString(text))
		must(stream.SendMsg(note), "RouteChat send")
		back := h.new("routeguide.RouteNote")
		must(stream.RecvMsg(back), "RouteChat recv")
		if got := back.Get(back.Descriptor().Fields().ByName("message")).String(); got != "re: "+text {
			fail("RouteChat: %q", got)
		}
	}
	must(stream.CloseSend(), "RouteChat close")
	if err := stream.RecvMsg(h.new("routeguide.RouteNote")); err != io.EOF {
		fail("RouteChat end: %v", err)
	}
	checkReflection(ctx, h, compiled)
	fmt.Println("PASS")
}

// checkReflection asks the server for its descriptors and compares them
// with protocompile's, then echoes a message built from them alone.
func checkReflection(ctx context.Context, h *harness, compiled linker.Files) {
	client := reflectionpb.NewServerReflectionClient(h.conn)
	stream, err := client.ServerReflectionInfo(ctx)
	must(err, "reflection")
	ask := func(req *reflectionpb.ServerReflectionRequest) *reflectionpb.ServerReflectionResponse {
		must(stream.Send(req), "reflection send")
		resp, err := stream.Recv()
		must(err, "reflection recv")
		if e := resp.GetErrorResponse(); e != nil {
			fail("reflection error: %v", e)
		}
		return resp
	}
	list := ask(&reflectionpb.ServerReflectionRequest{MessageRequest: &reflectionpb.ServerReflectionRequest_ListServices{}})
	var services []string
	for _, s := range list.GetListServicesResponse().GetService() {
		services = append(services, s.GetName())
	}
	if !slices.Contains(services, "routeguide.RouteGuide") || !slices.Contains(services, "kitchen.Kitchen") {
		fail("list services: %v", services)
	}
	for _, symbol := range []string{"kitchen.Sink.Inner.Deeper", "routeguide.RouteGuide.GetFeature", "kitchen.common.COLOR_RED"} {
		resp := ask(&reflectionpb.ServerReflectionRequest{MessageRequest: &reflectionpb.ServerReflectionRequest_FileContainingSymbol{FileContainingSymbol: symbol}})
		if len(resp.GetFileDescriptorResponse().GetFileDescriptorProto()) == 0 {
			fail("no file for %s", symbol)
		}
	}
	resp := ask(&reflectionpb.ServerReflectionRequest{MessageRequest: &reflectionpb.ServerReflectionRequest_FileContainingSymbol{FileContainingSymbol: "kitchen.Sink"}})
	set := &descriptorpb.FileDescriptorSet{}
	for _, raw := range resp.GetFileDescriptorResponse().GetFileDescriptorProto() {
		fd := &descriptorpb.FileDescriptorProto{}
		must(proto.Unmarshal(raw, fd), "decode descriptor")
		set.File = append(set.File, fd)
	}
	files, err := protodesc.NewFiles(set)
	must(err, "build reflected files")
	for _, f := range set.File {
		if strings.HasPrefix(f.GetName(), "google/") {
			continue
		}
		want := protodesc.ToFileDescriptorProto(compiled.FindFileByPath(f.GetName()))
		want.Options, want.SourceCodeInfo = nil, nil
		if !proto.Equal(want, f) {
			fail("descriptor of %s differs\n want: %v\n got:  %v", f.GetName(), want, f)
		}
	}
	d, err := files.FindDescriptorByName("kitchen.Sink")
	must(err, "find reflected kitchen.Sink")
	in := dynamicpb.NewMessage(d.(protoreflect.MessageDescriptor))
	fill(in, 2)
	out := dynamicpb.NewMessage(d.(protoreflect.MessageDescriptor))
	must(h.conn.Invoke(ctx, "/kitchen.Kitchen/Echo", in, out), "echo with reflected descriptors")
	if !proto.Equal(in, out) {
		fail("echo with reflected descriptors differs")
	}
}
