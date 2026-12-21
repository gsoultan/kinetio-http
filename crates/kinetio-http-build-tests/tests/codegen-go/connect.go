// The Connect half: connect-go calls the same generated services over the
// Connect protocol, and over gRPC and gRPC-Web, with protobuf and with
// JSON, over HTTP/1.1 and h2c, by POST and by GET, and every call shape. Run as `client connect URL DIR`.
package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"connectrpc.com/connect"
	"github.com/bufbuild/protocompile"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/genproto/googleapis/rpc/errdetails"
	"google.golang.org/protobuf/types/dynamicpb"
	"google.golang.org/protobuf/types/known/anypb"
	"google.golang.org/protobuf/types/known/durationpb"
	"google.golang.org/protobuf/types/known/emptypb"
	"google.golang.org/protobuf/types/known/structpb"
	"google.golang.org/protobuf/types/known/timestamppb"
)

// jsonSafe replaces what protojson cannot write: a google.protobuf.Value
// with nothing set, timestamps outside years 1 to 9999, and an Any of a
// type it cannot resolve (it holds one of a few well-known types instead,
// some with JSON forms of their own and some without).
func jsonSafe(m protoreflect.Message, n int) {
	switch m.Descriptor().FullName() {
	case "google.protobuf.Any":
		var held proto.Message
		switch n % 4 {
		case 0:
			held = durationpb.New(1500*time.Millisecond + time.Duration(n))
		case 1:
			held = &errdetails.ErrorInfo{Reason: "R", Domain: fmt.Sprint("d", n)}
		case 2:
			held = &emptypb.Empty{}
		default:
			inner, err := anypb.New(timestamppb.New(time.Unix(int64(n), 0).UTC()))
			must(err, "any")
			held = inner
		}
		outer, err := anypb.New(held)
		must(err, "any")
		copyInto(m, outer)
		return
	case "google.protobuf.Value":
		kind := m.Descriptor().Oneofs().ByName("kind")
		if m.WhichOneof(kind) == nil {
			list, _ := structpb.NewValue([]any{1.5, "two", nil, true, map[string]any{"k": false}})
			copyInto(m, list)
		}
		return
	case "google.protobuf.Timestamp":
		copyInto(m, timestamppb.New(time.Unix(1_700_000_000+int64(n), 123_000_000).UTC()))
		return
	}
	m.Range(func(fd protoreflect.FieldDescriptor, v protoreflect.Value) bool {
		switch {
		case fd.IsMap() && fd.MapValue().Kind() == protoreflect.MessageKind:
			v.Map().Range(func(_ protoreflect.MapKey, e protoreflect.Value) bool {
				jsonSafe(e.Message(), n)
				return true
			})
		case fd.IsList() && fd.Kind() == protoreflect.MessageKind:
			for i := 0; i < v.List().Len(); i++ {
				jsonSafe(v.List().Get(i).Message(), n+i)
			}
		case !fd.IsList() && !fd.IsMap() && fd.Kind() == protoreflect.MessageKind:
			jsonSafe(v.Message(), n)
		}
		return true
	})
}

// copyInto replaces dst's contents with src's, through the wire format,
// since the two may come from different descriptor pools.
func copyInto(dst protoreflect.Message, src proto.Message) {
	raw, err := proto.Marshal(src)
	must(err, "marshal")
	dst.Range(func(fd protoreflect.FieldDescriptor, _ protoreflect.Value) bool {
		dst.Clear(fd)
		return true
	})
	must(proto.UnmarshalOptions{Merge: true}.Unmarshal(raw, dst.Interface()), "unmarshal")
}

type connectHarness struct {
	*harness
	base   string
	client *http.Client
	opts   []connect.ClientOption
	what   string
}

func (c *connectHarness) method(service, name string) protoreflect.MethodDescriptor {
	d, err := c.files.AsResolver().FindDescriptorByName(protoreflect.FullName(service + "." + name))
	must(err, "find method "+name)
	md, ok := d.(protoreflect.MethodDescriptor)
	if !ok {
		fail("%s is not a method", name)
	}
	return md
}

func (c *connectHarness) client_(service, name string, extra ...connect.ClientOption) *connect.Client[dynamicpb.Message, dynamicpb.Message] {
	return c.clientAt(service, name, name, extra...)
}

// clientAt calls service/path with the schema of service.name.
func (c *connectHarness) clientAt(service, name, path string, extra ...connect.ClientOption) *connect.Client[dynamicpb.Message, dynamicpb.Message] {
	md := c.method(service, name)
	opts := append([]connect.ClientOption{
		connect.WithSchema(md),
		connect.WithResponseInitializer(func(spec connect.Spec, message any) error {
			dynamic, ok := message.(*dynamicpb.Message)
			if !ok {
				return fmt.Errorf("unexpected message type %T", message)
			}
			*dynamic = *dynamicpb.NewMessage(spec.Schema.(protoreflect.MethodDescriptor).Output())
			return nil
		}),
	}, c.opts...)
	opts = append(opts, extra...)
	return connect.NewClient[dynamicpb.Message, dynamicpb.Message](
		c.client, c.base+"/"+service+"/"+path, opts...)
}

func (c *connectHarness) echo(ctx context.Context, in *dynamicpb.Message, what string, extra ...connect.ClientOption) {
	res, err := c.client_("kitchen.Kitchen", "Echo", extra...).CallUnary(ctx, connect.NewRequest(in))
	must(err, c.what+": "+what)
	if !proto.Equal(in, res.Msg) {
		fail("%s: %s: echoed message differs\n sent: %v\n got:  %v", c.what, what, in, res.Msg)
	}
	length := len(in.Get(in.Descriptor().Fields().ByName("f_string")).String())
	checkMeta(c.what+": "+what, res.Header(), res.Trailer(), length)
}

// checkMeta checks the header and trailers Echo adds.
func checkMeta(what string, header, trailer http.Header, length int) {
	if got := header.Get("x-echo-len"); got != fmt.Sprint(length) {
		fail("%s: header x-echo-len: %q in %v", what, got, header)
	}
	if got := trailer.Values("x-trailer"); fmt.Sprint(got) != "[done twice]" {
		fail("%s: trailer x-trailer: %q in %v", what, got, trailer)
	}
}

// checkFailure checks the error Echo returns when asked to fail.
func checkFailure(what string, err error) {
	var ce *connect.Error
	if !errors.As(err, &ce) || ce.Code() != connect.CodeFailedPrecondition || ce.Message() != "asked to fail" {
		fail("%s: %v", what, err)
	}
	if len(ce.Details()) != 1 || ce.Details()[0].Type() != "google.rpc.ErrorInfo" {
		fail("%s: details %v", what, ce.Details())
	}
	value, err := ce.Details()[0].Value()
	must(err, what+": detail")
	if info, ok := value.(*errdetails.ErrorInfo); !ok || info.Reason != "FAIL" || info.Domain != "kitchen" {
		fail("%s: detail %v", what, value)
	}
	if got := ce.Meta().Values("x-trailer"); fmt.Sprint(got) != "[done twice]" {
		fail("%s: trailer x-trailer: %q in %v", what, got, ce.Meta())
	}
}

// failures calls Echo and EchoTwice asking them to fail, and EchoTwice
// to succeed.
func (c *connectHarness) failures(ctx context.Context) {
	failing := c.new("kitchen.Sink")
	failing.Set(failing.Descriptor().Fields().ByName("f_string"), protoreflect.ValueOfString("fail"))
	_, err := c.client_("kitchen.Kitchen", "Echo").CallUnary(ctx, connect.NewRequest(failing))
	checkFailure(c.what+": failing echo", err)
	var ce *connect.Error
	if errors.As(err, &ce) && ce.Meta().Get("x-echo-len") != "4" {
		fail("%s: failing echo header: %v", c.what, ce.Meta())
	}

	for _, fails := range []bool{false, true} {
		in := c.new("kitchen.Sink")
		if fails {
			in = failing
		}
		stream, err := c.client_("kitchen.Kitchen", "EchoTwice").CallServerStream(ctx, connect.NewRequest(in))
		must(err, c.what+": EchoTwice")
		var got []string
		for stream.Receive() {
			got = append(got, stream.Msg().Get(in.Descriptor().Fields().ByName("f_string")).String())
		}
		what := fmt.Sprintf("%s: EchoTwice (failing %v)", c.what, fails)
		if fails {
			if fmt.Sprint(got) != "[first]" {
				fail("%s: %v", what, got)
			}
			checkFailure(what, stream.Err())
		} else {
			must(stream.Err(), what)
			if fmt.Sprint(got) != "[first ]" {
				fail("%s: %q", what, got)
			}
			checkMeta(what, stream.ResponseHeader(), stream.ResponseTrailer(), len("first"))
		}
		must(stream.Close(), what+": close")
	}
}

func (c *connectHarness) run(ctx context.Context, json bool) {
	sink := c.message("kitchen.Sink")
	choice := sink.Oneofs().ByName("choice")
	for i := 0; i < choice.Fields().Len(); i++ {
		in := c.new("kitchen.Sink")
		fill(in, 2)
		fd := choice.Fields().Get(i)
		if fd.Kind() == protoreflect.MessageKind {
			fill(in.Mutable(fd).Message(), 1)
		} else {
			in.Set(fd, scalar(fd, 3))
		}
		if json {
			jsonSafe(in, i)
		}
		c.echo(ctx, in, "echo with "+string(fd.Name()))
		c.echo(ctx, in, "echo gzip with "+string(fd.Name()), connect.WithSendGzip())
	}
	zero := c.new("kitchen.Sink")
	zero.Set(sink.Fields().ByName("maybe"), protoreflect.ValueOfInt32(0))
	c.echo(ctx, zero, "echo optional zero")
	c.echo(ctx, c.new("kitchen.Sink"), "echo empty")
	c.failures(ctx)
	if json {
		odd := c.new("kitchen.Sink")
		fields := sink.Fields()
		odd.Set(fields.ByName("f_double"), protoreflect.ValueOfFloat64(1e-300))
		odd.Set(fields.ByName("f_float"), protoreflect.ValueOfFloat32(-3.4e38))
		odd.Set(fields.ByName("f_string"), protoreflect.ValueOfString("quote \" slash \\ nl \n tab \t nul \x00 emoji 😀"))
		odd.Set(fields.ByName("f_bytes"), protoreflect.ValueOfBytes([]byte{0xfb, 0xff, 0x00}))
		c.echo(ctx, odd, "echo awkward values")
	}

	point := func(lat, lng int32) *dynamicpb.Message {
		p := c.new("routeguide.Point")
		p.Set(p.Descriptor().Fields().ByName("latitude"), protoreflect.ValueOfInt32(lat))
		p.Set(p.Descriptor().Fields().ByName("longitude"), protoreflect.ValueOfInt32(lng))
		return p
	}
	for _, get := range []bool{false, true} {
		var extra []connect.ClientOption
		if get {
			extra = []connect.ClientOption{connect.WithHTTPGet(), connect.WithIdempotency(connect.IdempotencyNoSideEffects)}
		}
		res, err := c.client_("routeguide.RouteGuide", "GetFeature", extra...).CallUnary(ctx, connect.NewRequest(point(10, -20)))
		must(err, fmt.Sprintf("%s: GetFeature (GET %v)", c.what, get))
		if got := res.Msg.Get(res.Msg.Descriptor().Fields().ByName("name")).String(); got != "10,-20" {
			fail("%s: GetFeature name: %q", c.what, got)
		}
	}

	rect := c.new("routeguide.Rectangle")
	rect.Set(rect.Descriptor().Fields().ByName("lo"), protoreflect.ValueOfMessage(point(1, 1)))
	rect.Set(rect.Descriptor().Fields().ByName("hi"), protoreflect.ValueOfMessage(point(3, 1)))
	stream, err := c.client_("routeguide.RouteGuide", "ListFeatures").CallServerStream(ctx, connect.NewRequest(rect))
	must(err, c.what+": ListFeatures")
	var names []string
	for stream.Receive() {
		f := stream.Msg()
		names = append(names, f.Get(f.Descriptor().Fields().ByName("name")).String())
	}
	must(stream.Err(), c.what+": ListFeatures end")
	must(stream.Close(), c.what+": ListFeatures close")
	if fmt.Sprint(names) != "[1,1 2,1 3,1]" {
		fail("%s: ListFeatures: %v", c.what, names)
	}

	record := c.client_("routeguide.RouteGuide", "RecordRoute").CallClientStream(ctx)
	for i := int32(0); i < 5; i++ {
		must(record.Send(point(i, i)), c.what+": RecordRoute send")
	}
	summary, err := record.CloseAndReceive()
	must(err, c.what+": RecordRoute")
	if got := summary.Msg.Get(summary.Msg.Descriptor().Fields().ByName("point_count")).Int(); got != 5 {
		fail("%s: RecordRoute point_count: %d", c.what, got)
	}

	_, err = c.clientAt("routeguide.RouteGuide", "GetFeature", "NoSuchMethod").CallUnary(ctx, connect.NewRequest(point(1, 2)))
	if connect.CodeOf(err) != connect.CodeUnimplemented {
		fail("%s: unknown method: %v", c.what, err)
	}
}

// chat runs the bidirectional call, which needs HTTP/2.
func (c *connectHarness) chat(ctx context.Context) {
	chat := c.client_("routeguide.RouteGuide", "RouteChat").CallBidiStream(ctx)
	for _, text := range []string{"a", "bc", "def"} {
		note := c.new("routeguide.RouteNote")
		note.Set(note.Descriptor().Fields().ByName("message"), protoreflect.ValueOfString(text))
		must(chat.Send(note), c.what+": RouteChat send")
		back, err := chat.Receive()
		must(err, c.what+": RouteChat recv")
		if got := back.Get(back.Descriptor().Fields().ByName("message")).String(); got != "re: "+text {
			fail("%s: RouteChat: %q", c.what, got)
		}
	}
	must(chat.CloseRequest(), c.what+": RouteChat close")
	if _, err := chat.Receive(); !errors.Is(err, io.EOF) {
		fail("%s: RouteChat end: %v", c.what, err)
	}
	must(chat.CloseResponse(), c.what+": RouteChat close response")
}

// raw checks the bytes on the wire for a few requests made by hand.
func raw(base string) {
	post := func(path, contentType, body string) (*http.Response, string) {
		req, err := http.NewRequest(http.MethodPost, base+path, strings.NewReader(body))
		must(err, "request")
		req.Header.Set("content-type", contentType)
		req.Header.Set("connect-protocol-version", "1")
		res, err := http.DefaultClient.Do(req)
		must(err, "POST "+path)
		defer res.Body.Close()
		got, err := io.ReadAll(res.Body)
		must(err, "read "+path)
		return res, string(got)
	}
	res, body := post("/routeguide.RouteGuide/GetFeature", "application/json", `{"latitude":1,"longitude":"2"}`)
	if res.StatusCode != 200 || res.Header.Get("content-type") != "application/json" ||
		body != `{"name":"1,2","location":{"latitude":1,"longitude":2}}` {
		fail("raw JSON: %d %v %s", res.StatusCode, res.Header, body)
	}
	if res.ContentLength != int64(len(body)) || len(res.TransferEncoding) != 0 {
		fail("raw JSON is not sent with a length: %v %v", res.ContentLength, res.TransferEncoding)
	}
	res, body = post("/routeguide.RouteGuide/GetFeature", "application/json; charset=utf-8", `{"latitude":"x"}`)
	if res.StatusCode != 400 || !strings.HasPrefix(body, `{"code":"invalid_argument","message":`) {
		fail("raw malformed JSON: %d %s", res.StatusCode, body)
	}
	res, body = post("/routeguide.RouteGuide/GetFeature", "application/json", `{"latitude":3,"unknownField":[1,{"a":null}]}`)
	if res.StatusCode != 200 || body != `{"name":"3,0","location":{"latitude":3}}` {
		fail("raw unknown field: %d %s", res.StatusCode, body)
	}
	res, body = post("/kitchen.Kitchen/Nope", "application/proto", "")
	if res.StatusCode != 501 || body != `{"code":"unimplemented","message":"unknown method"}` {
		fail("raw unimplemented: %d %s", res.StatusCode, body)
	}
	// A JSON POST to a path that is not a service here is not Connect,
	// unless it says it is.
	plain, err := http.Post(base+"/other.Service/Method", "application/json", strings.NewReader(`{}`))
	must(err, "POST non-service")
	plain.Body.Close()
	if plain.StatusCode != 404 {
		fail("raw non-service: %d", plain.StatusCode)
	}
	res, body = post("/other.Service/Method", "application/json", `{}`)
	if res.StatusCode != 501 || body != `{"code":"unimplemented","message":"unknown service other.Service"}` {
		fail("raw non-service as Connect: %d %s", res.StatusCode, body)
	}
	// An error with a detail, and the handler's header and trailers.
	res, body = post("/kitchen.Kitchen/Echo", "application/json", `{"fString":"fail"}`)
	if res.StatusCode != 400 || body != `{"code":"failed_precondition","message":"asked to fail",`+
		`"details":[{"type":"google.rpc.ErrorInfo","value":"CgRGQUlMEgdraXRjaGVu"}]}` ||
		res.Header.Get("x-echo-len") != "4" || fmt.Sprint(res.Header.Values("trailer-x-trailer")) != "[done twice]" {
		fail("raw error details: %d %v %s", res.StatusCode, res.Header, body)
	}
	res, body = post("/kitchen.Kitchen/EchoTwice", "application/connect+json", envelope(0, `{"fString":"fail"}`))
	want := envelope(0, `{"fString":"first"}`) + envelope(2, `{"error":{"code":"failed_precondition",`+
		`"message":"asked to fail","details":[{"type":"google.rpc.ErrorInfo","value":"CgRGQUlMEgdraXRjaGVu"}]},`+
		`"metadata":{"x-trailer":["done","twice"]}}`)
	if res.StatusCode != 200 || body != want || res.Header.Get("x-echo-len") != "5" {
		fail("raw stream error details: %d %v %q", res.StatusCode, res.Header, body)
	}
	// A server stream, framed by hand: three messages and the end.
	res, body = post("/routeguide.RouteGuide/ListFeatures", "application/connect+json",
		envelope(0, `{"lo":{"latitude":1},"hi":{"latitude":2}}`))
	want = envelope(0, `{"name":"1,0","location":{"latitude":1}}`) +
		envelope(0, `{"name":"2,0","location":{"latitude":2}}`) + envelope(2, `{}`)
	if res.StatusCode != 200 || res.Header.Get("content-type") != "application/connect+json" || body != want {
		fail("raw stream: %d %v %q", res.StatusCode, res.Header, body)
	}
	res, body = post("/routeguide.RouteGuide/ListFeatures", "application/connect+json", envelope(0, `[]`))
	if res.StatusCode != 200 || !strings.HasPrefix(body, "\x02") || !strings.Contains(body, `{"error":{"code":"invalid_argument"`) {
		fail("raw stream error: %d %q", res.StatusCode, body)
	}
}

func envelope(flags byte, body string) string {
	var b bytes.Buffer
	b.WriteByte(flags)
	n := len(body)
	b.Write([]byte{byte(n >> 24), byte(n >> 16), byte(n >> 8), byte(n)})
	b.WriteString(body)
	return b.String()
}

func connectMain(base, protoDir string) {
	compiler := protocompile.Compiler{
		Resolver: protocompile.WithStandardImports(&protocompile.SourceResolver{
			ImportPaths: []string{protoDir},
		}),
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	compiled, err := compiler.Compile(ctx, "kitchen.proto", "routeguide.proto", "nested/common.proto")
	must(err, "compile protos")
	h := &harness{files: compiled}

	h1 := &http.Client{}
	h2 := &http.Client{Transport: &http.Transport{Protocols: new(http.Protocols)}}
	h2.Transport.(*http.Transport).Protocols.SetUnencryptedHTTP2(true)
	for _, transport := range []struct {
		name   string
		client *http.Client
	}{{"HTTP/1.1", h1}, {"h2c", h2}} {
		for _, protocol := range []string{"Connect", "gRPC", "gRPC-Web"} {
			if protocol == "gRPC" && transport.client == h1 {
				continue
			}
			for _, json := range []bool{false, true} {
				c := &connectHarness{harness: h, base: base, client: transport.client}
				switch protocol {
				case "gRPC":
					c.opts = append(c.opts, connect.WithGRPC())
				case "gRPC-Web":
					c.opts = append(c.opts, connect.WithGRPCWeb())
				}
				c.what = transport.name + " " + protocol + " proto"
				if json {
					c.what = transport.name + " " + protocol + " JSON"
					c.opts = append(c.opts, connect.WithProtoJSON())
				}
				c.run(ctx, json)
				if transport.client == h2 {
					c.chat(ctx)
				}
			}
		}
	}
	raw(base)
	fmt.Println("PASS")
}
