//! The code kinetio-http-build generates: it compiles, round-trips every field
//! type, and serves gRPC that grpc-go (with its own .proto compiler)
//! agrees with. The Go half is skipped where Go is not installed.

#![allow(
    missing_docs,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::collections::HashMap;
use std::path::Path;
use std::process::Command;
use std::sync::mpsc;

use kinetio_http::grpc::{Reflection, Routes, Sink as Responses, Status, Streaming};
use kinetio_http::protobuf::Message;
use kinetio_http::{Config, Request, Shutdown};
use kinetio_http_build_tests::google::protobuf::{
    value, Empty, Int32Value, Struct, Timestamp, Value,
};
use kinetio_http_build_tests::kitchen::common::{Color, Tag};
use kinetio_http_build_tests::kitchen::KitchenClient;
use kinetio_http_build_tests::kitchen::{sink, Kitchen, KitchenServer, Sink};
use kinetio_http_build_tests::legacy::{old, Old};
use kinetio_http_build_tests::routeguide::{
    Feature, Point, Rectangle, RouteGuide, RouteGuideClient, RouteGuideServer, RouteNote,
    RouteSummary,
};

fn full_sink() -> Sink {
    let mut meta = Struct::default();
    meta.fields.insert(
        "k".into(),
        Value {
            kind: Some(value::Kind::StringValue("v".into())),
        },
    );
    Sink {
        f_double: -1.5,
        f_float: 2.5,
        f_int32: -3,
        f_int64: -4,
        f_uint32: 5,
        f_uint64: u64::MAX,
        f_sint32: -7,
        f_sint64: i64::MIN,
        f_fixed32: 9,
        f_fixed64: 10,
        f_sfixed32: -11,
        f_sfixed64: -12,
        f_bool: true,
        f_string: "fourteen".into(),
        f_bytes: vec![0, 15, 255],
        maybe: Some(0),
        many: vec![-1, 0, 1],
        names: vec!["a".into(), String::new()],
        blobs: vec![vec![1], vec![]],
        color: Color::Blue,
        colors: vec![Color::Red, Color::Unspecified],
        tag: Some(Tag {
            key: "k".into(),
            value: "v".into(),
        }),
        tags: vec![Tag::default()],
        counts: HashMap::from([("x".into(), -1)]),
        by_id: HashMap::from([(-5, Tag::default())]),
        by_code: HashMap::from([(7, Color::Green)]),
        choice: Some(sink::Choice::Recursive(Box::new(Sink {
            f_string: "inner".into(),
            ..Sink::default()
        }))),
        deeper: Some(sink::inner::Deeper {
            modes: vec![sink::inner::Mode::On, sink::inner::Mode::Off],
        }),
        child: Some(Box::new(Sink::default())),
        at: Some(Timestamp {
            seconds: 1,
            nanos: 2,
        }),
        meta: Some(meta),
        wrapped: Some(Int32Value { value: 0 }),
        r#type: "keyword".into(),
    }
}

#[test]
fn every_field_round_trips() {
    let sink = full_sink();
    let bytes = sink.encode_to_vec();
    assert_eq!(Sink::decode(&bytes).unwrap(), sink);
    // Each oneof variant on its own.
    for choice in [
        sink::Choice::Text("t".into()),
        sink::Choice::Number(-9),
        sink::Choice::Inner(sink::Inner {
            mode: sink::inner::Mode::Off,
        }),
    ] {
        let s = Sink {
            choice: Some(choice),
            ..Sink::default()
        };
        assert_eq!(Sink::decode(&s.encode_to_vec()).unwrap(), s);
    }
}

#[test]
fn proto3_defaults_are_not_written_and_presence_is() {
    assert!(Sink::default().encode_to_vec().is_empty());
    let s = Sink {
        maybe: Some(0),
        ..Sink::default()
    };
    // Field 16, varint, value 0.
    assert_eq!(s.encode_to_vec(), [0x80, 0x01, 0x00]);
}

#[test]
fn names_follow_rust_conventions() {
    assert_eq!(Color::Blue as i32, -3);
    assert_eq!(Color::Red.as_str_name(), "COLOR_RED");
    assert_eq!(sink::inner::Mode::default(), sink::inner::Mode::Unknown);
    assert_eq!(
        <KitchenServer<Echo> as kinetio_http::grpc::GrpcService>::NAME,
        "kitchen.Kitchen"
    );
}

#[test]
fn proto2_fields_have_presence() {
    let old = Old {
        id: Some("x".into()),
        count: None,
        values: vec![1, 2],
        kind: Some(old::Kind::B),
    };
    assert_eq!(Old::decode(&old.encode_to_vec()).unwrap(), old);
    assert_eq!(old::Kind::default(), old::Kind::A);
}

#[test]
fn errors_name_the_file_and_line() {
    let err = kinetio_http_build::generate_from_sources(&[(
        "bad.proto",
        "syntax = \"proto3\";\nmessage A {\n  Missing m = 1;\n}\n",
    )])
    .unwrap_err();
    assert!(err.to_string().contains("bad.proto"), "{err}");
    assert!(err.to_string().contains("Missing"), "{err}");
    let err = kinetio_http_build::generate_from_sources(&[(
        "bad.proto",
        "syntax = \"proto3\";\nmessage A {\n  int32 x = 0;\n}\n",
    )])
    .unwrap_err();
    assert!(err.to_string().starts_with("bad.proto:3:"), "{err}");
    // Custom options are read and ignored.
    kinetio_http_build::generate_from_sources(&[(
        "ok.proto",
        "syntax = \"proto3\"; option (my.ext).thing = { a: 1 b: \"two\" };\n\
         message A { int32 x = 1 [(my.opt) = true, deprecated = true]; }",
    )])
    .unwrap();
}

struct Guide;

impl RouteGuide for Guide {
    async fn get_feature(&self, _: Request<'_>, p: Point) -> Result<Feature, Status> {
        Ok(Feature {
            name: format!("{},{}", p.latitude, p.longitude),
            location: Some(p),
        })
    }

    async fn list_features(
        &self,
        _: Request<'_>,
        r: Rectangle,
        out: &mut Responses<'_, Feature>,
    ) -> Result<(), Status> {
        let (lo, hi) = (r.lo.unwrap_or_default(), r.hi.unwrap_or_default());
        for lat in lo.latitude..=hi.latitude {
            let p = Point {
                latitude: lat,
                longitude: lo.longitude,
            };
            out.send(&self.get_feature_sync(p)).await?;
        }
        Ok(())
    }

    async fn record_route(
        &self,
        _: Request<'_>,
        points: &mut Streaming<Point>,
    ) -> Result<RouteSummary, Status> {
        let mut summary = RouteSummary::default();
        while points.message().await?.is_some() {
            summary.point_count += 1;
        }
        Ok(summary)
    }

    async fn route_chat(
        &self,
        _: Request<'_>,
        notes: &mut Streaming<RouteNote>,
        out: &mut Responses<'_, RouteNote>,
    ) -> Result<(), Status> {
        while let Some(note) = notes.message().await? {
            out.send(&RouteNote {
                location: note.location,
                message: format!("re: {}", note.message),
            })
            .await?;
        }
        Ok(())
    }
}

impl Guide {
    fn get_feature_sync(&self, p: Point) -> Feature {
        Feature {
            name: format!("{},{}", p.latitude, p.longitude),
            location: Some(p),
        }
    }
}

struct Echo;

impl Kitchen for Echo {
    async fn ping(&self, _: Request<'_>, e: Empty) -> Result<Empty, Status> {
        Ok(e)
    }

    async fn echo(&self, _: Request<'_>, s: Sink) -> Result<Sink, Status> {
        Ok(s)
    }
}

#[test]
fn grpc_go_calls_generated_services() {
    if Command::new("go").arg("version").output().is_err() {
        eprintln!("skipped: go is not installed");
        return;
    }
    let dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let client = Path::new(env!("CARGO_TARGET_TMPDIR")).join("codegen-go-client");
    let build = Command::new("go")
        .args(["build", "-o"])
        .arg(&client)
        .arg(".")
        .current_dir(dir.join("tests/codegen-go"))
        .output()
        .unwrap();
    if !build.status.success() {
        eprintln!(
            "skipped: could not build the Go client: {}",
            String::from_utf8_lossy(&build.stderr)
        );
        return;
    }

    let shutdown = Shutdown::new();
    let handle = shutdown.clone();
    let (tx, rx) = mpsc::channel();
    let server = std::thread::spawn(move || {
        let runtime = kinetio::Runtime::new().unwrap();
        runtime.block_on(async move {
            let listener = kinetio::net::TcpListener::bind("127.0.0.1:0").unwrap();
            tx.send(listener.local_addr().unwrap()).unwrap();
            let reflection =
                Reflection::new(&[kinetio_http_build_tests::FILE_DESCRIPTOR_SET]).unwrap();
            let routes = Routes::new()
                .add_service(RouteGuideServer(Guide))
                .add_service(KitchenServer(Echo))
                .add_service(reflection.v1alpha())
                .add_service(reflection);
            kinetio_http::serve_on(listener, routes, Config::default(), Some(handle))
                .await
                .unwrap();
        });
    });
    let addr = rx.recv().unwrap();
    let run = Command::new(&client)
        .arg(addr.to_string())
        .arg(dir.join("proto"))
        .env("NO_PROXY", "127.0.0.1,localhost")
        .env("no_proxy", "127.0.0.1,localhost")
        .output()
        .unwrap();
    shutdown.shutdown();
    server.join().unwrap();
    let stdout = String::from_utf8_lossy(&run.stdout);
    assert!(
        run.status.success() && stdout.trim_end().ends_with("PASS"),
        "Go client failed:\n{stdout}\n{}",
        String::from_utf8_lossy(&run.stderr)
    );
}

/// The generated clients call the generated servers, every call shape.
#[test]
fn generated_clients_call_generated_servers() {
    let shutdown = Shutdown::new();
    let handle = shutdown.clone();
    let (tx, rx) = mpsc::channel();
    let server = std::thread::spawn(move || {
        kinetio::Runtime::new().unwrap().block_on(async move {
            let listener = kinetio::net::TcpListener::bind("127.0.0.1:0").unwrap();
            tx.send(listener.local_addr().unwrap()).unwrap();
            let routes = Routes::new()
                .add_service(RouteGuideServer(Guide))
                .add_service(KitchenServer(Echo));
            kinetio_http::serve_on(listener, routes, Config::default(), Some(handle))
                .await
                .unwrap();
        });
    });
    let url = format!("http://{}", rx.recv().unwrap());
    kinetio::Runtime::new().unwrap().block_on(async move {
        let channel = kinetio_http::grpc::Channel::connect(&url).await.unwrap();
        let guide = RouteGuideClient::new(channel.clone());
        let point = |latitude, longitude| Point {
            latitude,
            longitude,
        };

        let feature = guide.get_feature(&point(1, 2)).await.unwrap();
        assert_eq!(feature.name, "1,2");
        assert_eq!(feature.location, Some(point(1, 2)));

        let mut features = guide
            .list_features(&Rectangle {
                lo: Some(point(1, 5)),
                hi: Some(point(3, 5)),
            })
            .await
            .unwrap();
        let mut names = Vec::new();
        while let Some(feature) = features.message().await.unwrap() {
            names.push(feature.name);
        }
        assert_eq!(names, ["1,5", "2,5", "3,5"]);

        let mut route = guide.record_route().await.unwrap();
        for i in 0..7 {
            route.send(&point(i, i)).await.unwrap();
        }
        assert_eq!(route.response().await.unwrap().point_count, 7);

        let mut chat = guide.route_chat().await.unwrap();
        for text in ["a", "b"] {
            chat.send(&RouteNote {
                location: None,
                message: text.to_owned(),
            })
            .await
            .unwrap();
            assert_eq!(
                chat.message().await.unwrap().unwrap().message,
                format!("re: {text}")
            );
        }
        chat.close_send();
        assert_eq!(chat.message().await.unwrap(), None);

        // Every field type survives the trip through both sides.
        let kitchen = KitchenClient::new(channel);
        assert_eq!(kitchen.echo(&full_sink()).await.unwrap(), full_sink());
        assert_eq!(
            kitchen.ping(&Empty::default()).await.unwrap(),
            Empty::default()
        );
    });
    shutdown.shutdown();
    server.join().unwrap();
}
