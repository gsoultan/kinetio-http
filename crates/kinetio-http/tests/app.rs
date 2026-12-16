//! JSON derives, typed extraction and middleware, end to end.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use std::cell::{Cell, RefCell};
use std::rc::Rc;
use std::time::Duration;

use common::TestServer;
use kinetio_http::extract::{Json, Rejection, RequestExt};
use kinetio_http::json::{self, FromJson, ToJson};
use kinetio_http::layer::{ConcurrencyLimit, MapResponse, SetResponseHeader, Timeout, Trace};
use kinetio_http::routing::{get, post};
use kinetio_http::{Config, Request, Router, ServiceExt, StatusCode};

#[derive(Debug, PartialEq, ToJson, FromJson)]
enum Role {
    Admin,
    #[json(rename = "member")]
    Member,
}

#[derive(Debug, PartialEq, ToJson, FromJson)]
struct Address {
    city: String,
    zip: Option<String>,
}

#[derive(Debug, PartialEq, ToJson, FromJson)]
pub(crate) struct User {
    pub id: u64,
    #[json(rename = "displayName")]
    name: String,
    role: Role,
    tags: Vec<String>,
    address: Option<Address>,
    scores: std::collections::BTreeMap<String, f64>,
    r#type: String,
}

#[derive(Debug, PartialEq, ToJson, FromJson)]
struct Empty {}

#[test]
fn derived_json_round_trips() {
    let user = User {
        id: 7,
        name: "Ada \"L\"".into(),
        role: Role::Member,
        tags: vec!["a".into(), "b".into()],
        address: Some(Address {
            city: "London".into(),
            zip: None,
        }),
        scores: [("math".to_owned(), 9.5)].into(),
        r#type: "person".into(),
    };
    let text = json::to_string(&user);
    assert_eq!(
        text,
        r#"{"id":7,"displayName":"Ada \"L\"","role":"member","tags":["a","b"],"address":{"city":"London","zip":null},"scores":{"math":9.5},"type":"person"}"#
    );
    assert_eq!(json::from_str::<User>(&text).unwrap(), user);
    assert_eq!(json::to_string(&Empty {}), "{}");
    assert_eq!(
        json::from_str::<Empty>(r#"{"ignored":[1,{"x":null}]}"#).unwrap(),
        Empty {}
    );
    assert_eq!(json::to_string(&Role::Admin), r#""Admin""#);
}

#[test]
fn derived_json_rules() {
    // Field order is free, unknown fields are skipped, Option may be absent.
    let user: User = json::from_str(
        r#"{"type":"t","extra":{"deep":[1,2,{"x":"y"}]},"scores":{},"tags":[],"role":"Admin","displayName":"n","id":1}"#,
    )
    .unwrap();
    assert_eq!(
        (user.id, &user.role, &user.address),
        (1, &Role::Admin, &None)
    );

    let kind = |text: &str| json::from_str::<User>(text).unwrap_err().kind();
    assert_eq!(
        kind(r#"{"id":1,"role":"Admin","tags":[],"scores":{},"type":"t"}"#),
        json::ErrorKind::MissingField("displayName")
    );
    assert_eq!(
        kind(
            r#"{"id":1,"id":2,"displayName":"n","role":"Admin","tags":[],"scores":{},"type":"t"}"#
        ),
        json::ErrorKind::DuplicateField("id")
    );
    assert_eq!(
        kind(r#"{"id":1,"displayName":"n","role":"Owner","tags":[],"scores":{},"type":"t"}"#),
        json::ErrorKind::UnknownVariant
    );
    assert_eq!(
        kind(r#"{"id":"1","displayName":"n","role":"Admin","tags":[],"scores":{},"type":"t"}"#),
        json::ErrorKind::WrongType("a number")
    );
    assert_eq!(kind("[]"), json::ErrorKind::WrongType("an object"));
}

#[derive(ToJson)]
struct Listing {
    page: u32,
    q: Option<String>,
    user: u64,
}

async fn create_user(req: Request<'_>) -> Result<(StatusCode, Json<User>), Rejection> {
    let mut user: User = req.json()?;
    user.id += 1;
    Ok((StatusCode::CREATED, Json(user)))
}

async fn list(req: Request<'_>) -> Result<Json<Listing>, Rejection> {
    Ok(Json(Listing {
        page: req.query_as("page")?.unwrap_or(1),
        q: req.query_param("q").map(Into::into),
        user: req.param_as("id")?,
    }))
}

fn app() -> Router {
    Router::new()
        .route("/users", post(create_user))
        .route("/users/{id}/items", get(list))
        .route(
            "/name/{name}",
            get(async |req: Request<'_>| req.param_as::<String>("name")),
        )
        .route(
            "/upper",
            post(async |req: Request<'_>| req.text().map(str::to_uppercase)),
        )
        .route(
            "/sleep",
            get(async |_: Request<'_>| {
                kinetio::time::sleep(Duration::from_millis(400)).await;
                "awake"
            }),
        )
}

fn post_json(path: &str, body: &str, content_type: &str) -> Vec<u8> {
    format!(
        "POST {path} HTTP/1.1\r\nHost: t\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    )
    .into_bytes()
}

fn get_req(path: &str) -> Vec<u8> {
    format!("GET {path} HTTP/1.1\r\nHost: t\r\n\r\n").into_bytes()
}

#[test]
fn typed_extraction_over_http() {
    let server = TestServer::start(Config::default(), app);
    let mut c = server.connect();

    let body = r#"{"id":41,"displayName":"Ada","role":"Admin","tags":[],"scores":{},"type":"p"}"#;
    let r = c.request(&post_json(
        "/users",
        body,
        "application/json; charset=utf-8",
    ));
    assert_eq!(
        (r.status, r.header("content-type")),
        (201, Some("application/json"))
    );
    let created: User = json::from_slice(&r.body).unwrap();
    assert_eq!((created.id, created.name.as_str()), (42, "Ada"));

    let r = c.request(&post_json("/users", body, "text/plain"));
    assert_eq!(r.status, 415);
    let r = c.request(&post_json("/users", "{\"id\":", "application/json"));
    assert_eq!(r.status, 400);
    assert!(
        r.text().starts_with("invalid JSON body: unexpected end"),
        "{}",
        r.text()
    );
    let r = c.request(&post_json(
        "/users",
        r#"{"id":1}"#,
        "application/vnd.api+json",
    ));
    assert_eq!(
        (r.status, r.text()),
        (422, "invalid JSON body: missing field `displayName`")
    );

    let r = c.request(&get_req("/users/9/items?q=caf%C3%A9+au+lait&page=3"));
    assert_eq!(r.text(), r#"{"page":3,"q":"café au lait","user":9}"#);
    let r = c.request(&get_req("/users/9/items"));
    assert_eq!(r.text(), r#"{"page":1,"q":null,"user":9}"#);
    assert_eq!(c.request(&get_req("/users/nine/items")).status, 400);
    assert_eq!(c.request(&get_req("/users/9/items?page=x")).status, 400);
    assert_eq!(
        c.request(&get_req("/name/J%C3%BCrgen%20M")).text(),
        "Jürgen M"
    );
    assert_eq!(c.request(&get_req("/name/bad%ff")).status, 400);

    let r = c.request(&post_json("/upper", "shout", "text/plain"));
    assert_eq!(r.text(), "SHOUT");
    let mut bad = b"POST /upper HTTP/1.1\r\nHost: t\r\nContent-Length: 2\r\n\r\n".to_vec();
    bad.extend_from_slice(&[0xff, 0xfe]);
    assert_eq!(c.request(&bad).status, 400);
}

#[test]
fn layers_compose_and_keep_per_core_state() {
    thread_local! {
        static LOG: RefCell<Vec<String>> = const { RefCell::new(Vec::new()) };
    }
    let (tx, rx) = std::sync::mpsc::channel::<Vec<String>>();
    let server = TestServer::start(Config::default(), move || {
        let seen = Rc::new(Cell::new(0u32));
        let counter = seen.clone();
        app()
            .route(
                "/log",
                get(async move |_: Request<'_>| {
                    let _ = tx.send(LOG.with(|log| log.borrow().clone()));
                    seen.get().to_string()
                }),
            )
            .layer(Timeout::new(Duration::from_millis(100)))
            .layer(SetResponseHeader::new("server", "tachyon"))
            .layer(MapResponse::new(|r| r.header("x-layered", "yes")))
            .layer(Trace::new(
                move |req: &Request<'_>, resp: &kinetio_http::Response, _elapsed: Duration| {
                    counter.set(counter.get() + 1);
                    LOG.with(|log| {
                        log.borrow_mut().push(format!(
                            "{} {} {}",
                            req.method(),
                            req.path(),
                            resp.status_code().as_u16()
                        ));
                    });
                },
            ))
    });
    let mut c = server.connect();
    let r = c.request(&get_req("/name/x"));
    assert_eq!(
        (r.header("server"), r.header("x-layered")),
        (Some("tachyon"), Some("yes"))
    );
    // The handler is cancelled by the timeout layer.
    let r = c.request(&get_req("/sleep"));
    assert_eq!((r.status, r.header("server")), (503, Some("tachyon")));
    assert_eq!(c.request(&get_req("/nope")).status, 404);
    assert_eq!(c.request(&get_req("/log")).text(), "3");
    assert_eq!(
        rx.recv_timeout(Duration::from_secs(5)).unwrap(),
        ["GET /name/x 200", "GET /sleep 503", "GET /nope 404"]
    );
}

#[test]
fn concurrency_limit_sheds_load() {
    let server = TestServer::start(Config::default(), || app().layer(ConcurrencyLimit::new(1)));
    let mut slow = server.connect();
    let mut fast = server.connect();
    slow.send(&get_req("/sleep"));
    std::thread::sleep(Duration::from_millis(100));
    assert_eq!(fast.request(&get_req("/name/x")).status, 503);
    assert_eq!(slow.read_reply(false).text(), "awake");
    // The slot is free again.
    assert_eq!(fast.request(&get_req("/name/x")).status, 200);
}
