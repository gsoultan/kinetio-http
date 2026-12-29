//! Server-sent events (the WHATWG `text/event-stream` format): a response
//! that stays open and carries one event after another to a browser's
//! `EventSource` or any other client.
//!
//! ```
//! use kinetio_http::routing::stream;
//! use kinetio_http::sse::{Event, Sse};
//! use kinetio_http::stream::{BodyReader, ResponseWriter};
//! use kinetio_http::{Method, Request, Router};
//!
//! async fn ticks(_: Request<'_>, _: BodyReader, response: ResponseWriter) {
//!     let mut events = Sse::start(response);
//!     for n in 0..3u32 {
//!         let text = n.to_string();
//!         // An error means the client has gone.
//!         if events.send(&Event::data(&text).event("tick")).await.is_err() {
//!             return;
//!         }
//!     }
//! }
//!
//! let app = Router::new().route("/ticks", stream(Method::Get, ticks));
//! assert!(app.error().is_none());
//! ```

use kinetio_http_core::{pool, HeaderList, StatusCode};
use kinetio_http_service::stream::{Reset, ResponseWriter};

/// One event.
#[derive(Clone, Copy, Debug, Default)]
#[must_use]
pub struct Event<'a> {
    data: &'a str,
    event: Option<&'a str>,
    id: Option<&'a str>,
    retry: Option<u64>,
}

impl<'a> Event<'a> {
    /// An event carrying `data`, which may span several lines.
    pub const fn data(data: &'a str) -> Event<'a> {
        Event {
            data,
            event: None,
            id: None,
            retry: None,
        }
    }

    /// Name the event's type; without one the client sees a `message`.
    /// Line breaks in `name` are dropped.
    pub const fn event(mut self, name: &'a str) -> Event<'a> {
        self.event = Some(name);
        self
    }

    /// Set the id the client reports as `Last-Event-ID` when it
    /// reconnects. Line breaks in `id` are dropped.
    pub const fn id(mut self, id: &'a str) -> Event<'a> {
        self.id = Some(id);
        self
    }

    /// Tell the client how many milliseconds to wait before reconnecting.
    pub const fn retry(mut self, millis: u64) -> Event<'a> {
        self.retry = Some(millis);
        self
    }

    /// Append the event's wire form to `out`.
    pub fn encode(&self, out: &mut Vec<u8>) {
        for (field, value) in [("event", self.event), ("id", self.id)] {
            if let Some(value) = value {
                out.extend_from_slice(field.as_bytes());
                out.extend_from_slice(b": ");
                // A line break here would start a field of the caller's
                // data's choosing.
                out.extend(value.bytes().filter(|b| !matches!(b, b'\r' | b'\n')));
                out.push(b'\n');
            }
        }
        if let Some(retry) = self.retry {
            out.extend_from_slice(format!("retry: {retry}\n").as_bytes());
        }
        // Every line of the data is a field of its own; the client joins
        // them again. All three kinds of line break count.
        let mut rest = self.data;
        loop {
            let end = rest.find(['\r', '\n']).unwrap_or(rest.len());
            let (line, after) = rest.split_at(end);
            out.extend_from_slice(b"data: ");
            out.extend_from_slice(line.as_bytes());
            out.push(b'\n');
            rest = match after.as_bytes() {
                [b'\r', b'\n', ..] => after.get(2..).unwrap_or(""),
                [_, ..] => after.get(1..).unwrap_or(""),
                [] => break,
            };
        }
        out.push(b'\n');
    }
}

/// A response that is a stream of events.
#[derive(Debug)]
pub struct Sse {
    response: ResponseWriter,
    buf: Vec<u8>,
}

impl Sse {
    /// Start the response. The headers tell caches and proxies to pass
    /// each event on as it comes.
    #[must_use]
    pub fn start(mut response: ResponseWriter) -> Sse {
        let mut headers = HeaderList::new();
        for (name, value) in [
            ("content-type", "text/event-stream"),
            ("cache-control", "no-cache"),
            ("x-accel-buffering", "no"),
        ] {
            let _ = headers.insert(name, value);
        }
        response.send_head(StatusCode::OK, headers);
        Sse {
            response,
            buf: Vec::new(),
        }
    }

    /// Send one event.
    ///
    /// # Errors
    /// [`Reset`] if the client has gone; the handler should stop.
    pub async fn send(&mut self, event: &Event<'_>) -> Result<(), Reset> {
        self.buf.clear();
        event.encode(&mut self.buf);
        self.flush().await
    }

    /// Send a comment, which clients ignore. Sent every so often, it
    /// keeps idle connections from being closed by proxies and shows
    /// whether the client is still there.
    ///
    /// # Errors
    /// [`Reset`] if the client has gone; the handler should stop.
    pub async fn comment(&mut self, text: &str) -> Result<(), Reset> {
        self.buf.clear();
        self.buf.push(b':');
        self.buf
            .extend(text.bytes().filter(|b| !matches!(b, b'\r' | b'\n')));
        self.buf.extend_from_slice(b"\n\n");
        self.flush().await
    }

    /// Write what is in `buf`.
    async fn flush(&mut self) -> Result<(), Reset> {
        let sent = self.response.write(&self.buf).await;
        self.buf.clear();
        pool::trim(&mut self.buf);
        sent
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn wire(event: Event<'_>) -> String {
        let mut out = Vec::new();
        event.encode(&mut out);
        String::from_utf8(out).unwrap_or_default()
    }

    #[test]
    fn encodes_fields_in_order() {
        assert_eq!(wire(Event::data("hello")), "data: hello\n\n");
        assert_eq!(
            wire(Event::data("x").event("tick").id("7").retry(1500)),
            "event: tick\nid: 7\nretry: 1500\ndata: x\n\n"
        );
        assert_eq!(wire(Event::data("")), "data: \n\n");
    }

    #[test]
    fn every_line_of_data_is_its_own_field() {
        assert_eq!(
            wire(Event::data("one\ntwo\r\nthree\rfour")),
            "data: one\ndata: two\ndata: three\ndata: four\n\n"
        );
        assert_eq!(wire(Event::data("end\n")), "data: end\ndata: \n\n");
    }

    #[test]
    fn names_and_ids_cannot_start_new_fields() {
        assert_eq!(
            wire(Event::data("x").event("a\ndata: forged").id("1\r\n\r\n2")),
            "event: adata: forged\nid: 12\ndata: x\n\n"
        );
    }
}
