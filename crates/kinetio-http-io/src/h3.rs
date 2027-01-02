//! The HTTP/3 endpoint: one UDP socket, every QUIC connection that
//! arrives on it, and one task per request.
//!
//! A single task owns the socket. It hands each datagram to the
//! connection it belongs to, runs the timers of all of them, and sends
//! what they produce. Datagrams travel in batches, many to a system call,
//! where the system can do that (Linux). Requests run in their own tasks
//! and wake this one when they have something to say.

use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::future::{poll_fn, Future};
use std::io;
use std::net::SocketAddr;
use std::pin::pin;
use std::rc::Rc;
use std::sync::Arc;
use std::task::{Poll, Waker};
use std::time::{Duration, Instant};

use kinetio::net::{Segments, UdpSocket};
use kinetio::JoinHandle;
use kinetio_http_codec::request::RequestBuf;
use kinetio_http_core::{Method, Request, TlsInfo, Version};
use kinetio_http_h3::{Connection, Event};
use kinetio_http_quic::conn::{default_limits, Choose, Chosen, Connection as Quic, CID_LEN};
use kinetio_http_quic::packet::{self, Kind, PacketError, VERSION_1};
use kinetio_http_service::stream::{exchange, BodyReader, ResponseWriter, Transport};
use kinetio_http_service::Service;
use kinetio_http_tls::rustls::AlertDescription;
use kinetio_http_tls::{Hello, ServerConfig as TlsConfig};

use crate::limit::{ConnectionLimit, Over, Place};
use crate::remote::Remote;
use crate::server::{Config, Shutdown};

/// How often the endpoint checks its [`Shutdown`] handle.
const SHUTDOWN_POLL: Duration = Duration::from_millis(100);
/// Room for what one receive may return: the kernel merges datagrams that
/// arrive together into at most this much.
const RECEIVE: usize = 64 * 1024;
/// A first datagram smaller than this is not a valid start (RFC 9000,
/// section 14.1) and is ignored.
const MIN_INITIAL: usize = 1200;
/// A streamed response is held back in its handler while this much of it
/// waits for QUIC.
const STREAM_HIGH_WATER: usize = 64 * 1024;
/// Datagrams sent for one connection before the others get a turn.
const BURST: usize = 64;

/// A request being handled.
struct Handler {
    stream: u64,
    task: JoinHandle<()>,
    /// The driver's end of the exchange, for a streamed request.
    transport: Option<Transport>,
}

/// One connection and the requests running on it.
struct Conn {
    h3: Connection,
    peer: SocketAddr,
    remote: Remote,
    handlers: Vec<Handler>,
    /// The keys this connection is filed under.
    cids: Vec<Vec<u8>>,
    /// Whether the connection is in the endpoint's list of those with
    /// work to do.
    queued: bool,
    /// Counts the connection, if there is a limit.
    _place: Option<Place>,
}

/// What request tasks share with the endpoint's task.
struct Wake {
    waker: RefCell<Option<Waker>>,
    /// Connections a request task has touched.
    ready: RefCell<Vec<Rc<RefCell<Conn>>>>,
    woken: Cell<bool>,
}

impl Wake {
    fn notify(&self, conn: &Rc<RefCell<Conn>>, queued: &mut bool) {
        if !std::mem::replace(queued, true) {
            self.ready.borrow_mut().push(conn.clone());
        }
        self.woken.set(true);
        if let Some(waker) = &*self.waker.borrow() {
            waker.wake_by_ref();
        }
    }
}

fn micros_since(epoch: Instant) -> u64 {
    u64::try_from(epoch.elapsed().as_micros()).unwrap_or(u64::MAX)
}

fn view<'a>(req: &'a RequestBuf, body: &'a [u8], remote: &'a Remote) -> Request<'a> {
    remote.sign(Request::new(
        req.method(),
        req.target(),
        Version::Http3,
        req.headers(),
        body,
    ))
}

/// Add to `remote` what the handshake settled, which is complete before the
/// first request.
fn learn(remote: &mut Remote, quic: &Quic) {
    if remote.tls.is_none() {
        let mut info = TlsInfo::default();
        info.server_name = quic.server_name().map(str::to_owned);
        info.mark = quic.mark().clone();
        kinetio_http_tls::describe(quic.tls(), &mut info);
        remote.tls = Some(Rc::new(info));
    }
}

/// Has the connection's settings chosen from its hello.
fn chooser(tls: &Arc<TlsConfig>) -> Choose {
    let tls = tls.clone();
    Box::new(move |received| {
        let hello = match Hello::parse(received, true) {
            Ok(Some(hello)) => hello,
            Ok(None) => return Ok(None),
            Err(_) => return Err(AlertDescription::DecodeError.into()),
        };
        let choice = tls
            .choose(&hello)
            .ok_or(u8::from(AlertDescription::UnrecognisedName))?;
        Ok(Some(Chosen {
            tls: choice.for_quic(&[b"h3"]),
            server_name: hello.server_name().map(str::to_owned),
            mark: choice.into_mark(),
        }))
    })
}

/// Run one request and hand its response to the connection.
async fn handle<S: Service>(
    conn: Rc<RefCell<Conn>>,
    wake: Rc<Wake>,
    service: Rc<S>,
    stream: u64,
    req: RequestBuf,
) {
    let remote = conn.borrow().remote.clone();
    let head_only = req.method() == Method::Head;
    let (response, _panicked) = crate::conn::call(&*service, view(&req, req.body(), &remote)).await;
    let mut c = conn.borrow_mut();
    c.h3.set_date(&crate::date::now());
    c.h3.respond(stream, response, head_only);
    c.h3.recycle(req);
    let c = &mut *c;
    wake.notify(&conn, &mut c.queued);
}

/// Run one streamed request. Its bytes travel through the exchange, which
/// the endpoint's task pumps.
async fn handle_stream<S: Service>(
    conn: Rc<RefCell<Conn>>,
    wake: Rc<Wake>,
    service: Rc<S>,
    req: RequestBuf,
    body: BodyReader,
    response: ResponseWriter,
    transport: Transport,
) {
    let remote = conn.borrow().remote.clone();
    let request = view(&req, &[], &remote);
    if request.method() == Method::Head {
        transport.set_bodyless();
    }
    let outcome = crate::conn::catch(pin!(service.call_stream(request, body, response))).await;
    if outcome.is_err() {
        transport.abort();
    }
    let mut c = conn.borrow_mut();
    c.h3.recycle(req);
    let c = &mut *c;
    wake.notify(&conn, &mut c.queued);
}

#[cfg(test)]
pub(crate) fn size_of_a_stream<S: Service>() -> usize {
    crate::conn::size_of_seven(handle_stream::<S>)
}

impl Conn {
    /// Move what the streamed handlers have read and written into the
    /// connection, and forget the handlers that are done.
    fn pump(&mut self) {
        let Conn { h3, handlers, .. } = self;
        handlers.retain(|handler| {
            let Some(transport) = &handler.transport else {
                return !handler.task.is_finished();
            };
            let id = handler.stream;
            // Flow control follows what the handler has actually read.
            if transport.take_consumed() > 0 {
                transport.deliver(|into| h3.read(id, into));
            }
            if transport.is_aborted() {
                h3.cancel(id);
                transport.close();
            }
            if let Some(head) = transport.take_head() {
                h3.send_head(id, head.status, &head.headers, head.end);
            }
            match h3.buffered(id) {
                None => transport.close(),
                Some(queued) if queued < STREAM_HIGH_WATER => {
                    transport.outbound(|data| {
                        if !data.is_empty() {
                            h3.send_data(id, data);
                        }
                    });
                    if let Some(trailers) = transport.take_finish() {
                        h3.finish(id, trailers);
                    }
                }
                Some(_) => {}
            }
            !(handler.task.is_finished() && transport.is_drained())
        });
    }

    fn transport(&self, stream: u64) -> Option<&Transport> {
        self.handlers
            .iter()
            .find(|h| h.stream == stream)
            .and_then(|h| h.transport.as_ref())
    }

    fn stop(&mut self) {
        for handler in self.handlers.drain(..) {
            handler.task.abort();
            if let Some(transport) = handler.transport {
                transport.close();
            }
        }
    }
}

/// Act on a connection's events: start request tasks and feed the
/// streamed ones.
fn dispatch<S: Service + 'static>(conn: &Rc<RefCell<Conn>>, wake: &Rc<Wake>, service: &Rc<S>) {
    loop {
        let mut c = conn.borrow_mut();
        let Some(event) = c.h3.poll_event() else {
            return;
        };
        match event {
            Event::Request(stream, req) => {
                drop(c);
                let task = kinetio::spawn(handle(
                    conn.clone(),
                    wake.clone(),
                    service.clone(),
                    stream,
                    req,
                ));
                conn.borrow_mut().handlers.push(Handler {
                    stream,
                    task,
                    transport: None,
                });
            }
            Event::Open(stream, req) => {
                drop(c);
                let (body, response, transport) = exchange();
                transport.set_waker(wake.waker.borrow().clone());
                let task = kinetio::spawn(handle_stream(
                    conn.clone(),
                    wake.clone(),
                    service.clone(),
                    req,
                    body,
                    response,
                    transport.clone(),
                ));
                conn.borrow_mut().handlers.push(Handler {
                    stream,
                    task,
                    transport: Some(transport),
                });
            }
            Event::Data(stream) => {
                if let Some(transport) = c.transport(stream).cloned() {
                    transport.deliver(|into| c.h3.read(stream, into));
                }
            }
            Event::End(stream) => {
                if let Some(transport) = c.transport(stream) {
                    transport.end();
                }
            }
            Event::Reset(stream) => {
                if let Some(at) = c.handlers.iter().position(|h| h.stream == stream) {
                    let handler = c.handlers.swap_remove(at);
                    handler.task.abort();
                    if let Some(transport) = handler.transport {
                        transport.close();
                    }
                }
            }
        }
    }
}

/// A Version Negotiation packet (RFC 9000, section 17.2.1) answering a
/// packet of a version this server does not speak.
fn version_negotiation(dcid: &[u8], scid: &[u8], out: &mut Vec<u8>) {
    out.push(0x80 | 0x40);
    out.extend_from_slice(&[0; 4]);
    // The client's IDs, swapped. Both are at most 255 bytes: they were
    // read from one-byte lengths.
    out.push(scid.len() as u8);
    out.extend_from_slice(scid);
    out.push(dcid.len() as u8);
    out.extend_from_slice(dcid);
    out.extend_from_slice(&VERSION_1.to_be_bytes());
}

/// Datagrams for one peer on their way to a single system call, which
/// takes them only if all are the same size, except that the last may be
/// shorter.
#[derive(Default)]
struct Batch {
    buf: Vec<u8>,
    /// The size of the datagrams in `buf`.
    segment: usize,
    /// Where the part of `buf` that goes out next ends.
    ready: Option<usize>,
    /// Room for the datagram that did not fit the batch before it.
    spare: Vec<u8>,
}

impl Batch {
    /// Let `write` append a datagram, unless it returns `false`.
    fn add(&mut self, write: impl FnOnce(&mut Vec<u8>) -> bool) -> bool {
        let start = self.buf.len();
        if !write(&mut self.buf) {
            return false;
        }
        let len = self.buf.len() - start;
        if start == 0 {
            self.segment = len;
        } else if len > self.segment {
            // It begins the next batch.
            self.ready = Some(start);
        } else if len < self.segment {
            self.ready = Some(self.buf.len());
        }
        true
    }

    /// Whether the batch must be sent before another datagram is added.
    fn is_ready(&self) -> bool {
        self.ready.is_some()
    }

    /// Send the batch, keeping a datagram that did not fit it.
    async fn send(&mut self, socket: &UdpSocket, peer: SocketAddr) {
        let end = self.ready.take().unwrap_or(self.buf.len());
        if end == 0 {
            return;
        }
        self.spare.clear();
        self.spare
            .extend_from_slice(self.buf.get(end..).unwrap_or(&[]));
        self.buf.truncate(end);
        let (result, back) = socket
            .send_segments(std::mem::take(&mut self.buf), self.segment, peer)
            .await;
        // A full send buffer drops the datagrams, which QUIC recovers from
        // like any other loss.
        let _ = result;
        self.buf = std::mem::replace(&mut self.spare, back);
        self.segment = self.buf.len();
    }
}

/// What woke the endpoint.
enum Woken {
    Datagrams(io::Result<Segments>, Vec<u8>),
    /// A timer, or a request task that said which connection it touched.
    Other,
    /// Something else woke the task: a streamed request's handler, which
    /// has read or written through its exchange.
    Streams,
}

/// Serve HTTP/3 on `socket` on the current core until `shutdown` is
/// triggered (forever if `None`). `tls` supplies the certificate; ALPN is
/// set to `h3` here.
///
/// # Errors
/// If the socket fails.
pub async fn serve_h3_on<S>(
    socket: UdpSocket,
    service: S,
    config: Config,
    tls: Arc<TlsConfig>,
    shutdown: Option<Shutdown>,
) -> io::Result<()>
where
    S: Service + 'static,
{
    serve_shared(socket, Rc::new(service), config, tls, shutdown, None).await
}

/// [`serve_h3_on`] for a service that the TCP side of the core also uses.
pub(crate) async fn serve_shared<S>(
    socket: UdpSocket,
    service: Rc<S>,
    config: Config,
    tls: Arc<TlsConfig>,
    shutdown: Option<Shutdown>,
    limit: Option<ConnectionLimit>,
) -> io::Result<()>
where
    S: Service + 'static,
{
    let quic_tls = tls.for_quic(&[b"h3"]);
    let accept = |limits, dcid: &[u8], scid: &[u8], local_cid, now| {
        let config = quic_tls.clone();
        if tls.has_chooser() {
            let choosing = (config, chooser(&tls));
            Quic::accept_choosing(choosing, limits, dcid, scid, local_cid, now)
        } else {
            Quic::accept(config, limits, dcid, scid, local_cid, now)
        }
    };
    let epoch = Instant::now();
    let limits = kinetio_http_h3::Config {
        max_header_list: config.max_head_size,
        max_body: config.max_body_size,
        request_timeout: u64::try_from(config.request_timeout.as_micros()).unwrap_or(u64::MAX),
    };
    let mut quic_limits = default_limits();
    quic_limits.initial_max_streams_bidi = u64::from(config.max_concurrent_streams);
    quic_limits.max_idle_timeout =
        u64::try_from(config.keep_alive_timeout.as_millis()).unwrap_or(u64::MAX);

    let handshake = u64::try_from(config.handshake_timeout.as_micros()).unwrap_or(u64::MAX);

    let wake = Rc::new(Wake {
        waker: RefCell::new(None),
        ready: RefCell::new(Vec::new()),
        woken: Cell::new(false),
    });
    // Every connection, under each ID its packets may carry.
    let mut routes: HashMap<Vec<u8>, Rc<RefCell<Conn>>> = HashMap::new();
    let mut conns: Vec<Rc<RefCell<Conn>>> = Vec::new();
    let mut out = Batch::default();
    let mut buf: Vec<u8> = Vec::with_capacity(RECEIVE);
    // Where the system cannot merge datagrams they arrive one at a time.
    let _ = socket.set_gro(true);
    let mut timer = pin!(kinetio::time::sleep(Duration::ZERO));
    let mut draining_until: Option<Instant> = None;

    loop {
        buf.clear();
        let (result, back) = {
            let mut recv = pin!(socket.recv_segments(buf));
            loop {
                // Everything that can be done without the socket's next
                // datagram: timers, request tasks, sending.
                let now = micros_since(epoch);
                let mut touched = std::mem::take(&mut *wake.ready.borrow_mut());
                wake.woken.set(false);
                for conn in &conns {
                    let mut c = conn.borrow_mut();
                    if c.h3.deadline().is_some_and(|deadline| deadline <= now) {
                        c.h3.set_date(&crate::date::now());
                        c.h3.on_timeout(now);
                        if !std::mem::replace(&mut c.queued, true) {
                            touched.push(conn.clone());
                        }
                    }
                }
                for conn in &touched {
                    {
                        let mut c = conn.borrow_mut();
                        c.queued = false;
                        c.h3.set_now(now);
                    }
                    dispatch(conn, &wake, &service);
                    conn.borrow_mut().pump();
                    let mut sent = 0;
                    let mut more = true;
                    while more {
                        let peer = {
                            let mut c = conn.borrow_mut();
                            let c = &mut *c;
                            while !out.is_ready() {
                                more = sent < BURST
                                    && out.add(|out| c.h3.transmit(micros_since(epoch), out));
                                if !more {
                                    break;
                                }
                                sent += 1;
                            }
                            c.peer
                        };
                        out.send(&socket, peer).await;
                    }
                    if sent == BURST {
                        // There may be more: come back to it after the
                        // other connections have had their turn.
                        let mut c = conn.borrow_mut();
                        let c = &mut *c;
                        wake.notify(conn, &mut c.queued);
                    }
                }
                // Forget the connections that are over.
                conns.retain(|conn| {
                    let mut c = conn.borrow_mut();
                    if !c.h3.is_finished() {
                        return true;
                    }
                    c.stop();
                    for cid in c.cids.drain(..) {
                        routes.remove(&cid);
                    }
                    false
                });

                // Shutdown: stop taking requests, wait for those running.
                if let Some(shutdown) = &shutdown {
                    if draining_until.is_none() && shutdown.is_shutdown() {
                        draining_until = Some(Instant::now() + config.shutdown_grace);
                        for conn in &conns {
                            let mut c = conn.borrow_mut();
                            c.h3.go_away();
                            let c = &mut *c;
                            wake.notify(conn, &mut c.queued);
                        }
                        continue;
                    }
                }
                if let Some(until) = draining_until {
                    let busy = conns.iter().any(|conn| conn.borrow().h3.active() > 0);
                    if !busy || Instant::now() >= until {
                        for conn in &conns {
                            conn.borrow_mut().stop();
                        }
                        return Ok(());
                    }
                }
                if wake.woken.get() {
                    continue;
                }

                // Sleep until a datagram, a timer or a request task.
                let mut next = conns
                    .iter()
                    .filter_map(|conn| conn.borrow().h3.deadline())
                    .min()
                    .map(|micros| epoch + Duration::from_micros(micros));
                if shutdown.is_some() {
                    let poll = Instant::now() + SHUTDOWN_POLL;
                    next = Some(next.map_or(poll, |at| at.min(poll)));
                }
                let mut polled = false;
                let woken = poll_fn(|cx| {
                    if let Poll::Ready((result, back)) = recv.as_mut().poll(cx) {
                        return Poll::Ready(Woken::Datagrams(result, back));
                    }
                    *wake.waker.borrow_mut() = Some(cx.waker().clone());
                    if wake.woken.get() {
                        return Poll::Ready(Woken::Other);
                    }
                    if let Some(at) = next {
                        if timer.deadline() != at {
                            timer.as_mut().reset(at);
                        }
                        if timer.as_mut().poll(cx).is_ready() {
                            return Poll::Ready(Woken::Other);
                        }
                    }
                    if std::mem::replace(&mut polled, true) {
                        return Poll::Ready(Woken::Streams);
                    }
                    Poll::Pending
                })
                .await;
                match woken {
                    Woken::Datagrams(result, back) => break (result, back),
                    Woken::Other => {}
                    Woken::Streams => {
                        for conn in &conns {
                            let mut c = conn.borrow_mut();
                            if c.handlers.iter().any(|h| h.transport.is_some()) {
                                let c = &mut *c;
                                wake.notify(conn, &mut c.queued);
                            }
                        }
                    }
                }
            }
        };
        buf = back;
        let Segments {
            len, segment, from, ..
        } = match result {
            Ok(received) => received,
            // Errors on a UDP socket are reports about earlier sends.
            Err(_) => continue,
        };
        let now = micros_since(epoch);
        let Some(received) = buf.get_mut(..len) else {
            continue;
        };
        for datagram in received.chunks_mut(segment) {
            // Find the connection, or begin one.
            let conn = match packet::parse(datagram, CID_LEN) {
                Ok(header) => match routes.get(header.dcid) {
                    Some(conn) => Some(conn.clone()),
                    None if header.kind == Kind::Initial
                        && datagram.len() >= MIN_INITIAL
                        && draining_until.is_none() =>
                    {
                        let place = limit.as_ref().map(|l| l.admit(Some(from), Over::Udp));
                        if matches!(place, Some(None)) {
                            continue;
                        }
                        let mut local_cid = [0u8; CID_LEN];
                        let accepted = tls
                            .fill_random(&mut local_cid)
                            .and_then(|()| {
                                accept(quic_limits, header.dcid, header.scid, local_cid, now)
                            })
                            .ok()
                            .filter(|_| !routes.contains_key(&local_cid[..]));
                        accepted.map(|mut quic| {
                            quic.handshake_until(now.saturating_add(handshake));
                            let cids = vec![header.dcid.to_vec(), local_cid.to_vec()];
                            let conn = Rc::new(RefCell::new(Conn {
                                h3: Connection::new(quic, limits),
                                peer: from,
                                remote: Remote {
                                    addr: Some(from),
                                    tls: None,
                                },
                                handlers: Vec::new(),
                                cids: cids.clone(),
                                queued: false,
                                _place: place.flatten(),
                            }));
                            for cid in cids {
                                routes.insert(cid, conn.clone());
                            }
                            conns.push(conn.clone());
                            conn
                        })
                    }
                    None => None,
                },
                Err(PacketError::UnsupportedVersion) if datagram.len() >= MIN_INITIAL => {
                    if let Some((_, dcid, scid)) = packet::long_header_ids(datagram) {
                        let mut reply = Vec::with_capacity(64);
                        version_negotiation(dcid, scid, &mut reply);
                        drop(socket.send_to(reply, from).await);
                    }
                    None
                }
                Err(_) => None,
            };
            let Some(conn) = conn else {
                continue;
            };
            {
                let mut c = conn.borrow_mut();
                // Packets are only accepted from the address the connection
                // began at: this server does not follow a client that moves.
                if c.peer != from {
                    continue;
                }
                c.h3.set_date(&crate::date::now());
                let c = &mut *c;
                let remote = &mut c.remote;
                c.h3.receive_with(now, datagram, &mut |quic, req| {
                    learn(remote, quic);
                    service.is_stream(&view(req, &[], remote))
                });
                wake.notify(&conn, &mut c.queued);
            }
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    /// Whatever the sizes, each datagram arrives whole and in order.
    #[test]
    fn batches_keep_datagrams_apart() {
        let sizes = [
            1200, 1200, 1200, 300, 1200, 40, 1100, 1200, 1200, 1199, 1200, 1200, 7,
        ];
        kinetio::Runtime::new().unwrap().block_on(async move {
            let from = UdpSocket::bind("127.0.0.1:0").unwrap();
            let to = UdpSocket::bind("127.0.0.1:0").unwrap();
            let peer = to.local_addr().unwrap();
            let mut batch = Batch::default();
            let mut sends = 0;
            for (n, &size) in sizes.iter().enumerate() {
                assert!(batch.add(|out| {
                    out.resize(out.len() + size, n as u8);
                    true
                }));
                if batch.is_ready() {
                    batch.send(&from, peer).await;
                    sends += 1;
                }
            }
            assert!(!batch.add(|_| false));
            while !batch.buf.is_empty() {
                batch.send(&from, peer).await;
                sends += 1;
            }
            // 1200 x3 + 300, 1200 + 40, 1100, 1200 x2 + 1199, 1200 x2 + 7.
            assert_eq!(sends, 5);
            let mut buf = Vec::with_capacity(2048);
            for (n, &size) in sizes.iter().enumerate() {
                buf.clear();
                let (received, back) = to.recv_from(buf).await;
                buf = back;
                assert_eq!(received.unwrap().0, size);
                assert!(buf.iter().all(|&byte| byte == n as u8));
            }
        });
    }
}
