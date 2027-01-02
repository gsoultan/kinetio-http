//! Whom a connection is with.

use std::net::SocketAddr;
use std::rc::Rc;

use kinetio_http_core::{Request, TlsInfo};

/// What every request of a connection is told about its other end.
#[derive(Clone, Default)]
pub(crate) struct Remote {
    pub(crate) addr: Option<SocketAddr>,
    /// What the handshake settled, if there was one.
    pub(crate) tls: Option<Rc<TlsInfo>>,
}

impl Remote {
    /// `request`, saying where it came from.
    pub(crate) fn sign<'a>(&'a self, request: Request<'a>) -> Request<'a> {
        request.with_peer(self.addr).with_tls(self.tls.as_deref())
    }
}
