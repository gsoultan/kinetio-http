use std::any::Any;
use std::fmt;
use std::sync::Arc;

/// What the handshake of a TLS connection settled.
#[derive(Clone, Default)]
#[non_exhaustive]
pub struct TlsInfo {
    /// The host name the client asked for (SNI), in lowercase. A client
    /// that asks for an address sends none. A request may name another
    /// host in its `host` header; whether that is allowed is up to the
    /// service.
    pub server_name: Option<String>,
    /// The client's certificate and those it sent along to prove it, each
    /// as DER, its own first. Empty if it presented none, which depends on
    /// whether it was asked. How much they prove depends on the verifier
    /// that the server was configured with.
    pub certificates: Vec<Vec<u8>>,
    /// The TLS version, as in the protocol: `0x0304` for TLS 1.3.
    pub version: u16,
    /// The cipher suite, as in the protocol.
    pub cipher_suite: u16,
    /// What whoever chose the connection's settings wants to know when its
    /// requests come. See [`TlsInfo::mark`].
    pub mark: Option<Arc<dyn Any + Send + Sync>>,
}

impl TlsInfo {
    /// What was left here when the connection's settings were chosen, if it
    /// is a `T`.
    #[must_use]
    pub fn mark<T: Any>(&self) -> Option<&T> {
        self.mark.as_ref()?.downcast_ref()
    }
}

impl fmt::Debug for TlsInfo {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TlsInfo")
            .field("server_name", &self.server_name)
            .field("certificates", &self.certificates.len())
            .field("version", &self.version)
            .field("cipher_suite", &self.cipher_suite)
            .finish_non_exhaustive()
    }
}
