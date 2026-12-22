//! The TLS settings the clients take, whether or not TLS is compiled in.

#[cfg(feature = "tls")]
pub use kinetio_http_tls::ClientConfig;

/// What a client trusts, for connections over TLS.
///
/// This build has no TLS (the `tls` feature is off), so no value of this
/// type exists. It is here so that calls that pass `None` for it compile
/// the same with the feature and without.
#[cfg(not(feature = "tls"))]
#[derive(Clone, Debug)]
pub struct ClientConfig(std::convert::Infallible);

#[cfg(not(feature = "tls"))]
impl ClientConfig {
    /// Stands in for the code that would use a configuration.
    pub(crate) fn absent(&self) -> ! {
        match self.0 {}
    }
}

/// The system's root certificates, or why there can be no TLS.
#[cfg(feature = "tls")]
pub(crate) fn system() -> Result<ClientConfig, crate::ClientError> {
    ClientConfig::system().map_err(|error| {
        crate::ClientError::Tls(std::io::Error::new(std::io::ErrorKind::NotFound, error))
    })
}

/// The system's root certificates, or why there can be no TLS.
#[cfg(not(feature = "tls"))]
pub(crate) fn system() -> Result<ClientConfig, crate::ClientError> {
    Err(crate::ClientError::Tls(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "this build has no TLS: enable the `tls` feature",
    )))
}
