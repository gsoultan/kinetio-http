//! What a server needs to accept connections.

use std::sync::Arc;

use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};

/// The certificate or key could not be used.
#[derive(Clone, Debug, PartialEq)]
pub enum ConfigError {
    /// The certificate text holds no `CERTIFICATE` block, or is not PEM.
    NoCertificate,
    /// The private key text holds no private key, or is not PEM.
    NoKey,
    /// The key or certificate was refused: an unsupported key type, or a
    /// key that does not belong to the certificate.
    Rejected(rustls::Error),
    /// An ALPN protocol name is empty or longer than 255 bytes.
    BadProtocol,
}

impl std::fmt::Display for ConfigError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ConfigError::NoCertificate => f.write_str("no certificate found"),
            ConfigError::NoKey => f.write_str("no private key found"),
            ConfigError::Rejected(error) => write!(f, "certificate or key refused: {error}"),
            ConfigError::BadProtocol => f.write_str("invalid ALPN protocol name"),
        }
    }
}

impl std::error::Error for ConfigError {}

/// A server's certificate chain, key and protocol preferences. Build it
/// once and share it between connections.
#[derive(Clone, Debug)]
pub struct ServerConfig {
    inner: Arc<rustls::ServerConfig>,
}

impl ServerConfig {
    /// A configuration from PEM text: the certificate chain, the server's
    /// own certificate first, and its private key (PKCS#8, SEC1 or
    /// PKCS#1).
    ///
    /// # Errors
    /// If either cannot be read, or they do not belong together.
    pub fn from_pem(certificates: &str, key: &str) -> Result<ServerConfig, ConfigError> {
        let chain: Vec<CertificateDer<'static>> =
            CertificateDer::pem_slice_iter(certificates.as_bytes())
                .collect::<Result<_, _>>()
                .map_err(|_| ConfigError::NoCertificate)?;
        if chain.is_empty() {
            return Err(ConfigError::NoCertificate);
        }
        let key = PrivateKeyDer::from_pem_slice(key.as_bytes()).map_err(|_| ConfigError::NoKey)?;
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let config = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(ConfigError::Rejected)?
            .with_no_client_auth()
            .with_single_cert(chain, key)
            .map_err(ConfigError::Rejected)?;
        Ok(ServerConfig::from_rustls(config))
    }

    /// Wrap a rustls configuration built elsewhere, for the settings this
    /// type has no method for.
    #[must_use]
    pub fn from_rustls(config: rustls::ServerConfig) -> ServerConfig {
        ServerConfig {
            inner: Arc::new(config),
        }
    }

    /// Set the application protocols to negotiate with ALPN, most
    /// preferred first, for example `[b"h2", b"http/1.1"]`.
    ///
    /// # Errors
    /// If a name is empty or longer than 255 bytes.
    pub fn alpn(mut self, protocols: &[&[u8]]) -> Result<ServerConfig, ConfigError> {
        if protocols.iter().any(|p| p.is_empty() || p.len() > 255) {
            return Err(ConfigError::BadProtocol);
        }
        Arc::make_mut(&mut self.inner).alpn_protocols =
            protocols.iter().map(|p| p.to_vec()).collect();
        Ok(self)
    }

    /// The rustls configuration underneath.
    #[must_use]
    pub fn rustls(&self) -> &Arc<rustls::ServerConfig> {
        &self.inner
    }

    /// A rustls configuration for QUIC from this one: the same
    /// certificate and key, TLS 1.3, and `protocols` for ALPN (`h3` for
    /// HTTP/3).
    #[must_use]
    pub fn for_quic(&self, protocols: &[&[u8]]) -> Arc<rustls::ServerConfig> {
        let mut config = (*self.inner).clone();
        config.alpn_protocols = protocols.iter().map(|p| p.to_vec()).collect();
        // QUIC allows early data only all or nothing; this server takes
        // none.
        config.max_early_data_size = 0;
        Arc::new(config)
    }

    /// Fill `buf` with random bytes from the cryptography provider.
    ///
    /// # Errors
    /// If the provider's generator fails.
    pub fn fill_random(&self, buf: &mut [u8]) -> Result<(), rustls::Error> {
        self.inner
            .crypto_provider()
            .secure_random
            .fill(buf)
            .map_err(|_| rustls::Error::FailedToGetRandomBytes)
    }
}

/// Where Linux distributions keep the bundle of trusted root
/// certificates.
const SYSTEM_BUNDLES: [&str; 5] = [
    "/etc/ssl/certs/ca-certificates.crt",
    "/etc/pki/tls/certs/ca-bundle.crt",
    "/etc/ssl/ca-bundle.pem",
    "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem",
    "/etc/ssl/cert.pem",
];

/// What a client needs to connect: the root certificates it trusts.
/// Build it once and share it between connections.
#[derive(Clone, Debug)]
pub struct ClientConfig {
    inner: Arc<rustls::ClientConfig>,
}

impl ClientConfig {
    /// Trust the certificates in `pem`, and no others.
    ///
    /// # Errors
    /// If `pem` holds no certificate that can be used.
    pub fn with_roots_pem(pem: &str) -> Result<ClientConfig, ConfigError> {
        let mut roots = rustls::RootCertStore::empty();
        for certificate in CertificateDer::pem_slice_iter(pem.as_bytes()) {
            let certificate = certificate.map_err(|_| ConfigError::NoCertificate)?;
            // A bundle may hold certificates this library cannot use;
            // the rest still count.
            let _ = roots.add(certificate);
        }
        if roots.is_empty() {
            return Err(ConfigError::NoCertificate);
        }
        ClientConfig::with_roots(roots)
    }

    /// Trust the operating system's root certificates: the bundle named
    /// by the `SSL_CERT_FILE` environment variable, or else the first of
    /// the usual Linux locations that exists.
    ///
    /// # Errors
    /// If no bundle is found or none of its certificates can be used.
    pub fn system() -> Result<ClientConfig, ConfigError> {
        let named = std::env::var("SSL_CERT_FILE").ok();
        let paths = named.iter().map(String::as_str).chain(SYSTEM_BUNDLES);
        for path in paths {
            if let Ok(pem) = std::fs::read_to_string(path) {
                return ClientConfig::with_roots_pem(&pem);
            }
        }
        Err(ConfigError::NoCertificate)
    }

    fn with_roots(roots: rustls::RootCertStore) -> Result<ClientConfig, ConfigError> {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let mut config = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(ConfigError::Rejected)?
            .with_root_certificates(roots)
            .with_no_client_auth();
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        Ok(ClientConfig::from_rustls(config))
    }

    /// Set the application protocols to offer with ALPN, most preferred
    /// first. The default is `http/1.1`; an HTTP/2 client offers `h2`.
    ///
    /// # Errors
    /// If a name is empty or longer than 255 bytes.
    pub fn alpn(mut self, protocols: &[&[u8]]) -> Result<ClientConfig, ConfigError> {
        if protocols.iter().any(|p| p.is_empty() || p.len() > 255) {
            return Err(ConfigError::BadProtocol);
        }
        Arc::make_mut(&mut self.inner).alpn_protocols =
            protocols.iter().map(|p| p.to_vec()).collect();
        Ok(self)
    }

    /// Wrap a rustls configuration built elsewhere: for client
    /// certificates, or roots from another source.
    #[must_use]
    pub fn from_rustls(config: rustls::ClientConfig) -> ClientConfig {
        ClientConfig {
            inner: Arc::new(config),
        }
    }

    /// The rustls configuration underneath.
    #[must_use]
    pub fn rustls(&self) -> &Arc<rustls::ClientConfig> {
        &self.inner
    }
}
