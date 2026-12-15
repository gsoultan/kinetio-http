//! What a server needs to accept connections.

use tachyon_crypto::p256::{KeyError, SigningKey};
use tachyon_crypto::pem;

use crate::wire::with_len;

/// The certificate or key could not be used.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConfigError {
    /// The certificate file holds no `CERTIFICATE` block, or is not PEM.
    NoCertificate,
    /// The private key could not be loaded.
    Key(KeyError),
    /// The private key does not belong to the first certificate.
    KeyMismatch,
    /// The certificate chain is too large to send.
    ChainTooLarge,
    /// An ALPN protocol name is empty or longer than 255 bytes.
    BadProtocol,
}

impl std::fmt::Display for ConfigError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ConfigError::NoCertificate => f.write_str("no certificate found"),
            ConfigError::Key(error) => error.fmt(f),
            ConfigError::KeyMismatch => {
                f.write_str("the private key does not match the certificate")
            }
            ConfigError::ChainTooLarge => f.write_str("the certificate chain is too large"),
            ConfigError::BadProtocol => f.write_str("invalid ALPN protocol name"),
        }
    }
}

impl std::error::Error for ConfigError {}

/// A server's certificate chain, key and protocol preferences. Build it
/// once and share it between connections.
#[derive(Clone, Debug)]
pub struct ServerConfig {
    /// The body of the Certificate handshake message, encoded once.
    pub(crate) certificate_message: Vec<u8>,
    pub(crate) key: SigningKey,
    pub(crate) alpn: Vec<Vec<u8>>,
}

/// The largest chain accepted: far above real chains, far below what the
/// three-byte lengths can carry.
const MAX_CHAIN: usize = 1 << 20;

impl ServerConfig {
    /// A configuration from PEM text: the certificate chain, the server's
    /// own certificate first, and its ECDSA P-256 private key.
    ///
    /// # Errors
    /// If either cannot be read, or they do not belong together.
    pub fn from_pem(certificates: &str, key: &str) -> Result<ServerConfig, ConfigError> {
        let chain: Vec<Vec<u8>> = pem::parse(certificates)
            .map_err(|_| ConfigError::NoCertificate)?
            .into_iter()
            .filter(|block| block.label == "CERTIFICATE")
            .map(|block| block.data)
            .collect();
        let key = SigningKey::from_pem(key).map_err(ConfigError::Key)?;
        ServerConfig::from_der(&chain, key)
    }

    /// A configuration from DER certificates, the server's own first, and
    /// its key.
    ///
    /// # Errors
    /// If the chain is empty or oversized, or the key is not the first
    /// certificate's.
    pub fn from_der(chain: &[Vec<u8>], key: SigningKey) -> Result<ServerConfig, ConfigError> {
        let leaf = chain.first().ok_or(ConfigError::NoCertificate)?;
        // The certificate carries the public key verbatim; a full X.509
        // parse is not needed to catch a mismatched pair.
        let public = key.verifying_key().to_sec1();
        if !leaf.windows(public.len()).any(|window| window == public) {
            return Err(ConfigError::KeyMismatch);
        }
        if chain.iter().map(Vec::len).sum::<usize>() > MAX_CHAIN || chain.iter().any(Vec::is_empty)
        {
            return Err(ConfigError::ChainTooLarge);
        }
        let mut message = vec![0]; // An empty certificate_request_context.
        with_len(&mut message, 3, |out| {
            for certificate in chain {
                with_len(out, 3, |out| out.extend_from_slice(certificate));
                out.extend_from_slice(&[0, 0]); // No extensions.
            }
        });
        Ok(ServerConfig {
            certificate_message: message,
            key,
            alpn: Vec::new(),
        })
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
        self.alpn = protocols.iter().map(|p| p.to_vec()).collect();
        Ok(self)
    }
}
