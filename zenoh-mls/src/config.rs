//! Configuration type for MLS sessions.

use openmls::prelude::Ciphersuite;
use zenoh::Config;

/// Configuration for establishing an MLS session over Zenoh.
///
/// This struct bundles the necessary configuration for both the underlying
/// Zenoh transport and the MLS cryptographic layer.
pub struct ZenohMlsConfig {
    /// Zenoh session configuration.
    pub zenoh_config: Config,
    /// MLS identity bytes (used to derive credentials and key packages).
    pub mls_identity: Vec<u8>,
    /// MLS ciphersuite used for groups created or joined by this session.
    pub ciphersuite: ConfigCiphersuite,
    /// Time, in milliseconds, to wait for membership-service join replies.
    pub join_query_timeout: u16,
    /// Maximum number of membership MLS messages retained in memory for replay.
    pub max_commit_history: usize,
}

/// Supported MLS ciphersuites for session configuration.
#[allow(non_camel_case_types)]
#[allow(clippy::upper_case_acronyms)]
#[derive(Debug, Clone, Copy, Default)]
pub enum ConfigCiphersuite {
    /// X25519 + AES-128-GCM + SHA-256 + Ed25519.
    #[default]
    MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519,
    /// X25519 + ChaCha20-Poly1305 + SHA-256 + Ed25519.
    MLS_128_DHKEMX25519_CHACHA20POLY1305_SHA256_Ed25519,
    /// P-256 + AES-128-GCM + SHA-256 + P-256 signatures.
    MLS_128_DHKEMP256_AES128GCM_SHA256_P256,
}

impl From<ConfigCiphersuite> for Ciphersuite {
    fn from(value: ConfigCiphersuite) -> Self {
        match value {
            ConfigCiphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519 => {
                Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519
            }
            ConfigCiphersuite::MLS_128_DHKEMX25519_CHACHA20POLY1305_SHA256_Ed25519 => {
                Ciphersuite::MLS_128_DHKEMX25519_CHACHA20POLY1305_SHA256_Ed25519
            }
            ConfigCiphersuite::MLS_128_DHKEMP256_AES128GCM_SHA256_P256 => {
                Ciphersuite::MLS_128_DHKEMP256_AES128GCM_SHA256_P256
            }
        }
    }
}

impl Default for ZenohMlsConfig {
    fn default() -> Self {
        Self {
            zenoh_config: Config::default(),
            mls_identity: Vec::new(),
            ciphersuite: ConfigCiphersuite::default(),
            join_query_timeout: 2000,
            max_commit_history: 5,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_mls_config_creation() {
        let config = ZenohMlsConfig {
            mls_identity: b"test_identity".to_vec(),
            ..Default::default()
        };

        assert_eq!(config.mls_identity, b"test_identity");
    }
}
