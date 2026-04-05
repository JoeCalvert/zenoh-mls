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
    // MLS ciphersuite to be used. All members of the same group must use the same ciphersuite.
    pub ciphersuite: ConfigCiphersuite,
    // Time in milis to wait for a reply when querying to join an MLS group.
    pub join_query_timeout: u16,
    // Whether this session will be running the membership service or not.
    pub membership_service: bool,
}

#[allow(non_camel_case_types)]
#[allow(clippy::upper_case_acronyms)]
#[derive(Debug, Clone, Copy, Default)]
pub enum ConfigCiphersuite {
    #[default]
    MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519,
    MLS_128_DHKEMX25519_CHACHA20POLY1305_SHA256_Ed25519,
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
            join_query_timeout: 1000,
            membership_service: false,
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
