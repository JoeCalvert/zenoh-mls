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
    pub ciphersuite: Ciphersuite,
    /// Time, in milliseconds, to wait for membership-service join replies.
    pub join_query_timeout: u16,
    /// Maximum number of membership MLS messages retained in memory for replay.
    pub max_commit_history: usize,
    /// Grace period, in milliseconds, for collecting membership operations into one MLS commit.
    pub batch_grace_period: u16,
    /// Maximum number of MLS operations to batch together in the membership service.
    pub max_batch_size: usize,
}

impl Default for ZenohMlsConfig {
    fn default() -> Self {
        Self {
            zenoh_config: Config::default(),
            mls_identity: Vec::new(),
            ciphersuite: Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519,
            join_query_timeout: 2000,
            max_commit_history: 5,
            batch_grace_period: 50,
            max_batch_size: 10,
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
