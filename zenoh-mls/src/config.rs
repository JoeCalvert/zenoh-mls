//! Configuration type for MLS sessions.

use zenoh::Config;

/// Configuration for establishing an MLS session over Zenoh.
///
/// This struct bundles the necessary configuration for both the underlying
/// Zenoh transport and the MLS cryptographic layer.
pub struct MlsConfig {
    /// Zenoh session configuration.
    pub zenoh_config: Config,
    /// MLS identity bytes (used to derive credentials and key packages).
    pub mls_identity: Vec<u8>,
    /// Whether this participant should act as group manager.
    pub group_manager: bool,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_mls_config_creation() {
        let config = MlsConfig {
            zenoh_config: Config::default(),
            mls_identity: b"test_identity".to_vec(),
            group_manager: true,
        };

        assert_eq!(config.mls_identity, b"test_identity");
        assert!(config.group_manager);
    }
}
