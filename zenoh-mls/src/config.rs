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
