pub struct MlsConfig {
    pub zenoh_config: zenoh::Config,
    pub mls_identity: Vec<u8>,
    pub group_manager: bool,
}
