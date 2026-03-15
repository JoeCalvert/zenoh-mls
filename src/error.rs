use thiserror::Error;

#[derive(Error, Debug)]
pub enum MlsError {
    #[error("Key generation failed: {0}")]
    KeyGenerationFailed(#[source] Box<dyn std::error::Error + Send + Sync>),

    #[error("Storage failed: {0}")]
    StorageFailed(#[source] Box<dyn std::error::Error + Send + Sync>),

    #[error("Zenoh session failed to open: {0}")]
    ZenohSessionFailed(#[source] Box<dyn std::error::Error + Send + Sync>),

    #[error("Random generation failed: {0}")]
    RandomGenerationFailed(#[source] Box<dyn std::error::Error + Send + Sync>),

    #[error("MlsGroup creation failed: {0}")]
    MlsGroupCreationFailed(#[source] Box<dyn std::error::Error + Send + Sync>),
}

pub type Result<T> = std::result::Result<T, MlsError>;
