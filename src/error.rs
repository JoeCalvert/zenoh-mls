use thiserror::Error;

#[derive(Error, Debug)]
pub enum MlsError {
    #[error("Key generation failed: {0}")]
    KeyGenerationFailed(#[source] Box<dyn std::error::Error + Send + Sync>),

    #[error("Storage failed: {0}")]
    StorageFailed(#[source] Box<dyn std::error::Error + Send + Sync>),
}

pub type Result<T> = std::result::Result<T, MlsError>;
