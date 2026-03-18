use openmls::group::{CreateMessageError, ProcessMessageError};
use openmls_rust_crypto::MemoryStorageError;
use thiserror::Error;

#[derive(Error, Debug)]
pub enum ZenohMlsError {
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

    #[error("Joining MlsGroup from Welcome failed: {0}")]
    MlsGroupJoinFailed(#[source] Box<dyn std::error::Error + Send + Sync>),

    #[error("Zenoh error: {0}")]
    ZenohError(#[source] Box<dyn std::error::Error + Send + Sync>),

    #[error("Unexpected MLS message type: {0}")]
    UnexpectedMlsMessageType(String),

    #[error("Serialization error: {0}")]
    SerializationError(#[source] Box<dyn std::error::Error + Send + Sync>),

    #[error("Group not found: {0}")]
    GroupNotFound(String),

    #[error("Message creation error: {0}")]
    MlsCreateMessageError(#[source] CreateMessageError),

    #[error("Message creation error: {0}")]
    MlsProcessMessageError(#[source] ProcessMessageError<MemoryStorageError>),
}

pub type Result<T> = std::result::Result<T, ZenohMlsError>;
