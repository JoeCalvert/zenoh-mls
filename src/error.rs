use openmls::{
    framing::errors::ProtocolMessageError,
    group::{
        CreateMessageError, MergeCommitError, MergePendingCommitError, NewGroupError,
        ProcessMessageError, WelcomeError,
    },
    prelude::{CryptoError, KeyPackageNewError, KeyPackageVerifyError},
};
use openmls_rust_crypto::MemoryStorageError;
use thiserror::Error;

#[derive(Error, Debug)]
pub enum ZenohMlsError {
    #[error("MLS error: {0}")]
    Mls(#[from] MlsError),

    #[error("Zenoh error: {0}")]
    Zenoh(#[from] ZenohError),
}

#[derive(Error, Debug)]
pub enum MlsError {
    #[error("MLS Signature KeyPair creation failed: {0}")]
    SignatureKeyPairCreationError(#[from] CryptoError),

    #[error("MLS KeyPackage creation failed: {0}")]
    KeyPackageCreationError(#[from] KeyPackageNewError),

    #[error("MLS KeyPackage validation failed: {0}")]
    KeyPackageValidationError(#[from] KeyPackageVerifyError),

    #[error("Storage failed: {0}")]
    StorageError(#[source] Box<dyn std::error::Error + Send + Sync>),

    #[error("MlsGroup creation failed: {0}")]
    GroupCreationError(#[from] NewGroupError<MemoryStorageError>),

    #[error("Joining MlsGroup from Welcome failed: {0}")]
    AddMemberError(#[source] Box<dyn std::error::Error + Send + Sync>),

    #[error("Merge pending commit error: {0}")]
    MergePendingCommitError(#[from] MergePendingCommitError<MemoryStorageError>),

    #[error("Merge staged commit error: {0}")]
    MergeStagedCommitError(#[from] MergeCommitError<MemoryStorageError>),

    #[error("Message creation error: {0}")]
    CreateMessageError(#[from] CreateMessageError),

    #[error("Message creation error: {0}")]
    ProcessMessageError(#[from] ProcessMessageError<MemoryStorageError>),

    #[error("Conversion to ProtocolMessage failed: {0}")]
    ProtocolMessageError(#[from] ProtocolMessageError),

    #[error("Getting StagedWelcome from Welcome failed: {0}")]
    NewStagedWelcomeError(WelcomeError<MemoryStorageError>),

    #[error("Getting MlsGroup from StagedWelcome failed: {0}")]
    GroupFromStagedWelcomeError(WelcomeError<MemoryStorageError>),

    #[error("Group not found: {0}")]
    GroupNotFound(String),

    #[error("Unexpected MLS message type: {0}")]
    UnexpectedMessageType(String),

    #[error("TLS serialization error: {0}")]
    TlsSerializationError(#[source] Box<dyn std::error::Error + Send + Sync>),

    #[error("TLS deserialization error: {0}")]
    TlsDeserializationError(#[source] Box<dyn std::error::Error + Send + Sync>),
}

#[derive(Error, Debug)]
pub enum ZenohError {
    #[error("Zenoh session open failed: {0}")]
    OpenSessionError(zenoh::Error),

    #[error("Zenoh put failed: {0}")]
    PutError(zenoh::Error),

    #[error("Zenoh get failed: {0}")]
    GetError(zenoh::Error),

    #[error("Zenoh receive async failed: {0}")]
    RecvAsyncError(zenoh::Error),

    #[error("Zenoh declare subscriber failed: {0}")]
    DeclareSubError(zenoh::Error),

    #[error("Zenoh declare publisher failed: {0}")]
    DeclarePubError(zenoh::Error),

    #[error("Zenoh undeclare failed: {0}")]
    UndeclareError(zenoh::Error),
}

pub type Result<T> = std::result::Result<T, ZenohMlsError>;
