//! Error types for MLS operations.
//!
//! This module defines the [`Error`] enum that covers all failure modes

use openmls::{
    framing::errors::ProtocolMessageError,
    group::{
        AddMembersError, CommitToPendingProposalsError, CreateMessageError, LeaveGroupError,
        MergeCommitError, MergePendingCommitError, NewGroupError, ProcessMessageError,
        ProposeRemoveMemberError, ProposeSelfUpdateError, RemoveMembersError, SelfUpdateError,
        WelcomeError,
    },
    prelude::{CryptoError, KeyPackageNewError, KeyPackageVerifyError, tls_codec},
};
use openmls_rust_crypto::MemoryStorageError;
use thiserror::Error;

/// All error types that can occur during MLS operations.

#[derive(Error, Debug)]
pub enum Error {
    #[error("MLS signature keypair creation failed")]
    SignatureKeyPairCreation(#[from] CryptoError),

    #[error(transparent)]
    KeyPackageCreation(#[from] KeyPackageNewError),

    #[error(transparent)]
    KeyPackageValidation(#[from] KeyPackageVerifyError),

    #[error("Storage failed: {0}")]
    Storage(#[source] Box<dyn std::error::Error + Send + Sync>),

    #[error(transparent)]
    GroupCreation(#[from] NewGroupError<MemoryStorageError>),

    #[error(transparent)]
    AddMembers(#[from] AddMembersError<MemoryStorageError>),

    #[error(transparent)]
    RemoveMembers(#[from] RemoveMembersError<MemoryStorageError>),

    #[error(transparent)]
    LeaveGroup(#[from] LeaveGroupError<MemoryStorageError>),

    #[error(transparent)]
    ProposeRemoveMember(#[from] ProposeRemoveMemberError<MemoryStorageError>),

    #[error(transparent)]
    SelfUpdate(#[from] SelfUpdateError<MemoryStorageError>),

    #[error(transparent)]
    ProposeSelfUpdate(#[from] ProposeSelfUpdateError<MemoryStorageError>),

    #[error(transparent)]
    CommitToPendingProposals(#[from] CommitToPendingProposalsError<MemoryStorageError>),

    #[error(transparent)]
    MergePendingCommit(#[from] MergePendingCommitError<MemoryStorageError>),

    #[error(transparent)]
    MergeStagedCommit(#[from] MergeCommitError<MemoryStorageError>),

    #[error(transparent)]
    CreateMessage(#[from] CreateMessageError),

    #[error(transparent)]
    ProcessMessage(#[from] ProcessMessageError<MemoryStorageError>),

    #[error(transparent)]
    ProtocolMessage(#[from] ProtocolMessageError),

    #[error(transparent)]
    NewStagedWelcome(#[from] WelcomeError<MemoryStorageError>),

    #[error(transparent)]
    GroupFromStagedWelcome(WelcomeError<MemoryStorageError>),

    #[error("Group not found: {0}")]
    GroupNotFound(String),

    #[error("Invalid configuration: {0}")]
    InvalidConfiguration(String),

    #[error("Authorization denied: {0}")]
    AuthorizationDenied(String),

    #[error("Unexpected MLS message type: {0}")]
    UnexpectedMessageType(String),

    #[error(transparent)]
    TlsSerialization(tls_codec::Error),

    #[error(transparent)]
    TlsDeserialization(tls_codec::Error),

    #[error(transparent)]
    ZenohOpen(#[from] zenoh::Error),

    #[error("Zenoh put failed")]
    ZenohPut(#[source] zenoh::Error),

    #[error("Zenoh get failed")]
    ZenohGet(#[source] zenoh::Error),

    #[error("Zenoh receive async failed")]
    ZenohRecvAsync(#[source] zenoh::Error),

    #[error("Zenoh declare subscriber failed")]
    ZenohDeclareSubscriber(#[source] zenoh::Error),

    #[error("Zenoh declare publisher failed")]
    ZenohDeclarePublisher(#[source] zenoh::Error),

    #[error("Zenoh undeclare failed")]
    ZenohUndeclare(#[source] zenoh::Error),

    #[error("Invalid Zenoh key expression `{key_expr}`")]
    ZenohInvalidKeyExpression {
        key_expr: String,
        #[source]
        source: zenoh::Error,
    },

    #[error("Operation timed out: {0}")]
    Timeout(String),
}

/// Result type alias for Zenoh MLS operations.
pub type Result<T> = std::result::Result<T, Error>;
