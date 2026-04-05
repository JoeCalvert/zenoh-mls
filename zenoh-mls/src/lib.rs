//! MLS (Messaging Layer Security) integration for the Zenoh protocol.
//!
//! This crate provides end-to-end encrypted communication over Zenoh using the
//! [MLS protocol](https://www.rfc-editor.org/rfc/rfc9420.html).
//!
//! The crate is built around the [`MlsSession`] type, which manages cryptographic
//! state and group membership:
//!
//! - **Groups**: Each Zenoh key expression maps to an MLS group. Members can
//!   send encrypted messages using [`MlsPublisher`] and receive using [`MlsSubscriber`].
use openmls::prelude::Ciphersuite;

mod api;
mod auth;
mod config;
mod error;
mod membership;
mod mls;
mod transport;

/// Default ciphersuite for MLS operations.
// TODO: Make the ciphersuite configurable
const DEFAULT_CIPHERSUITE: Ciphersuite = Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519;

pub use config::ZenohMlsConfig;
pub use error::{Error, Result};

// The goal of the public API of zenoh-mls is to be transparent
// with respect to Zenoh original APIs.
pub use api::publisher::MlsPublisher;
pub use api::session::MlsSession;
pub use api::subscriber::MlsSubscriber;
pub use auth::{
    AllowAllAuthenticationService, AllowListAuthenticationService, AuthenticationService,
    JoinContext,
};
