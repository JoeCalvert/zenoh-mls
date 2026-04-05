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
mod api;
mod auth;
mod config;
mod error;
mod membership;
mod mls;
mod transport;

pub use config::{ConfigCiphersuite, ZenohMlsConfig};
pub use error::{Error, Result};

// The goal of the public API of zenoh-mls is to be transparent
// with respect to Zenoh original APIs.
pub use api::publisher::MlsPublisher;
pub use api::session::{MembershipServiceStatus, MlsSession};
pub use api::subscriber::MlsSubscriber;
pub use auth::{
    AllowAllAuthenticationService, AllowListAuthenticationService, AuthenticationService,
    JoinContext,
};
