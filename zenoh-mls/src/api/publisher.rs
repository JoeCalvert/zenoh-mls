//! MLS publisher for encrypted message transmission.
//!
//! This module provides the [`MlsPublisher`] type for sending encrypted
//! messages to an MLS group.

use openmls::prelude::tls_codec::Serialize;
use zenoh::{
    bytes::{Encoding, ZBytes},
    pubsub::Publisher,
};

use crate::api::{group_runtime::GroupRuntime, session::MlsSession};
use crate::error::{Error, Result};
use std::sync::Arc;

/// An encrypted publisher for an MLS group.
///
/// `MlsPublisher` wraps a Zenoh publisher and automatically encrypts all
/// messages using MLS before transmission. The encryption uses the group's
/// current state and the publisher's identity.
pub struct MlsPublisher<'a> {
    inner: Publisher<'a>,
    session: MlsSession,
    runtime: Arc<GroupRuntime>,
}

impl<'a> MlsPublisher<'a> {
    /// Creates a new MLS publisher.
    ///
    /// # Arguments
    ///
    /// * `inner` - The underlying Zenoh publisher
    /// * `group` - The MLS group for encryption
    /// * `provider` - The cryptographic backend
    /// * `identity` - The identity for signing messages
    pub(crate) fn new(
        inner: Publisher<'a>,
        session: MlsSession,
        runtime: Arc<GroupRuntime>,
    ) -> Self {
        Self {
            inner,
            session,
            runtime,
        }
    }

    /// Encrypts and publishes a payload to the group.
    ///
    /// The payload is encrypted using MLS with the group's current state,
    /// then published via Zenoh with the appropriate encoding.
    ///
    /// # Arguments
    ///
    /// * `payload` - The data to encrypt and publish
    ///
    /// # Errors
    ///
    /// Returns an error if:
    /// - Message encryption fails
    /// - Serialization fails
    /// - Publishing fails
    #[tracing::instrument(skip(self, payload))]
    pub async fn put(&self, payload: impl Into<ZBytes>) -> Result<()> {
        let payload = payload.into();
        let plaintext = payload.to_bytes();
        tracing::debug!(
            key_expression = %self.runtime.key_expr(),
            payload_len = plaintext.len(),
            "encrypting payload"
        );
        let encrypted_payload = self
            .runtime
            .group()
            .create_message(
                self.session.provider(),
                self.session.identity().signature_keys(),
                plaintext.as_ref(),
            )
            .await?;

        let encrypted_payload_bytes = encrypted_payload
            .tls_serialize_detached()
            .map_err(Error::TlsSerialization)?;

        tracing::debug!(
            key_expression = %self.runtime.key_expr(),
            ciphertext_len = encrypted_payload_bytes.len(),
            "publishing encrypted payload"
        );

        self.inner
            .put(encrypted_payload_bytes)
            .encoding(Encoding::APPLICATION_OCTET_STREAM)
            .await?;

        Ok(())
    }

    /// Undeclares publisher and leaves the MLS group.
    #[tracing::instrument(skip(self))]
    pub async fn undeclare(self) -> Result<()> {
        tracing::debug!(key_expression = %self.runtime.key_expr(), "undeclaring publisher");
        self.inner
            .undeclare()
            .await
            .map_err(Error::ZenohUndeclare)?;
        self.session
            .release_local_group(self.runtime.key_expr())
            .await
    }
}
