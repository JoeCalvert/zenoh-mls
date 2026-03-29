//! MLS publisher for encrypted message transmission.
//!
//! This module provides the [`MlsPublisher`] type for sending encrypted
//! messages to an MLS group.

use std::sync::Arc;

use openmls::prelude::tls_codec::Serialize;
use openmls_rust_crypto::OpenMlsRustCrypto;
use zenoh::{
    bytes::{Encoding, ZBytes},
    key_expr::OwnedKeyExpr,
    pubsub::Publisher,
};

use crate::api::session::MlsSession;
use crate::error::{Error, Result};
use crate::{mls::group::ZenohMlsGroup, mls::identity::MlsIdentity};

/// An encrypted publisher for an MLS group.
///
/// `MlsPublisher` wraps a Zenoh publisher and automatically encrypts all
/// messages using MLS before transmission. The encryption uses the group's
/// current state and the publisher's identity.
pub struct MlsPublisher<'a> {
    inner: Publisher<'a>,
    session: MlsSession,
    key_expr: OwnedKeyExpr,
    group: ZenohMlsGroup,
    provider: Arc<OpenMlsRustCrypto>,
    identity: Arc<MlsIdentity>,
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
    pub fn new(
        inner: Publisher<'a>,
        session: MlsSession,
        key_expr: OwnedKeyExpr,
        group: ZenohMlsGroup,
        provider: Arc<OpenMlsRustCrypto>,
        identity: Arc<MlsIdentity>,
    ) -> Self {
        Self {
            inner,
            session,
            key_expr,
            group,
            provider,
            identity,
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
    pub async fn put(&self, payload: impl Into<ZBytes>) -> Result<()> {
        let encrypted_payload = self
            .group
            .create_message(
                &self.provider,
                self.identity.signature_keys(),
                payload.into().to_bytes().as_ref(),
            )
            .await?;

        let encrypted_payload_bytes = encrypted_payload
            .tls_serialize_detached()
            .map_err(Error::TlsSerialization)?;

        self.inner
            .put(encrypted_payload_bytes)
            .encoding(Encoding::APPLICATION_OCTET_STREAM)
            .await?;

        Ok(())
    }

    pub async fn undeclare(self) -> Result<()> {
        self.inner
            .undeclare()
            .await
            .map_err(Error::ZenohUndeclare)?;
        self.session.release_local_group(&self.key_expr).await
    }
}
