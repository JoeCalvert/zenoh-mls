//! MLS subscriber for encrypted message reception.
//!
//! This module provides the [`MlsSubscriber`] type for receiving and
//! decrypting messages from an MLS group.

use std::sync::Arc;

use openmls::prelude::ProcessedMessageContent;
use openmls_rust_crypto::OpenMlsRustCrypto;
use zenoh::{handlers::fifo, key_expr::OwnedKeyExpr, pubsub::Subscriber, sample::Sample};

use crate::api::session::MlsSession;
use crate::error::{Error, Result};
use crate::mls::group::ZenohMlsGroup;

/// An encrypted subscriber for an MLS group.
///
/// `MlsSubscriber` wraps a Zenoh subscriber and automatically decrypts all
/// received messages using MLS. The decryption uses the group's current
/// state to recover the original plaintext.
pub struct MlsSubscriber {
    inner: Subscriber<fifo::FifoChannelHandler<Sample>>,
    session: MlsSession,
    key_expr: OwnedKeyExpr,
    group: ZenohMlsGroup,
    provider: Arc<OpenMlsRustCrypto>,
}

impl MlsSubscriber {
    /// Creates a new MLS subscriber.
    ///
    /// # Arguments
    ///
    /// * `inner` - The underlying Zenoh subscriber
    /// * `group` - The MLS group for decryption
    /// * `provider` - The cryptographic backend
    pub fn new(
        inner: Subscriber<fifo::FifoChannelHandler<Sample>>,
        session: MlsSession,
        key_expr: OwnedKeyExpr,
        group: ZenohMlsGroup,
        provider: Arc<OpenMlsRustCrypto>,
    ) -> Self {
        Self {
            inner,
            session,
            key_expr,
            group,
            provider,
        }
    }

    /// Receives and decrypts the next message from the group.
    ///
    /// This method:
    /// 1. Waits for the next Zenoh sample
    /// 2. Processes the encrypted MLS message
    /// 3. Returns the decrypted message content
    ///
    /// # Returns
    ///
    /// The [`ProcessedMessageContent`] which may contain:
    /// - Application message data
    /// - Staged commits (for group changes)
    /// - Other control information
    ///
    /// # Errors
    ///
    /// Returns an error if:
    /// - Receiving from Zenoh fails
    /// - MLS message processing fails
    /// - Decryption fails
    pub async fn recv_async(&self) -> Result<ProcessedMessageContent> {
        let sample = self
            .inner
            .recv_async()
            .await
            .map_err(Error::ZenohRecvAsync)?;

        println!(
            "Received encrypted message: {:?}",
            sample.payload().to_bytes()
        ); // TODO: use proper logging

        let processed_message = self
            .group
            .process_message(&self.provider, &sample.payload().to_bytes())
            .await?;

        let content = processed_message.into_content();
        println!("Decrypted message content: {:?}", &content);

        Ok(content)
    }

    pub async fn undeclare(self) -> Result<()> {
        self.inner
            .undeclare()
            .await
            .map_err(Error::ZenohUndeclare)?;
        self.session.release_local_group(&self.key_expr).await
    }
}
