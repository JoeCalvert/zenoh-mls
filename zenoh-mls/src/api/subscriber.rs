//! MLS subscriber for encrypted message reception.
//!
//! This module provides the [`MlsSubscriber`] type for receiving and
//! decrypting messages from an MLS group.

use std::sync::Arc;

use openmls::prelude::ProcessedMessageContent;
use zenoh::{handlers::fifo, pubsub::Subscriber, sample::Sample};

use crate::api::{group_runtime::GroupRuntime, session::MlsSession};
use crate::error::{Error, Result};
use crate::membership::decode_protocol_message;

/// An encrypted subscriber for an MLS group.
///
/// `MlsSubscriber` wraps a Zenoh subscriber and automatically decrypts all
/// received messages using MLS. The decryption uses the group's current
/// state to recover the original plaintext.
pub struct MlsSubscriber {
    inner: Subscriber<fifo::FifoChannelHandler<Sample>>,
    session: MlsSession,
    runtime: Arc<GroupRuntime>,
}

impl MlsSubscriber {
    /// Creates a new MLS subscriber.
    ///
    /// # Arguments
    ///
    /// * `inner` - The underlying Zenoh subscriber
    /// * `group` - The MLS group for decryption
    /// * `provider` - The cryptographic backend
    pub(crate) fn new(
        inner: Subscriber<fifo::FifoChannelHandler<Sample>>,
        session: MlsSession,
        runtime: Arc<GroupRuntime>,
    ) -> Self {
        Self {
            inner,
            session,
            runtime,
        }
    }

    /// Receives and decrypts the next message from the group.
    ///
    /// This method:
    /// 1. Waits for the next Zenoh sample
    /// 2. Decodes the received bytes into an MLS protocol message
    /// 3. Processes the decoded MLS message
    /// 4. Returns the decrypted message content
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
    #[tracing::instrument(skip(self))]
    pub async fn recv_async(&self) -> Result<ProcessedMessageContent> {
        tracing::debug!(key_expression = %self.runtime.key_expr(), "waiting for encrypted payload");

        let sample = self
            .inner
            .recv_async()
            .await
            .map_err(Error::ZenohRecvAsync)?;

        let ciphertext = sample.payload().to_bytes();
        tracing::debug!(
            key_expression = %self.runtime.key_expr(),
            ciphertext_len = ciphertext.len(),
            "received encrypted payload"
        );

        let processed_message = self
            .runtime
            .group()
            .process_message(
                self.session.provider(),
                decode_protocol_message(&ciphertext, "application message")?,
            )
            .await?;

        let content = processed_message.into_content();
        tracing::debug!(
            key_expression = %self.runtime.key_expr(),
            message_kind = ?content,
            "decrypted incoming message"
        );

        Ok(content)
    }

    /// Undeclares subscriber and leaves the MLS group.
    #[tracing::instrument(skip(self))]
    pub async fn undeclare(self) -> Result<()> {
        tracing::debug!(key_expression = %self.runtime.key_expr(), "undeclaring subscriber");
        self.inner
            .undeclare()
            .await
            .map_err(Error::ZenohUndeclare)?;
        self.session
            .release_local_group(self.runtime.key_expr())
            .await
    }
}
