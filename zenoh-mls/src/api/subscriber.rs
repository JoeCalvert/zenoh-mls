//! MLS subscriber for encrypted message reception.
//!
//! This module provides the [`MlsSubscriber`] type for receiving and
//! decrypting messages from an MLS group.

use std::sync::Arc;

use openmls::{
    group::{ProcessMessageError, ValidationError},
    prelude::{ProcessedMessageContent, ProtocolMessage},
};
use zenoh::{handlers::fifo, pubsub::Subscriber, sample::Sample};

use crate::api::{group_runtime::GroupRuntime, session::MlsSession};
use crate::error::{Error, Result};
use crate::membership::protocol::{
    CommitHistoryRequest, CommitHistoryResponse, MlsKeyExpr, decode_protocol_message,
};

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

        let processed_message = match self
            .runtime
            .group()
            .process_message(
                self.session.provider(),
                decode_protocol_message(&ciphertext)?,
            )
            .await
        {
            Ok(processed_message) => processed_message,
            Err(err) if is_wrong_epoch(&err) => {
                catch_up_group(&self.session, self.runtime.key_expr(), self.runtime.group())
                    .await?;
                self.runtime
                    .group()
                    .process_message(
                        self.session.provider(),
                        decode_protocol_message(&ciphertext)?,
                    )
                    .await?
            }
            Err(err) => return Err(err),
        };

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

fn is_wrong_epoch(err: &Error) -> bool {
    matches!(
        err,
        Error::ProcessMessage(ProcessMessageError::ValidationError(
            ValidationError::WrongEpoch
        ))
    )
}

async fn catch_up_group(
    session: &MlsSession,
    key_expr: &zenoh::key_expr::OwnedKeyExpr,
    group: &crate::mls::group::GroupState,
) -> Result<()> {
    let commits = query_commit_history(session, key_expr, group.epoch().await).await?;
    for protocol_message in commits {
        let current_epoch = group.epoch().await;
        let message_epoch = protocol_message.epoch().as_u64();

        if message_epoch < current_epoch {
            continue;
        }

        if message_epoch > current_epoch {
            return Err(Error::UnexpectedMessageType(format!(
                "commit history for {key_expr} skipped from local epoch {current_epoch} to message epoch {message_epoch}"
            )));
        }

        apply_commit_message(session, group, protocol_message).await?;
    }

    Ok(())
}

async fn query_commit_history(
    session: &MlsSession,
    key_expr: &zenoh::key_expr::OwnedKeyExpr,
    current_epoch: u64,
) -> Result<Vec<ProtocolMessage>> {
    let mls_keyexpr = MlsKeyExpr::new(key_expr);
    let payload = postcard::to_stdvec(&CommitHistoryRequest { current_epoch })
        .map_err(|err| Error::UnexpectedMessageType(err.to_string()))?;

    let replies = session
        .inner()
        .get(mls_keyexpr.commit_history()?)
        .payload(payload)
        .timeout(session.join_query_timeout())
        .await
        .map_err(Error::ZenohGet)?;

    let reply = replies.recv_async().await.map_err(Error::ZenohRecvAsync)?;
    let sample = reply.result().map_err(|err| {
        let error_payload = err.payload().to_bytes();
        let error_message = String::from_utf8_lossy(&error_payload);
        Error::UnexpectedMessageType(format!(
            "commit history query failed: {}",
            error_message.trim()
        ))
    })?;

    let response: CommitHistoryResponse = postcard::from_bytes(&sample.payload().to_bytes())
        .map_err(|err| Error::UnexpectedMessageType(err.to_string()))?;

    match response {
        CommitHistoryResponse::Commits { commits } => commits
            .into_iter()
            .map(|bytes| decode_protocol_message(&bytes))
            .collect(),
        CommitHistoryResponse::Unavailable {
            oldest_available_epoch,
            service_epoch,
        } => Err(Error::UnexpectedMessageType(format!(
            "commit history unavailable for {key_expr}: current_epoch={current_epoch}, oldest_available_epoch={oldest_available_epoch}, service_epoch={service_epoch}"
        ))),
    }
}

async fn apply_commit_message(
    session: &MlsSession,
    group: &crate::mls::group::GroupState,
    protocol_message: ProtocolMessage,
) -> Result<()> {
    let processed_message = group
        .process_message(session.provider(), protocol_message)
        .await?;

    match processed_message.into_content() {
        ProcessedMessageContent::ProposalMessage(proposal) => {
            group
                .store_pending_proposal(session.provider(), *proposal)
                .await?;
            Ok(())
        }
        ProcessedMessageContent::StagedCommitMessage(commit) => {
            if commit.self_removed() {
                return Err(Error::UnexpectedMessageType(
                    "commit history removed local member".to_string(),
                ));
            }

            group
                .merge_staged_commit(session.provider(), *commit)
                .await?;
            Ok(())
        }
        _ => Err(Error::UnexpectedMessageType(
            "Expected ProposalMessage or StagedCommitMessage".to_string(),
        )),
    }
}
