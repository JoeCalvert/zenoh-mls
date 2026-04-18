//! Commit synchronization for general MLS operations common to all members
//! (like processing group commits).
//!
//! This module provides the [`CommitSync`] type, which monitors and processes
//! MLS commits to keep the local group state synchronized.

use openmls::{
    group::{ProcessMessageError, ValidationError},
    prelude::{ProcessedMessageContent, ProtocolMessage, Sender},
};
use tokio::task::JoinHandle;
use zenoh::handlers::fifo;
use zenoh::key_expr::OwnedKeyExpr;
use zenoh::pubsub::Subscriber;
use zenoh::sample::Sample;

use crate::api::session::MlsSession;
use crate::error::{Error, Result};
use crate::membership::protocol::decode_protocol_message;
use crate::mls::group::GroupState;

/// Processes MLS commits to maintain group state synchronization.
///
/// `CommitSync` subscribes to commit messages from other group members and
/// processes them to update the local group state.
pub(crate) struct CommitSync {
    /// Handle for the spawned async task.
    task_handle: JoinHandle<()>,
}

enum CommitProcessOutcome {
    Continue,
    LocalMemberRemoved,
}

// CommitSync monitors commits on a given group and updates local MlsGroups accordingly
impl CommitSync {
    /// Spawns a new commit synchronizer from an already-declared subscriber.
    ///
    /// The synchronizer processes incoming commit messages in a background
    /// task.
    ///
    /// # Arguments
    ///
    /// * `session` - The MLS session containing group state
    /// * `key_expr` - The key expression identifying the group
    ///
    /// # Errors
    ///
    /// Returns an error if:
    /// - The group is not found in the session
    /// - Task spawning fails
    #[tracing::instrument(skip(session, sub), fields(key_expression = %key_expr))]
    pub async fn spawn(
        session: MlsSession,
        key_expr: &OwnedKeyExpr,
        sub: Subscriber<fifo::FifoChannelHandler<Sample>>,
    ) -> Result<Self> {
        let group = session
            .get_group(key_expr)
            .await
            .ok_or(Error::GroupNotFound(format!(
                "Group {} not found.",
                key_expr
            )))?;

        let session = session.clone();
        let group = group.clone();
        let key_expr = key_expr.to_owned();

        let task_handle = tokio::spawn(async move {
            while let Ok(sample) = sub.recv_async().await {
                match Self::process_commit(&session, &key_expr, &group, sample).await {
                    Ok(CommitProcessOutcome::Continue) => {}
                    Ok(CommitProcessOutcome::LocalMemberRemoved) => break,
                    Err(e) => {
                        if matches!(
                            e,
                            Error::ProcessMessage(ProcessMessageError::ValidationError(
                                ValidationError::CannotDecryptOwnMessage
                            ))
                        ) || matches!(
                            e,
                            Error::ProcessMessage(ProcessMessageError::ValidationError(
                                ValidationError::WrongEpoch
                            ))
                        ) {
                            tracing::debug!(
                                key_expression = %key_expr,
                                "ignoring stale or locally echoed commit in commit sync"
                            );
                        } else {
                            tracing::error!(key_expression = %key_expr, error = %e, "failed to process commit");
                        }
                    }
                }
            }
        });

        Ok(Self { task_handle })
    }

    pub(crate) fn abort(self) {
        self.task_handle.abort();
    }

    /// Processes a single commit message from a Zenoh sample.
    ///
    /// # Arguments
    ///
    /// * `provider` - The cryptographic backend
    /// * `group` - The group to process the commit for
    /// * `sample` - The Zenoh sample containing the serialized commit
    ///
    /// # Errors
    ///
    /// Returns an error if:
    /// - Deserialization fails
    /// - Message conversion fails
    /// - Processing fails
    /// - The message is not a staged commit (unexpected message type)
    #[tracing::instrument(skip(session, group, sample), fields(key_expression = %key_expr))]
    async fn process_commit(
        session: &MlsSession,
        key_expr: &OwnedKeyExpr,
        group: &GroupState,
        sample: Sample,
    ) -> Result<CommitProcessOutcome> {
        let payload = sample.payload().to_bytes();
        let protocol_message = decode_protocol_message(&payload)?;

        let own_leaf_index = group.own_leaf_index().await;
        if let ProtocolMessage::PublicMessage(ref public_message) = protocol_message
            && public_message.sender() == &Sender::Member(own_leaf_index)
        {
            tracing::trace!("ignoring locally originated commit");
            return Ok(CommitProcessOutcome::Continue);
        }

        let processed_message = group
            .process_message(session.provider(), protocol_message)
            .await?;

        match processed_message.into_content() {
            ProcessedMessageContent::ProposalMessage(proposal) => {
                group
                    .store_pending_proposal(session.provider(), *proposal)
                    .await?;
                tracing::debug!("stored remote proposal");
                Ok(CommitProcessOutcome::Continue)
            }
            ProcessedMessageContent::StagedCommitMessage(commit) => {
                let self_removed = commit.self_removed();
                group
                    .merge_staged_commit(session.provider(), *commit)
                    .await?;
                if self_removed {
                    tracing::debug!("processed commit removed local member from group");
                    if let Some(runtime) = session.remove_runtime_for_group(key_expr, group).await {
                        runtime.disable().await;
                    }
                    Ok(CommitProcessOutcome::LocalMemberRemoved)
                } else {
                    tracing::debug!("processed remote staged commit");
                    Ok(CommitProcessOutcome::Continue)
                }
            }
            _ => Err(Error::UnexpectedMessageType(
                "Expected ProposalMessage or StagedCommitMessage".to_string(),
            )),
        }
    }
}
