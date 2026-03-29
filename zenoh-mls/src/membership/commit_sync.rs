//! Commit synchronization for general MLS operations common to all members
//! (like processing group commits).
//!
//! This module provides the [`CommitSync`] type, which monitors and processes
//! MLS commits to keep the local group state synchronized.

use openmls::prelude::tls_codec::Deserialize;
use openmls::prelude::{MlsMessageIn, ProcessedMessageContent, ProtocolMessage, Sender};
use tokio::task::JoinHandle;
use zenoh::key_expr::OwnedKeyExpr;
use zenoh::sample::Sample;

use crate::api::session::MlsSession;
use crate::error::{Error, Result};
use crate::mls::group::ZenohMlsGroup;
use crate::transport::keyexprs::MlsKeyExpr;

/// Processes MLS commits to maintain group state synchronization.
///
/// `CommitSync` subscribes to commit messages from other group members and
/// processes them to update the local group state.
pub(crate) struct CommitSync {
    /// Handle for the spawned async task.
    task_handle: JoinHandle<()>,
}

// CommitSync monitors commits on a given group and updates local MlsGroups accordingly
impl CommitSync {
    /// Spawns a new commit synchronizer for the given session and key expression.
    ///
    /// The synchronizer subscribes to `{key_expr}/mls/commits` and processes
    /// incoming commit messages in a background task.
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
    /// - Subscriber declaration fails
    /// - Task spawning fails
    #[tracing::instrument(skip(session), fields(key_expression = %key_expr))]
    pub async fn spawn(session: MlsSession, key_expr: &OwnedKeyExpr) -> Result<Self> {
        let group = session
            .get_group(key_expr)
            .await
            .ok_or(Error::GroupNotFound(format!(
                "Group {} not found.",
                key_expr
            )))?;
        let mls_keyexpr = MlsKeyExpr::new(key_expr);

        let sub = session
            .inner()
            .declare_subscriber(mls_keyexpr.commits()?)
            .allowed_origin(zenoh::sample::Locality::Remote)
            .await?;

        let session = session.clone();
        let group = group.clone();
        let key_expr = key_expr.to_owned();

        let task_handle = tokio::spawn(async move {
            while let Ok(sample) = sub.recv_async().await {
                if let Err(e) = Self::process_commit(&session, &key_expr, &group, sample).await {
                    tracing::error!(key_expression = %key_expr, error = %e, "failed to process commit");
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
        group: &ZenohMlsGroup,
        sample: Sample,
    ) -> Result<()> {
        let payload = sample.payload().to_bytes();
        let mls_message =
            MlsMessageIn::tls_deserialize_exact(&payload).map_err(Error::TlsDeserialization)?;
        let protocol_message = mls_message
            .try_into_protocol_message()
            .map_err(Error::ProtocolMessage)?;

        let own_leaf_index = group.own_leaf_index().await;
        if let ProtocolMessage::PublicMessage(ref public_message) = protocol_message
            && public_message.sender() == &Sender::Member(own_leaf_index)
        {
            tracing::trace!("ignoring locally originated commit");
            return Ok(());
        }

        let processed_message = group.process_message(session.provider(), &payload).await?;

        match processed_message.into_content() {
            ProcessedMessageContent::StagedCommitMessage(commit) => {
                let self_removed = commit.self_removed();
                group
                    .merge_staged_commit(session.provider(), *commit)
                    .await?;
                if self_removed {
                    tracing::debug!("processed commit removed local member from group");
                    session.groups().remove(key_expr).await;
                } else {
                    tracing::debug!("processed remote staged commit");
                }
                Ok(())
            }
            _ => Err(Error::UnexpectedMessageType(
                "Expected StagedCommitMessage".to_string(),
            )),
        }
    }
}
