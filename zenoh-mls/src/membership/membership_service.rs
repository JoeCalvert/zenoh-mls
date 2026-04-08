//! Membership service for managing MLS group membership over Zenoh.
//!
//! This module provides the [`MembershipService`] type, which owns the
//! membership control queryables for a group. Join requests are received on
//! `{key_expr}/mls/join`, leave requests on `{key_expr}/mls/leave`, and update
//! requests on `{key_expr}/mls/update`, translated into MLS operations by the
//! membership service, and propagated to the rest of the group through commits.

use std::collections::VecDeque;
use std::sync::Arc;

use crate::error::{Error, Result};
use crate::membership::decode_protocol_message;
use crate::membership::keyexprs::MlsKeyExpr;
use crate::mls::identity::MlsIdentity;
use crate::{AuthenticationService, JoinContext};
use openmls::prelude::tls_codec::Serialize;
use openmls::prelude::{
    DeserializeBytes, KeyPackage, KeyPackageIn, LeafNodeIndex, MlsMessageOut, ProcessedMessage,
    ProcessedMessageContent, ProtocolVersion, RatchetTreeIn, Sender,
};
use openmls_rust_crypto::OpenMlsRustCrypto;
use openmls_traits::OpenMlsProvider;
use serde::{Deserialize, Serialize as SerdeSerialize};
use sha2::{Digest, Sha256};
use tokio::task::JoinHandle;
use zenoh::bytes::Encoding;
use zenoh::key_expr::OwnedKeyExpr;
use zenoh::query::Query;

use crate::api::session::MlsSession;
use crate::mls::group::GroupState;

#[derive(SerdeSerialize, Deserialize)]
pub(crate) struct JoinRequest {
    pub key_package: Vec<u8>,
    pub auth_data: Vec<u8>,
}

#[derive(SerdeSerialize, Deserialize)]
pub(crate) enum JoinResponse {
    Welcome(Vec<u8>),
    Denied(String),
}

#[derive(SerdeSerialize, Deserialize)]
struct CommitHistoryRequest {
    current_epoch: u64,
}

#[derive(SerdeSerialize, Deserialize)]
enum CommitHistoryResponse {
    Commits {
        commits: Vec<Vec<u8>>,
    },
    Unavailable {
        oldest_available_epoch: u64,
        service_epoch: u64,
    },
}

// `epoch` is the commit message epoch. A member at epoch N needs the commit
// tagged with epoch N to advance to epoch N + 1.
#[derive(Debug)]
struct StoredCommit {
    pub(crate) epoch: u64,
    pub(crate) bytes: Vec<u8>,
}

/// Manages group membership changes and welcome message distribution.
///
/// The `MembershipService` monitors a group's join, leave, update, and
/// commit-history queryables:
///
/// 1. `Join` requests decode the join payload, authorize it through the
///    configured [`AuthenticationService`], add the new member, publish the
///    resulting commit, and return the welcome message in the query reply.
/// 2. `Leave` requests authenticate the leaving member, create a membership
///    service remove commit for that member, publish the commit, and reply
///    with an ack.
/// 3. `Update` requests validate the sender's self-update commit, merge it
///    into the membership service's group state, publish it, and reply with an
///    ack.
///
/// The service acts as a group manager. In a production
/// deployment, this role could be centralized (single service per group) or
/// distributed (multiple services with consensus).
pub(crate) struct MembershipService {
    /// Handle for the spawned membership task.
    task_handle: JoinHandle<()>,
}

// MembershipService acts as a distribution service, and
// monitors group events (joins, leaves, or updates)
// and reacts accordingly
impl MembershipService {
    /// Spawns a new membership service for the given session and key expression.
    ///
    /// The service will:
    /// - Declare join, leave, update, and commit-history queryables at
    ///   `{key_expr}/mls/join`, `{key_expr}/mls/leave`,
    ///   `{key_expr}/mls/update`, and `{key_expr}/mls/commit_history`
    /// - Process join, leave, update, and commit-history requests
    /// - Authorize join requests with the supplied authentication service
    /// - Publish the resulting commits and welcome messages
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
    /// - Queryable declaration fails
    #[tracing::instrument(skip(session, authentication_service), fields(key_expression = %key_expr))]
    pub async fn spawn(
        session: MlsSession,
        key_expr: &OwnedKeyExpr,
        authentication_service: Arc<dyn AuthenticationService>,
        max_commit_history: usize,
    ) -> Result<Self> {
        tracing::debug!("spawning membership service...");
        let group = session
            .get_group(key_expr)
            .await
            .ok_or(Error::GroupNotFound(format!(
                "Group {} not found.",
                key_expr
            )))?;

        tracing::debug!(
            "declaring queryables for mls/join, mls/leave, mls/update and mls/commit_history"
        );
        let join_queryable = session
            .inner()
            .declare_queryable(MlsKeyExpr::new(key_expr).join()?)
            .complete(true)
            .await?;

        let leave_queryable = session
            .inner()
            .declare_queryable(MlsKeyExpr::new(key_expr).leave()?)
            .complete(true)
            .await?;

        let update_queryable = session
            .inner()
            .declare_queryable(MlsKeyExpr::new(key_expr).update()?)
            .complete(true)
            .await?;

        let commit_history_queryable = session
            .inner()
            .declare_queryable(MlsKeyExpr::new(key_expr).commit_history()?)
            .complete(true)
            .await?;

        let session = session.clone();
        let group = group.clone();
        let key_expr = key_expr.to_owned();
        let auth_service = authentication_service.clone();

        let mut stored_commits = VecDeque::with_capacity(max_commit_history);

        let task_handle = tokio::spawn(async move {
            loop {
                tokio::select! {
                    join_result = join_queryable.recv_async() => {
                        match join_result {
                            Ok(query) => {
                                if let Err(err) = Self::handle_join_query(
                                    &session,
                                    &group,
                                    &key_expr,
                                    auth_service.as_ref(),
                                    max_commit_history,
                                    &mut stored_commits,
                                    query,
                                ).await  {
                                    tracing::error!(key_expression=%key_expr, error = %err, "join request failed");
                                }
                            }
                            Err(err) => {
                                tracing::debug!(key_expression = %key_expr, error = %err, "join queryable closed");
                                break;
                            }
                        }
                    }
                    leave_result = leave_queryable.recv_async() => {
                        match leave_result {
                            Ok(query) => {
                                if let Err(err) = Self::handle_leave_query(
                                    &session,
                                    &group,
                                    &key_expr,
                                    max_commit_history,
                                    &mut stored_commits,
                                    query,
                                ).await {
                                    tracing::error!(key_expression = %key_expr, error = %err, "leave request failed");
                                }
                            }
                            Err(err) => {
                                tracing::debug!(key_expression = %key_expr, error = %err, "leave queryable closed");
                                break;
                            }
                        }
                    }
                    update_result = update_queryable.recv_async() => {
                        match update_result {
                            Ok(query) => {
                                if let Err(err) = Self::handle_update_query(
                                    &session,
                                    &group,
                                    &key_expr,
                                    max_commit_history,
                                    &mut stored_commits,
                                    query,
                                ).await {
                                    tracing::error!(key_expression = %key_expr, error = %err, "update request failed");
                                }
                            }
                            Err(err) => {
                                tracing::debug!(key_expression = %key_expr, error = %err, "update queryable closed");
                                break;
                            }
                        }
                    }
                    commit_history_result = commit_history_queryable.recv_async() => {
                        match commit_history_result {
                            Ok(query) => {
                                if let Err(err) = Self::handle_commit_history_query(
                                    &group,
                                    &key_expr,
                                    &stored_commits,
                                    query,
                                ).await {
                                    tracing::error!(key_expression = %key_expr, error = %err, "commit history request failed");
                                }
                            }
                            Err(err) => {
                                tracing::debug!(key_expression = %key_expr, error = %err, "commit history queryable closed");
                                break;
                            }
                        }
                    }
                }
            }
        });

        Ok(Self { task_handle })
    }

    #[tracing::instrument(skip(session, members), fields(key_expression = %key_expr))]
    pub(crate) async fn remove_member(
        session: &MlsSession,
        key_expr: &OwnedKeyExpr,
        members: &[LeafNodeIndex],
    ) -> Result<()> {
        let group = session
            .get_group(key_expr)
            .await
            .ok_or(Error::GroupNotFound(format!(
                "Group {} not found.",
                key_expr
            )))?;
        let mut stored_commits = VecDeque::new();

        Self::remove_members_and_publish(
            session,
            &group,
            key_expr,
            session.max_commit_history(),
            &mut stored_commits,
            members,
        )
        .await
    }

    pub(crate) fn abort(self) {
        self.task_handle.abort();
    }

    /// Handles a join request by validating the supplied key package,
    /// authorizing the join context, updating the local group, publishing the
    /// resulting commit, and replying with the welcome message.
    #[tracing::instrument(skip(session, group, authentication_service, stored_commits, query), fields(key_expression = %key_expr))]
    async fn handle_join_query(
        session: &MlsSession,
        group: &GroupState,
        key_expr: &OwnedKeyExpr,
        authentication_service: &dyn AuthenticationService,
        max_commit_history: usize,
        stored_commits: &mut VecDeque<StoredCommit>,
        query: Query,
    ) -> Result<()> {
        let Some(payload) = Self::payload_or_reply_err(&query, "missing join payload").await else {
            return Ok(());
        };

        let join_request: JoinRequest = match postcard::from_bytes(&payload) {
            Ok(request) => request,
            Err(err) => {
                Self::reply_err(&query, err).await;
                return Ok(());
            }
        };

        let mls_keyexpr = MlsKeyExpr::new(key_expr);

        let keypackage =
            match Self::deserialize_key_package(session.provider(), &join_request.key_package) {
                Ok(kp) => kp,
                Err(err) => {
                    tracing::warn!(error = %err, "invalid key package in join request");
                    Self::reply_err(&query, err).await;
                    return Ok(());
                }
            };

        let join_context = build_join_context(
            key_expr,
            &keypackage,
            &join_request.key_package,
            &join_request.auth_data,
        );

        if let Err(err) = authentication_service
            .authenticate_join(&join_context)
            .await
        {
            tracing::warn!(error = %err, "join authorization failed");
            let response = postcard::to_stdvec(&JoinResponse::Denied(err.to_string()))
                .map_err(|err| Error::UnexpectedMessageType(err.to_string()))?;
            let _ = query.reply(mls_keyexpr.join()?, response).await;
            return Ok(());
        }

        let (commit, welcome) =
            match Self::add_to_group(session.provider(), session.identity(), group, keypackage)
                .await
            {
                Ok(result) => result,
                Err(e) => {
                    tracing::warn!(error = %e, "failed to add member to group");
                    Self::reply_err(&query, e).await;
                    return Ok(());
                }
            };

        tracing::debug!("publishing join commit");
        let commit_bytes = crate::membership::put_commit(session.inner(), key_expr, commit).await?;
        Self::record_commit(stored_commits, max_commit_history, &commit_bytes)?;

        let ratchet_tree: RatchetTreeIn = group.export_ratchet_tree().await.into();
        let join_response = (welcome, ratchet_tree);
        let response_bytes = join_response
            .tls_serialize_detached()
            .map_err(Error::TlsSerialization)?;
        let response = postcard::to_stdvec(&JoinResponse::Welcome(response_bytes))
            .map_err(|err| Error::UnexpectedMessageType(err.to_string()))?;

        tracing::debug!("replying to join request with welcome and ratchet tree...");
        query.reply(mls_keyexpr.join()?, response).await?;

        Ok(())
    }

    /// Handles a leave request by authenticating the sender's leave proposal,
    /// removing that member directly from the membership service's group
    /// state, publishing the resulting remove commit, and replying with an
    /// ack.
    #[tracing::instrument(skip(session, group, stored_commits, query), fields(key_expression = %key_expr))]
    async fn handle_leave_query(
        session: &MlsSession,
        group: &GroupState,
        key_expr: &OwnedKeyExpr,
        max_commit_history: usize,
        stored_commits: &mut VecDeque<StoredCommit>,
        query: Query,
    ) -> Result<()> {
        let Some(payload) = Self::payload_or_reply_err(&query, "missing leave payload").await
        else {
            return Ok(());
        };

        let Some(processed_message) = Self::process_message_or_reply_err(
            session,
            group,
            &query,
            &payload,
            "proposal message",
            "invalid leave request message type",
            "failed to process leave request",
        )
        .await
        else {
            return Ok(());
        };

        let proposal = match processed_message.into_content() {
            ProcessedMessageContent::ProposalMessage(proposal) => proposal,
            _ => {
                tracing::warn!("leave request did not contain a proposal message");
                Self::reply_err(&query, "expected leave proposal message").await;
                return Ok(());
            }
        };

        let removed = match proposal.sender() {
            Sender::Member(index) => *index,
            _ => {
                tracing::warn!("leave proposal sender was not a group member");
                Self::reply_err(&query, "expected leave proposal from a member").await;
                return Ok(());
            }
        };

        if let Err(err) = Self::remove_members_and_publish(
            session,
            group,
            key_expr,
            max_commit_history,
            stored_commits,
            &[removed],
        )
        .await
        {
            tracing::warn!(error = %err, removed = %removed, "failed to remove member from group");
            Self::reply_err(&query, err).await;
            return Ok(());
        }

        tracing::debug!(removed = %removed, "replying to leave request with ack");
        Self::reply_ack(&query, MlsKeyExpr::new(key_expr).leave()?).await?;
        Ok(())
    }

    /// Handles a self-update request by authenticating the sender's update
    /// commit, merging it into the membership service's local group state,
    /// publishing it to the rest of the group, and replying with an ack.
    #[tracing::instrument(skip(session, group, stored_commits, query), fields(key_expression = %key_expr))]
    async fn handle_update_query(
        session: &MlsSession,
        group: &GroupState,
        key_expr: &OwnedKeyExpr,
        max_commit_history: usize,
        stored_commits: &mut VecDeque<StoredCommit>,
        query: Query,
    ) -> Result<()> {
        let Some(payload) = Self::payload_or_reply_err(&query, "missing update payload").await
        else {
            return Ok(());
        };

        let Some(processed_message) = Self::process_message_or_reply_err(
            session,
            group,
            &query,
            &payload,
            "commit message",
            "invalid update request message type",
            "failed to process update request",
        )
        .await
        else {
            return Ok(());
        };

        let commit = match processed_message.into_content() {
            ProcessedMessageContent::StagedCommitMessage(commit) => commit,
            _ => {
                tracing::warn!("update request did not contain a commit message");
                Self::reply_err(&query, "expected staged commit message").await;
                return Ok(());
            }
        };

        if let Err(err) = group.merge_staged_commit(session.provider(), *commit).await {
            tracing::warn!(error = %err, "failed to merge staged update commit");
            Self::reply_err(&query, err).await;
            return Ok(());
        }

        if let Err(err) = session
            .inner()
            .put(MlsKeyExpr::new(key_expr).commits()?, payload.clone())
            .encoding(Encoding::APPLICATION_OCTET_STREAM)
            .await
        {
            tracing::warn!(error = %err, "failed to publish update commit");
            Self::reply_err(&query, err).await;
            return Ok(());
        }
        Self::record_commit(stored_commits, max_commit_history, &payload)?;

        tracing::debug!("replying to update request with ack");
        Self::reply_ack(&query, MlsKeyExpr::new(key_expr).update()?).await?;
        Ok(())
    }

    /// Handles a query asking for commit history starting at a given epoch.
    #[tracing::instrument(skip(group, stored_commits, query), fields(key_expression = %key_expr))]
    async fn handle_commit_history_query(
        group: &GroupState,
        key_expr: &OwnedKeyExpr,
        stored_commits: &VecDeque<StoredCommit>,
        query: Query,
    ) -> Result<()> {
        let Some(payload) =
            Self::payload_or_reply_err(&query, "missing commit history payload").await
        else {
            return Ok(());
        };

        let commit_request: CommitHistoryRequest = match postcard::from_bytes(&payload) {
            Ok(request) => request,
            Err(err) => {
                Self::reply_err(&query, err).await;
                return Ok(());
            }
        };
        let service_epoch = group.epoch().await;

        let response = Self::build_commit_history_response(
            stored_commits,
            commit_request.current_epoch,
            service_epoch,
        );

        let response = postcard::to_stdvec(&response)
            .map_err(|err| Error::UnexpectedMessageType(err.to_string()))?;
        query
            .reply(MlsKeyExpr::new(key_expr).commit_history()?, response)
            .await?;

        Ok(())
    }

    /// Adds a validated member to the group and merges the resulting commit.
    async fn add_to_group(
        provider: &OpenMlsRustCrypto,
        identity: &MlsIdentity,
        group: &GroupState,
        key_package: KeyPackage,
    ) -> Result<(MlsMessageOut, MlsMessageOut)> {
        let (commit, welcome, _group_info) = group
            .add_members(provider, identity.signature_keys(), &[key_package])
            .await?;

        group.merge_pending_commit(provider).await?;
        Ok((commit, welcome))
    }

    /// Removes members locally, merges the commit, and publishes it.
    async fn remove_members_and_publish(
        session: &MlsSession,
        group: &GroupState,
        key_expr: &OwnedKeyExpr,
        max_commit_history: usize,
        stored_commits: &mut VecDeque<StoredCommit>,
        members: &[LeafNodeIndex],
    ) -> Result<()> {
        let (commit, _welcome, _group_info) = group
            .remove_members(
                session.provider(),
                session.identity().signature_keys(),
                members,
            )
            .await?;

        group.merge_pending_commit(session.provider()).await?;
        let commit_bytes = crate::membership::put_commit(session.inner(), key_expr, commit).await?;
        Self::record_commit(stored_commits, max_commit_history, &commit_bytes)?;
        Ok(())
    }

    fn record_commit(
        stored_commits: &mut VecDeque<StoredCommit>,
        max_commit_history: usize,
        commit_bytes: &[u8],
    ) -> Result<()> {
        Self::push_stored_commit(
            stored_commits,
            max_commit_history,
            StoredCommit {
                epoch: get_commit_epoch(commit_bytes)?,
                bytes: commit_bytes.to_vec(),
            },
        );

        Ok(())
    }

    fn push_stored_commit(
        stored_commits: &mut VecDeque<StoredCommit>,
        max_commit_history: usize,
        stored_commit: StoredCommit,
    ) {
        stored_commits.push_back(stored_commit);

        while stored_commits.len() > max_commit_history {
            stored_commits.pop_front();
        }
    }

    fn build_commit_history_response(
        stored_commits: &VecDeque<StoredCommit>,
        current_epoch: u64,
        service_epoch: u64,
    ) -> CommitHistoryResponse {
        if current_epoch == service_epoch {
            return CommitHistoryResponse::Commits {
                commits: Vec::new(),
            };
        }

        if current_epoch > service_epoch {
            return CommitHistoryResponse::Unavailable {
                oldest_available_epoch: stored_commits
                    .front()
                    .map(|commit| commit.epoch)
                    .unwrap_or(service_epoch),
                service_epoch,
            };
        }

        if let Some(oldest_available_epoch) = stored_commits.front().map(|commit| commit.epoch) {
            if current_epoch < oldest_available_epoch {
                return CommitHistoryResponse::Unavailable {
                    oldest_available_epoch,
                    service_epoch,
                };
            }

            return CommitHistoryResponse::Commits {
                commits: stored_commits
                    .iter()
                    .filter(|commit| commit.epoch >= current_epoch)
                    .map(|commit| commit.bytes.clone())
                    .collect(),
            };
        }

        CommitHistoryResponse::Unavailable {
            oldest_available_epoch: service_epoch,
            service_epoch,
        }
    }

    /// Deserializes and validates a key package supplied in a join request.
    fn deserialize_key_package(provider: &OpenMlsRustCrypto, payload: &[u8]) -> Result<KeyPackage> {
        let keypackage_in = KeyPackageIn::tls_deserialize_exact_bytes(payload)
            .map_err(Error::TlsDeserialization)?;
        Ok(keypackage_in.validate(provider.crypto(), ProtocolVersion::Mls10)?)
    }

    /// Extracts the query payload or replies with a transport-level error.
    async fn payload_or_reply_err(
        query: &Query,
        missing_payload_message: &'static str,
    ) -> Option<Vec<u8>> {
        match query.payload() {
            Some(payload) => Some(payload.to_bytes().to_vec()),
            None => {
                Self::reply_err(query, missing_payload_message).await;
                None
            }
        }
    }

    /// Decodes and processes a protocol message, replying on failure.
    async fn process_message_or_reply_err(
        session: &MlsSession,
        group: &GroupState,
        query: &Query,
        payload: &[u8],
        expected_message_type: &'static str,
        invalid_message_log: &'static str,
        process_error_log: &'static str,
    ) -> Option<ProcessedMessage> {
        let protocol_message = match decode_protocol_message(payload, expected_message_type) {
            Ok(message) => message,
            Err(err) => {
                tracing::warn!(error = %err, "{invalid_message_log}");
                Self::reply_err(query, err).await;
                return None;
            }
        };

        match group
            .process_message(session.provider(), protocol_message)
            .await
        {
            Ok(message) => Some(message),
            Err(err) => {
                tracing::warn!(error = %err, "{process_error_log}");
                Self::reply_err(query, err).await;
                None
            }
        }
    }

    /// Sends an empty successful reply to acknowledge a handled query.
    async fn reply_ack(query: &Query, reply_key_expr: OwnedKeyExpr) -> Result<()> {
        query.reply(reply_key_expr, Vec::<u8>::new()).await?;
        Ok(())
    }

    /// Sends a best-effort error reply for a failed query.
    async fn reply_err(query: &Query, err: impl ToString) {
        let _ = query.reply_err(err.to_string()).await;
    }
}

/// Builds the authentication context used to authorize a join request.
fn build_join_context(
    key_expr: &OwnedKeyExpr,
    key_package: &KeyPackage,
    key_package_bytes: &[u8],
    auth_data: &[u8],
) -> JoinContext {
    let leaf_node = key_package.leaf_node();
    let credential = leaf_node.credential();

    let key_package_hash: [u8; 32] = Sha256::digest(key_package_bytes).into();

    JoinContext {
        key_expr: key_expr.clone(),
        credential_identity: credential.serialized_content().to_vec(),
        signature_key: leaf_node.signature_key().as_slice().to_vec(),
        key_package_hash,
        auth_data: auth_data.to_vec(),
    }
}

fn get_commit_epoch(commit: &[u8]) -> Result<u64> {
    let message = decode_protocol_message(commit, "commit message")?;
    Ok(message.epoch().as_u64())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::ConfigCiphersuite;

    fn stored_commit(epoch: u64, payload: &[u8]) -> StoredCommit {
        StoredCommit {
            epoch,
            bytes: payload.to_vec(),
        }
    }

    #[test]
    fn commit_history_keyexpr_uses_dedicated_endpoint() {
        let base: OwnedKeyExpr = "test/group".parse().unwrap();

        assert_eq!(
            MlsKeyExpr::new(&base).commit_history().unwrap().as_str(),
            "test/group/mls/commit_history"
        );
    }

    #[test]
    fn build_commit_history_response_returns_missing_commits_from_current_epoch() {
        let stored_commits =
            VecDeque::from([stored_commit(3, b"commit-3"), stored_commit(4, b"commit-4")]);

        let response = MembershipService::build_commit_history_response(&stored_commits, 3, 5);

        match response {
            CommitHistoryResponse::Commits { commits } => {
                assert_eq!(commits, vec![b"commit-3".to_vec(), b"commit-4".to_vec()]);
            }
            CommitHistoryResponse::Unavailable { .. } => {
                panic!("expected cached commits to be available")
            }
        }
    }

    #[test]
    fn build_commit_history_response_reports_unavailable_when_request_is_too_old() {
        let stored_commits =
            VecDeque::from([stored_commit(4, b"commit-4"), stored_commit(5, b"commit-5")]);

        let response = MembershipService::build_commit_history_response(&stored_commits, 3, 6);

        match response {
            CommitHistoryResponse::Unavailable {
                oldest_available_epoch,
                service_epoch,
            } => {
                assert_eq!(oldest_available_epoch, 4);
                assert_eq!(service_epoch, 6);
            }
            CommitHistoryResponse::Commits { .. } => panic!("expected history to be unavailable"),
        }
    }

    #[test]
    fn push_stored_commit_prunes_oldest_entries() {
        let mut stored_commits = VecDeque::new();

        MembershipService::push_stored_commit(&mut stored_commits, 2, stored_commit(1, b"one"));
        MembershipService::push_stored_commit(&mut stored_commits, 2, stored_commit(2, b"two"));
        MembershipService::push_stored_commit(&mut stored_commits, 2, stored_commit(3, b"three"));

        let epochs: Vec<u64> = stored_commits.iter().map(|commit| commit.epoch).collect();
        assert_eq!(epochs, vec![2, 3]);
    }

    #[tokio::test]
    async fn get_commit_epoch_matches_group_epoch_before_merge() {
        let provider = OpenMlsRustCrypto::default();
        let creator = MlsIdentity::new(
            &provider,
            b"creator",
            ConfigCiphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519.into(),
        )
        .unwrap();
        let joiner = MlsIdentity::new(
            &provider,
            b"joiner",
            ConfigCiphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519.into(),
        )
        .unwrap();
        let group = GroupState::new(
            GroupState::create(
                &provider,
                &creator,
                ConfigCiphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519.into(),
            )
            .unwrap(),
        )
        .unwrap();

        let epoch_before_commit = group.epoch().await;
        let (commit, _welcome, _group_info) = group
            .add_members(
                &provider,
                creator.signature_keys(),
                &[joiner.key_package().clone()],
            )
            .await
            .unwrap();
        let commit_bytes = commit.tls_serialize_detached().unwrap();

        assert_eq!(
            get_commit_epoch(&commit_bytes).unwrap(),
            epoch_before_commit
        );
    }
}
