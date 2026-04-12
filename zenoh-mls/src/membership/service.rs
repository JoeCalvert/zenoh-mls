//! Membership service for managing MLS group membership over Zenoh.
//!
//! This module provides the [`MembershipService`] type, which owns the
//! membership control queryable for a group. Join, leave, update, and remove
//! requests are received on `{key_expr}/mls/membership`. Commit-history
//! requests are served from `{key_expr}/mls/commits/history`. These requests
//! are translated into MLS operations by the membership service and propagated
//! to the rest of the group through commits when applicable.

use std::collections::VecDeque;
use std::sync::Arc;

use crate::error::{Error, Result};
use crate::membership::decode_protocol_message;
use crate::membership::protocol::{
    CommitHistoryRequest, CommitHistoryResponse, MembershipRequest, MembershipResponse, MlsKeyExpr,
};
use crate::mls::identity::MlsIdentity;
use crate::{AuthContext, AuthOperation, AuthService};
use openmls::prelude::tls_codec::Serialize;
use openmls::prelude::{
    DeserializeBytes, KeyPackage, KeyPackageIn, LeafNodeIndex, MlsMessageOut,
    ProcessedMessageContent, ProtocolMessage, ProtocolVersion, RatchetTreeIn, Sender,
};
use openmls_rust_crypto::OpenMlsRustCrypto;
use openmls_traits::OpenMlsProvider;
use sha2::{Digest, Sha256};
use tokio::task::JoinHandle;
use zenoh::bytes::Encoding;
use zenoh::key_expr::OwnedKeyExpr;
use zenoh::query::Query;

use crate::api::session::MlsSession;
use crate::mls::group::GroupState;

// `epoch` is the commit message epoch. A member at epoch N needs the commit
// tagged with epoch N to advance to epoch N + 1.
#[derive(Debug)]
struct StoredCommit {
    pub(crate) epoch: u64,
    pub(crate) bytes: Vec<u8>,
}

/// Manages group membership changes and welcome message distribution.
///
/// The `MembershipService` monitors a group's membership and commit-history
/// queryables:
///
/// 1. `Join` requests decode the join payload, authorize it through the
///    configured [`AuthService`](crate::AuthService), add the new member,
///    publish the resulting commit, and return the welcome message in the
///    query reply.
/// 2. `Leave` requests authenticate the leaving member, create a membership
///    service remove commit for that member, publish the commit, and reply
///    with an ack.
/// 3. `Update` requests validate the sender's self-update commit, merge it
///    into the membership service's group state, publish it, and reply with an
///    ack.
/// 4. `Remove` requests validate the sender's remove commit, authorize the
///    sender through the configured [`AuthService`](crate::AuthService), merge
///    it into the membership service's group state, publish it, and reply with
///    an ack.
/// 5. `CommitHistory` requests return the stored commits needed by lagging
///    members to advance from a prior epoch, or report that the history is not
///    available.
///
/// The service acts as a group manager. In a production
/// deployment, this role could be centralized (single service per group) or
/// distributed (multiple services with consensus).
pub(crate) struct MembershipService {
    /// Handle for the spawned membership task.
    task_handle: JoinHandle<()>,
}

/// Shared state reused while handling a single membership query.
struct OperationContext<'a> {
    session: &'a MlsSession,
    group: &'a GroupState,
    key_expr: &'a OwnedKeyExpr,
    mls_key_expr: MlsKeyExpr<'a>,
    authentication_service: &'a dyn AuthService,
    max_commit_history: usize,
    stored_commits: &'a mut VecDeque<StoredCommit>,
}

/// Query variants served by the membership service.
enum MlsQuery {
    Membership(Query),
    CommitHistory(Query),
}

impl MembershipService {
    /// Spawns a new membership service for the given session and key expression.
    ///
    /// The service will:
    /// - Declare the membership and commit-history queryables at
    ///   `{key_expr}/mls/membership` and `{key_expr}/mls/commits/history`
    /// - Process join, leave, update, remove, and commit-history requests
    /// - Authorize join and remove requests with the supplied authentication service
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
        authentication_service: Arc<dyn AuthService>,
        max_commit_history: usize,
    ) -> Result<Self> {
        tracing::debug!("spawning membership service...");
        let group = session
            .get_group(key_expr)
            .await
            .ok_or(Error::GroupNotFound(
                format!("Group {key_expr} not found.",),
            ))?;

        let mls_key_expr = MlsKeyExpr::new(key_expr);

        tracing::debug!(
            "declaring queryables for membership operations and commit history..."
        );

        let membership_queryable = session
            .inner()
            .declare_queryable(mls_key_expr.membership()?)
            .complete(true)
            .await?;

        let commit_history_queryable = session
            .inner()
            .declare_queryable(mls_key_expr.commit_history()?)
            .complete(true)
            .await?;

        let session = session.clone();
        let group = group.clone();
        let key_expr = key_expr.to_owned();
        let auth_service = authentication_service.clone();

        let mut stored_commits = VecDeque::with_capacity(max_commit_history);

        let task_handle = tokio::spawn(async move {
            let mls_key_expr = MlsKeyExpr::new(&key_expr);
            loop {
                let operation = tokio::select! {
                    membership_result = membership_queryable.recv_async() => {
                        match membership_result {
                            Ok(query) => MlsQuery::Membership(query),
                            Err(err) => {
                                tracing::debug!(key_expression = %key_expr, error = %err, "join queryable closed");
                                break;
                            }
                        }
                    }
                    commit_history_result = commit_history_queryable.recv_async() => {
                        match commit_history_result {
                            Ok(query) => MlsQuery::CommitHistory(query),
                            Err(err) => {
                                tracing::debug!(key_expression = %key_expr, error = %err, "commit history queryable closed");
                                break;
                            }
                        }
                    }
                };

                let mut ctx = OperationContext {
                    session: &session,
                    group: &group,
                    key_expr: &key_expr,
                    mls_key_expr: mls_key_expr.clone(),
                    authentication_service: auth_service.as_ref(),
                    max_commit_history,
                    stored_commits: &mut stored_commits,
                };
                if let Err(err) = operation.handle(&mut ctx).await {
                    tracing::error!(
                        key_expression = %key_expr,
                        error = %err,
                        "membership request failed"
                    );
                }
            }
        });

        Ok(Self { task_handle })
    }

    /// Aborts the background task that serves membership queries.
    pub(crate) fn abort(self) {
        self.task_handle.abort();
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
    ) -> Result<u64> {
        let (commit, _welcome, _group_info) = group
            .remove_members(
                session.provider(),
                session.identity().signature_keys(),
                members,
            )
            .await?;

        group.merge_pending_commit(session.provider()).await?;
        let commit_bytes = crate::membership::put_commit(session.inner(), key_expr, commit).await?;
        let commit_epoch = Self::get_commit_epoch(&commit_bytes)?;
        Self::record_commit(stored_commits, max_commit_history, &commit_bytes)?;
        Ok(commit_epoch)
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
                epoch: Self::get_commit_epoch(commit_bytes)?,
                bytes: commit_bytes.to_vec(),
            },
        );

        Ok(())
    }

    /// Keeps the bounded commit cache aligned with the newest published epoch.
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

    /// Builds the catch-up response for a member reporting its current epoch.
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
                    .map_or(service_epoch, |commit| commit.epoch),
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

    /// Builds the authentication context used to authorize a join request.
    fn build_join_context(
        key_expr: &OwnedKeyExpr,
        key_package: &KeyPackage,
        key_package_bytes: &[u8],
        auth_data: &[u8],
    ) -> AuthContext {
        let leaf_node = key_package.leaf_node();
        let credential = leaf_node.credential();

        let key_package_hash: [u8; 32] = Sha256::digest(key_package_bytes).into();

        AuthContext {
            key_expr: key_expr.clone(),
            credential_identity: credential.serialized_content().to_vec(),
            signature_key: leaf_node.signature_key().as_slice().to_vec(),
            key_package_hash: Some(key_package_hash),
            auth_data: auth_data.to_vec(),
            operation: AuthOperation::Join,
        }
    }

    /// Extracts the MLS epoch encoded in a serialized commit message.
    fn get_commit_epoch(commit: &[u8]) -> Result<u64> {
        let message = decode_protocol_message(commit, "commit message")?;
        Ok(message.epoch().as_u64())
    }

}

impl MlsQuery {
    async fn handle(self, ctx: &mut OperationContext<'_>) -> Result<()> {
        match self {
            Self::Membership(query) => Self::handle_membership_query(query, ctx).await,
            Self::CommitHistory(query) => Self::handle_commit_history(query, ctx).await,
        }
    }

    #[tracing::instrument(skip(ctx, query), fields(key_expression = %ctx.key_expr))]
    async fn handle_membership_query(query: Query, ctx: &mut OperationContext<'_>) -> Result<()> {
        let payload = match query.payload() {
            Some(payload) => payload.to_bytes().to_vec(),
            None => {
                return Self::reply_membership(
                    &query,
                    ctx,
                    MembershipResponse::Rejected {
                        reason: "missing membership payload".to_string(),
                    },
                )
                .await;
            }
        };

        let request: MembershipRequest = match postcard::from_bytes(&payload) {
            Ok(request) => request,
            Err(err) => {
                let response = MembershipResponse::Rejected {
                    reason: err.to_string(),
                };
                return Self::reply_membership(&query, ctx, response).await;
            }
        };

        match request {
            MembershipRequest::Join {
                key_package,
                auth_data,
            } => Self::handle_join_query(query, ctx, key_package, auth_data).await,
            MembershipRequest::Update { proposal } => {
                Self::handle_update_query(query, ctx, proposal).await
            }
            MembershipRequest::Leave { proposal } => {
                Self::handle_leave_query(query, ctx, proposal).await
            }
            MembershipRequest::Remove { proposal } => {
                Self::handle_remove_query(query, ctx, proposal).await
            }
        }
    }

    async fn reply_membership(
        query: &Query,
        ctx: &OperationContext<'_>,
        response: MembershipResponse,
    ) -> Result<()> {
        let payload = postcard::to_stdvec(&response)
            .map_err(|err| Error::UnexpectedMessageType(err.to_string()))?;

        query.reply(ctx.mls_key_expr.membership()?, payload).await?;
        Ok(())
    }

    async fn handle_join_query(
        query: Query,
        ctx: &mut OperationContext<'_>,
        key_package: Vec<u8>,
        auth_data: Vec<u8>,
    ) -> Result<()> {
        let keypackage = match MembershipService::deserialize_key_package(
            ctx.session.provider(),
            &key_package,
        ) {
            Ok(kp) => kp,
            Err(err) => {
                tracing::warn!(error = %err, "invalid key package in join request");
                return Self::reply_membership(
                    &query,
                    ctx,
                    MembershipResponse::Rejected {
                        reason: err.to_string(),
                    },
                )
                .await;
            }
        };

        let join_context = MembershipService::build_join_context(
            ctx.key_expr,
            &keypackage,
            &key_package,
            &auth_data,
        );

        if let Err(err) = ctx.authentication_service.authorize(&join_context).await {
            tracing::warn!(error = %err, "join authorization failed");
            return Self::reply_membership(
                &query,
                ctx,
                MembershipResponse::Rejected {
                    reason: err.to_string(),
                },
            )
            .await;
        }

        let (commit, welcome) = match MembershipService::add_to_group(
            ctx.session.provider(),
            ctx.session.identity(),
            ctx.group,
            keypackage,
        )
        .await
        {
            Ok(result) => result,
            Err(err) => {
                tracing::warn!(error = %err, "failed to add member to group");
                return Self::reply_membership(
                    &query,
                    ctx,
                    MembershipResponse::Rejected {
                        reason: err.to_string(),
                    },
                )
                .await;
            }
        };

        tracing::debug!("publishing join commit");
        let commit_bytes =
            crate::membership::put_commit(ctx.session.inner(), ctx.key_expr, commit).await?;
        let commit_epoch = MembershipService::get_commit_epoch(&commit_bytes)?;
        MembershipService::record_commit(
            ctx.stored_commits,
            ctx.max_commit_history,
            &commit_bytes,
        )?;

        let welcome = welcome
            .tls_serialize_detached()
            .map_err(Error::TlsSerialization)?;
        let ratchet_tree: RatchetTreeIn = ctx.group.export_ratchet_tree().await.into();
        let ratchet_tree = ratchet_tree
            .tls_serialize_detached()
            .map_err(Error::TlsSerialization)?;

        tracing::debug!("replying to join request with welcome and ratchet tree...");
        Self::reply_membership(
            &query,
            ctx,
            MembershipResponse::Joined {
                welcome,
                ratchet_tree,
                commit_epoch,
            },
        )
        .await
    }

    #[tracing::instrument(skip(ctx, query), fields(key_expression = %ctx.key_expr))]
    async fn handle_leave_query(
        query: Query,
        ctx: &mut OperationContext<'_>,
        proposal: Vec<u8>,
    ) -> Result<()> {
        let protocol_message = match decode_protocol_message(&proposal, "proposal message") {
            Ok(message) => message,
            Err(err) => {
                tracing::warn!(error = %err, "invalid leave request message type");
                return Self::reply_membership(
                    &query,
                    ctx,
                    MembershipResponse::Rejected {
                        reason: err.to_string(),
                    },
                )
                .await;
            }
        };

        let processed_message = match ctx
            .group
            .process_message(ctx.session.provider(), protocol_message)
            .await
        {
            Ok(message) => message,
            Err(err) => {
                tracing::warn!(error = %err, "failed to process leave request");
                return Self::reply_membership(
                    &query,
                    ctx,
                    MembershipResponse::Rejected {
                        reason: err.to_string(),
                    },
                )
                .await;
            }
        };

        let ProcessedMessageContent::ProposalMessage(queued_proposal) = processed_message.into_content()
        else {
            tracing::warn!("leave request did not contain a proposal message");
            return Self::reply_membership(
                &query,
                ctx,
                MembershipResponse::Rejected {
                    reason: "expected leave proposal message".to_string(),
                },
            )
            .await;
        };

        let Sender::Member(index) = queued_proposal.sender() else {
            tracing::warn!("leave proposal sender was not a group member");
            return Self::reply_membership(
                &query,
                ctx,
                MembershipResponse::Rejected {
                    reason: "expected leave proposal from a member".to_string(),
                },
            )
            .await;
        };
        let removed = *index;

        let commit_epoch = match MembershipService::remove_members_and_publish(
            ctx.session,
            ctx.group,
            ctx.key_expr,
            ctx.max_commit_history,
            ctx.stored_commits,
            &[removed],
        )
        .await
        {
            Ok(commit_epoch) => commit_epoch,
            Err(err) => {
                tracing::warn!(error = %err, removed = %removed, "failed to remove member from group");
                return Self::reply_membership(
                    &query,
                    ctx,
                    MembershipResponse::Rejected {
                        reason: err.to_string(),
                    },
                )
                .await;
            }
        };

        tracing::debug!(removed = %removed, "replying to leave request with ack");
        Self::reply_membership(
            &query,
            ctx,
            MembershipResponse::Applied { commit_epoch },
        )
        .await
    }

    #[tracing::instrument(skip(ctx, query), fields(key_expression = %ctx.key_expr))]
    async fn handle_update_query(
        query: Query,
        ctx: &mut OperationContext<'_>,
        proposal: Vec<u8>,
    ) -> Result<()> {
        let protocol_message = match decode_protocol_message(&proposal, "commit message") {
            Ok(message) => message,
            Err(err) => {
                tracing::warn!(error = %err, "invalid update request message type");
                return Self::reply_membership(
                    &query,
                    ctx,
                    MembershipResponse::Rejected {
                        reason: err.to_string(),
                    },
                )
                .await;
            }
        };

        let processed_message = match ctx
            .group
            .process_message(ctx.session.provider(), protocol_message)
            .await
        {
            Ok(message) => message,
            Err(err) => {
                tracing::warn!(error = %err, "failed to process update request");
                return Self::reply_membership(
                    &query,
                    ctx,
                    MembershipResponse::Rejected {
                        reason: err.to_string(),
                    },
                )
                .await;
            }
        };

        let ProcessedMessageContent::StagedCommitMessage(commit) = processed_message.into_content()
        else {
            return Self::reply_membership(
                &query,
                ctx,
                MembershipResponse::Rejected {
                    reason: "expected staged commit message".to_string(),
                },
            )
            .await;
        };

        if let Err(err) = ctx
            .group
            .merge_staged_commit(ctx.session.provider(), *commit)
            .await
        {
            tracing::warn!(error = %err, "failed to merge staged update commit");
            return Self::reply_membership(
                &query,
                ctx,
                MembershipResponse::Rejected {
                    reason: err.to_string(),
                },
            )
            .await;
        }

        if let Err(err) = ctx
            .session
            .inner()
            .put(ctx.mls_key_expr.commits()?, proposal.clone())
            .encoding(Encoding::APPLICATION_OCTET_STREAM)
            .await
        {
            tracing::warn!(error = %err, "failed to publish update commit");
            return Self::reply_membership(
                &query,
                ctx,
                MembershipResponse::Rejected {
                    reason: err.to_string(),
                },
            )
            .await;
        }
        let commit_epoch = MembershipService::get_commit_epoch(&proposal)?;
        MembershipService::record_commit(ctx.stored_commits, ctx.max_commit_history, &proposal)?;

        tracing::debug!("replying to update request with ack");
        Self::reply_membership(
            &query,
            ctx,
            MembershipResponse::Applied { commit_epoch },
        )
        .await
    }

    #[tracing::instrument(skip(ctx, query), fields(key_expression = %ctx.key_expr))]
    async fn handle_remove_query(
        query: Query,
        ctx: &mut OperationContext<'_>,
        proposal: Vec<u8>,
    ) -> Result<()> {
        let protocol_message = match decode_protocol_message(&proposal, "commit message") {
            Ok(message) => message,
            Err(err) => {
                tracing::warn!(error = %err, "invalid remove request message type");
                return Self::reply_membership(
                    &query,
                    ctx,
                    MembershipResponse::Rejected {
                        reason: err.to_string(),
                    },
                )
                .await;
            }
        };

        let own_leaf_index = ctx.group.own_leaf_index().await;
        if let ProtocolMessage::PublicMessage(ref public_message) = protocol_message
            && public_message.sender() == &Sender::Member(own_leaf_index)
        {
            return Self::handle_local_remove(query, ctx, proposal).await;
        }

        let processed_message = match ctx
            .group
            .process_message(ctx.session.provider(), protocol_message)
            .await
        {
            Ok(message) => message,
            Err(err) => {
                if ctx.group.has_pending_commit().await {
                    tracing::debug!(
                        error = %err,
                        "falling back to local pending remove commit"
                    );
                    return Self::handle_local_remove(query, ctx, proposal).await;
                }

                tracing::warn!(error = %err, "failed to process remove request");
                return Self::reply_membership(
                    &query,
                    ctx,
                    MembershipResponse::Rejected {
                        reason: err.to_string(),
                    },
                )
                .await;
            }
        };

        let Sender::Member(sender_index) = processed_message.sender() else {
            tracing::warn!("remove request sender was not a group member");
            return Self::reply_membership(
                &query,
                ctx,
                MembershipResponse::Rejected {
                    reason: "expected remove request from a member".to_string(),
                },
            )
            .await;
        };
        let sender_index = *sender_index;

        let Some((credential_identity, signature_key)) =
            ctx.group.member_auth_material(sender_index).await
        else {
            tracing::warn!(sender = %sender_index, "remove request sender was not found");
            return Self::reply_membership(
                &query,
                ctx,
                MembershipResponse::Rejected {
                    reason: "remove request sender was not found".to_string(),
                },
            )
            .await;
        };

        let remove_context = AuthContext {
            key_expr: ctx.key_expr.clone(),
            credential_identity,
            signature_key,
            key_package_hash: None,
            auth_data: Vec::new(),
            operation: AuthOperation::Remove,
        };

        if let Err(err) = ctx.authentication_service.authorize(&remove_context).await {
            tracing::warn!(error = %err, "remove authorization failed");
            return Self::reply_membership(
                &query,
                ctx,
                MembershipResponse::Rejected {
                    reason: err.to_string(),
                },
            )
            .await;
        }

        let ProcessedMessageContent::StagedCommitMessage(commit) = processed_message.into_content()
        else {
            return Self::reply_membership(
                &query,
                ctx,
                MembershipResponse::Rejected {
                    reason: "expected staged commit message".to_string(),
                },
            )
            .await;
        };

        if let Err(err) = ctx
            .group
            .merge_staged_commit(ctx.session.provider(), *commit)
            .await
        {
            tracing::warn!(error = %err, "failed to merge staged remove commit");
            return Self::reply_membership(
                &query,
                ctx,
                MembershipResponse::Rejected {
                    reason: err.to_string(),
                },
            )
            .await;
        }

        if let Err(err) = ctx
            .session
            .inner()
            .put(ctx.mls_key_expr.commits()?, proposal.clone())
            .encoding(Encoding::APPLICATION_OCTET_STREAM)
            .await
        {
            tracing::warn!(error = %err, "failed to publish remove commit");
            return Self::reply_membership(
                &query,
                ctx,
                MembershipResponse::Rejected {
                    reason: err.to_string(),
                },
            )
            .await;
        }
        let commit_epoch = MembershipService::get_commit_epoch(&proposal)?;
        MembershipService::record_commit(ctx.stored_commits, ctx.max_commit_history, &proposal)?;

        tracing::debug!("replying to remove request with ack");
        Self::reply_membership(
            &query,
            ctx,
            MembershipResponse::Applied { commit_epoch },
        )
        .await
    }

    async fn handle_local_remove(
        query: Query,
        ctx: &mut OperationContext<'_>,
        payload: Vec<u8>,
    ) -> Result<()> {
        let own_leaf_index = ctx.group.own_leaf_index().await;
        let Some((credential_identity, signature_key)) =
            ctx.group.member_auth_material(own_leaf_index).await
        else {
            return Self::reply_membership(
                &query,
                ctx,
                MembershipResponse::Rejected {
                    reason: "remove request sender was not found".to_string(),
                },
            )
            .await;
        };

        let remove_context = AuthContext {
            key_expr: ctx.key_expr.clone(),
            credential_identity,
            signature_key,
            key_package_hash: None,
            auth_data: Vec::new(),
            operation: AuthOperation::Remove,
        };

        if let Err(err) = ctx.authentication_service.authorize(&remove_context).await {
            tracing::warn!(error = %err, "remove authorization failed");
            return Self::reply_membership(
                &query,
                ctx,
                MembershipResponse::Rejected {
                    reason: err.to_string(),
                },
            )
            .await;
        }

        if let Err(err) = ctx
            .session
            .inner()
            .put(ctx.mls_key_expr.commits()?, payload.clone())
            .encoding(Encoding::APPLICATION_OCTET_STREAM)
            .await
        {
            tracing::warn!(error = %err, "failed to publish remove commit");
            return Self::reply_membership(
                &query,
                ctx,
                MembershipResponse::Rejected {
                    reason: err.to_string(),
                },
            )
            .await;
        }
        let commit_epoch = MembershipService::get_commit_epoch(&payload)?;
        MembershipService::record_commit(ctx.stored_commits, ctx.max_commit_history, &payload)?;

        tracing::debug!("replying to local remove request with ack");
        Self::reply_membership(
            &query,
            ctx,
            MembershipResponse::Applied { commit_epoch },
        )
        .await
    }

    #[tracing::instrument(skip(ctx, query), fields(key_expression = %ctx.key_expr))]
    async fn handle_commit_history(query: Query, ctx: &mut OperationContext<'_>) -> Result<()> {
        let payload = match query.payload() {
            Some(payload) => payload.to_bytes().to_vec(),
            None => {
                let _ = query
                    .reply_err("missing commit history payload".to_string())
                    .await;
                return Ok(());
            }
        };

        let commit_request: CommitHistoryRequest = match postcard::from_bytes(&payload) {
            Ok(request) => request,
            Err(err) => {
                let _ = query.reply_err(err.to_string()).await;
                return Ok(());
            }
        };
        let service_epoch = ctx.group.epoch().await;

        let response = MembershipService::build_commit_history_response(
            ctx.stored_commits,
            commit_request.current_epoch,
            service_epoch,
        );

        let response = postcard::to_stdvec(&response)
            .map_err(|err| Error::UnexpectedMessageType(err.to_string()))?;
        query
            .reply(ctx.mls_key_expr.commit_history()?, response)
            .await?;

        Ok(())
    }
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
            MembershipService::get_commit_epoch(&commit_bytes).unwrap(),
            epoch_before_commit
        );
    }
}
