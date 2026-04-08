//! Membership service for managing MLS group membership over Zenoh.
//!
//! This module provides the [`MembershipService`] type, which owns the
//! membership control queryables for a group. Join requests are received on
//! `{key_expr}/mls/join`, leave requests on `{key_expr}/mls/leave`, and update
//! requests on `{key_expr}/mls/update`, translated into MLS operations by the
//! membership service, and propagated to the rest of the group through commits.

use std::sync::Arc;

use crate::error::{Error, Result};
use crate::membership::keyexprs::MlsKeyExpr;
use crate::membership::decode_protocol_message;
use crate::mls::identity::MlsIdentity;
use crate::{AuthenticationService, JoinContext};
use openmls::prelude::tls_codec::Serialize;
use openmls::prelude::{
    DeserializeBytes, KeyPackage, KeyPackageIn, LeafNodeIndex, MlsMessageOut,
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

/// Manages group membership changes and welcome message distribution.
///
/// The `MembershipService` monitors a group's join, leave, and update
/// queryables:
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
    _authentication_service: Arc<dyn AuthenticationService>,
}

// MembershipService acts as a distribution service, and
// monitors group events (joins, leaves, or updates)
// and reacts accordingly
impl MembershipService {
    /// Spawns a new membership service for the given session and key expression.
    ///
    /// The service will:
    /// - Declare join, leave, and update queryables at `{key_expr}/mls/join`,
    ///   `{key_expr}/mls/leave`, and `{key_expr}/mls/update`
    /// - Process join, leave, and update requests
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
    ) -> Result<Self> {
        tracing::debug!("spawning membership service...");
        let group = session
            .get_group(key_expr)
            .await
            .ok_or(Error::GroupNotFound(format!(
                "Group {} not found.",
                key_expr
            )))?;

        tracing::debug!("declaring queryables for mls/join, mls/leave, and mls/update");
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

        let session = session.clone();
        let group = group.clone();
        let key_expr = key_expr.to_owned();
        let auth_service = authentication_service.clone();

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
                }
            }
        });

        Ok(Self {
            task_handle,
            _authentication_service: authentication_service,
        })
    }

    /// Handles a join request by validating the supplied key package,
    /// authorizing the join context, updating the local group, publishing the
    /// resulting commit, and replying with the welcome message.
    #[tracing::instrument(skip(session, group, authentication_service, query), fields(key_expression = %key_expr))]
    async fn handle_join_query(
        session: &MlsSession,
        group: &GroupState,
        key_expr: &OwnedKeyExpr,
        authentication_service: &dyn AuthenticationService,
        query: Query,
    ) -> Result<()> {
        let payload = match query.payload() {
            Some(payload) => payload.to_bytes(),
            None => {
                let _ = query.reply_err("missing join payload").await;
                return Ok(());
            }
        };

        let join_request: JoinRequest = match postcard::from_bytes(&payload) {
            Ok(request) => request,
            Err(err) => {
                let _ = query.reply_err(err.to_string()).await;
                return Ok(());
            }
        };

        let mls_keyexpr = MlsKeyExpr::new(key_expr);

        let keypackage =
            match Self::deserialize_key_package(session.provider(), &join_request.key_package) {
                Ok(kp) => kp,
                Err(err) => {
                    tracing::warn!(error = %err, "invalid key package in join request");
                    let _ = query.reply_err(err.to_string()).await;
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
                    let _ = query.reply_err(e.to_string()).await;
                    return Ok(());
                }
            };

        tracing::debug!("publishing join commit");
        crate::membership::put_commit(session.inner(), key_expr, commit).await?;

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
    #[tracing::instrument(skip(session, group, query), fields(key_expression = %key_expr))]
    async fn handle_leave_query(
        session: &MlsSession,
        group: &GroupState,
        key_expr: &OwnedKeyExpr,
        query: Query,
    ) -> Result<()> {
        let payload = match query.payload() {
            Some(payload) => payload.to_bytes(),
            None => {
                let _ = query.reply_err("missing leave payload").await;
                return Ok(());
            }
        };

        let protocol_message = match decode_protocol_message(&payload, "proposal message") {
            Ok(message) => message,
            Err(err) => {
                tracing::warn!(error = %err, "invalid leave request message type");
                let _ = query.reply_err(err.to_string()).await;
                return Ok(());
            }
        };

        let processed_message = match group
            .process_message(session.provider(), protocol_message)
            .await
        {
            Ok(msg) => msg,
            Err(err) => {
                tracing::warn!(error = %err, "failed to process leave request");
                let _ = query.reply_err(err.to_string()).await;
                return Ok(());
            }
        };

        let proposal = match processed_message.into_content() {
            ProcessedMessageContent::ProposalMessage(proposal) => proposal,
            _ => {
                tracing::warn!("leave request did not contain a proposal message");
                let _ = query.reply_err("expected leave proposal message").await;
                return Ok(());
            }
        };

        let removed = match proposal.sender() {
            Sender::Member(index) => *index,
            _ => {
                tracing::warn!("leave proposal sender was not a group member");
                let _ = query
                    .reply_err("expected leave proposal from a member")
                    .await;
                return Ok(());
            }
        };

        let (commit, _welcome, _group_info) = match group
            .remove_members(
                session.provider(),
                session.identity().signature_keys(),
                &[removed],
            )
            .await
        {
            Ok(result) => result,
            Err(err) => {
                tracing::warn!(error = %err, removed = %removed, "failed to remove member from group");
                let _ = query.reply_err(err.to_string()).await;
                return Ok(());
            }
        };

        if let Err(err) = group.merge_pending_commit(session.provider()).await {
            tracing::warn!(error = %err, removed = %removed, "failed to merge pending remove commit");
            let _ = query.reply_err(err.to_string()).await;
            return Ok(());
        }

        if let Err(err) = crate::membership::put_commit(session.inner(), key_expr, commit).await {
            tracing::warn!(error = %err, removed = %removed, "failed to publish remove commit");
            let _ = query.reply_err(err.to_string()).await;
            return Ok(());
        }

        tracing::debug!(removed = %removed, "replying to leave request with ack");
        query
            .reply(MlsKeyExpr::new(key_expr).leave()?, Vec::<u8>::new())
            .await?;
        Ok(())
    }

    /// Handles a self-update request by authenticating the sender's update
    /// commit, merging it into the membership service's local group state,
    /// publishing it to the rest of the group, and replying with an ack.
    #[tracing::instrument(skip(session, group, query), fields(key_expression = %key_expr))]
    async fn handle_update_query(
        session: &MlsSession,
        group: &GroupState,
        key_expr: &OwnedKeyExpr,
        query: Query,
    ) -> Result<()> {
        let payload = match query.payload() {
            Some(payload) => payload.to_bytes(),
            None => {
                let _ = query.reply_err("missing update payload").await;
                return Ok(());
            }
        };

        let protocol_message = match decode_protocol_message(&payload, "commit message") {
            Ok(message) => message,
            Err(err) => {
                tracing::warn!(error = %err, "invalid update request message type");
                let _ = query.reply_err(err.to_string()).await;
                return Ok(());
            }
        };

        let processed_message = match group
            .process_message(session.provider(), protocol_message)
            .await
        {
            Ok(msg) => msg,
            Err(err) => {
                tracing::warn!(error = %err, "failed to process update request");
                let _ = query.reply_err(err.to_string()).await;
                return Ok(());
            }
        };

        let commit = match processed_message.into_content() {
            ProcessedMessageContent::StagedCommitMessage(commit) => commit,
            _ => {
                tracing::warn!("update request did not contain a commit message");
                let _ = query.reply_err("expected staged commit message").await;
                return Ok(());
            }
        };

        if let Err(err) = group.merge_staged_commit(session.provider(), *commit).await {
            tracing::warn!(error = %err, "failed to merge staged update commit");
            let _ = query.reply_err(err.to_string()).await;
            return Ok(());
        }

        if let Err(err) = session
            .inner()
            .put(MlsKeyExpr::new(key_expr).commits()?, payload.clone())
            .encoding(Encoding::APPLICATION_OCTET_STREAM)
            .await
        {
            tracing::warn!(error = %err, "failed to publish update commit");
            let _ = query.reply_err(err.to_string()).await;
            return Ok(());
        }

        tracing::debug!("replying to update request with ack");
        query
            .reply(MlsKeyExpr::new(key_expr).update()?, Vec::<u8>::new())
            .await?;
        Ok(())
    }

    /// Adds a member to the local group and generates commit/welcome messages.
    ///
    /// # Arguments
    ///
    /// * `provider` - The cryptographic backend
    /// * `identity` - The identity of the member performing the addition
    /// * `group` - The group to add the member to
    /// * `key_package` - The new member's validated key package
    ///
    /// # Returns
    ///
    /// A tuple of (commit message, welcome message).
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

        let (commit, _welcome, _group_info) = group
            .remove_members(
                session.provider(),
                session.identity().signature_keys(),
                members,
            )
            .await?;

        group.merge_pending_commit(session.provider()).await?;
        crate::membership::put_commit(session.inner(), key_expr, commit).await?;
        Ok(())
    }

    /// Deserializes and validates a key package from membership request bytes.
    ///
    /// # Arguments
    ///
    /// * `provider` - The cryptographic backend for validation
    /// * `payload` - The Zenoh payload containing serialized key package bytes
    ///
    /// # Errors
    ///
    /// Returns an error if deserialization or validation fails.
    fn deserialize_key_package(provider: &OpenMlsRustCrypto, payload: &[u8]) -> Result<KeyPackage> {
        let keypackage_in = KeyPackageIn::tls_deserialize_exact_bytes(payload)
            .map_err(Error::TlsDeserialization)?;
        Ok(keypackage_in.validate(provider.crypto(), ProtocolVersion::Mls10)?)
    }

    pub(crate) fn abort(self) {
        self.task_handle.abort();
    }
}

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
