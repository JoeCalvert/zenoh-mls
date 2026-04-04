//! Membership service for managing MLS group membership over Zenoh.
//!
//! This module provides the [`MembershipService`] type, which owns the
//! membership control queryable for a group. Join and leave requests are
//! received on `{key_expr}/mls/membership`, translated into MLS operations by
//! the coordinator, and propagated to the rest of the group through commits.

use std::{convert::TryInto, sync::Arc};

use crate::error::{Error, Result};
use crate::membership::{decode_protocol_message, put_commit};
use crate::mls::identity::MlsIdentity;
use crate::{AuthenticationService, JoinContext};
use openmls::prelude::tls_codec::Serialize;
use openmls::prelude::{
    DeserializeBytes, KeyPackage, KeyPackageIn, LeafNodeIndex, MlsMessageOut,
    ProcessedMessageContent, ProtocolVersion, RatchetTreeIn, Sender,
};
use openmls_rust_crypto::OpenMlsRustCrypto;
use openmls_traits::OpenMlsProvider;
use sha2::{Digest, Sha256};
use tokio::task::JoinHandle;
use zenoh::key_expr::OwnedKeyExpr;
use zenoh::query::Query;

use crate::api::session::MlsSession;
use crate::mls::group::GroupState;
use crate::transport::keyexprs::MlsKeyExpr;

pub(crate) struct JoinRequest {
    pub key_package: Vec<u8>,
    pub auth_data: Vec<u8>,
}

impl JoinRequest {
    fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(8 + self.key_package.len() + self.auth_data.len());

        out.extend_from_slice(&(self.key_package.len() as u32).to_be_bytes());
        out.extend_from_slice(&self.key_package);
        out.extend_from_slice(&(self.auth_data.len() as u32).to_be_bytes());
        out.extend_from_slice(&self.auth_data);

        out
    }

    fn decode(bytes: &[u8]) -> Result<Self> {
        let (key_package, rest) = decode_len_prefixed(bytes)?;
        let (auth_data, rest) = decode_len_prefixed(rest)?;

        if !rest.is_empty() {
            return Err(Error::UnexpectedMessageType(
                "trailing bytes in join request".to_string(),
            ));
        }

        Ok(Self {
            key_package: key_package.to_vec(),
            auth_data: auth_data.to_vec(),
        })
    }
}

pub(crate) enum JoinResponse {
    Welcome(Vec<u8>),
    Denied(String),
}

impl JoinResponse {
    pub(crate) fn encode(&self) -> Vec<u8> {
        let (tag, body) = match self {
            Self::Welcome(body) => (b'W', body.clone()),
            Self::Denied(reason) => (b'D', reason.as_bytes().to_vec()),
        };

        let mut out = Vec::with_capacity(1 + body.len());
        out.push(tag);
        out.extend_from_slice(&body);
        out
    }

    pub(crate) fn decode(bytes: &[u8]) -> Result<Self> {
        let Some((tag, body)) = bytes.split_first() else {
            return Err(Error::UnexpectedMessageType(
                "empty join response payload".to_string(),
            ));
        };

        match tag {
            b'W' => Ok(Self::Welcome(body.to_vec())),
            b'D' => Ok(Self::Denied(String::from_utf8_lossy(body).into_owned())),
            _ => Err(Error::UnexpectedMessageType(
                "unknown join response".to_string(),
            )),
        }
    }
}

pub(crate) enum MembershipRequest {
    Join(JoinRequest),
    Leave(Vec<u8>),
}

impl MembershipRequest {
    pub(crate) fn encode(&self) -> Vec<u8> {
        let (tag, body) = match self {
            Self::Join(join) => (b'J', join.encode()),
            Self::Leave(body) => (b'L', body.clone()),
        };

        let mut out = Vec::with_capacity(1 + body.len());
        out.push(tag);
        out.extend_from_slice(&body);
        out
    }

    fn decode(bytes: &[u8]) -> Result<Self> {
        let Some((tag, body)) = bytes.split_first() else {
            return Err(Error::UnexpectedMessageType(
                "empty memebership payload".to_string(),
            ));
        };

        match tag {
            b'J' => Ok(Self::Join(JoinRequest::decode(body)?)),
            b'L' => Ok(Self::Leave(body.to_vec())),
            _ => Err(Error::UnexpectedMessageType(
                "unknown membership request".to_string(),
            )),
        }
    }
}

/// Manages group membership changes and welcome message distribution.
///
/// The `MembershipService` monitors a group's membership queryable and reacts
/// to serialized [`MembershipRequest`] values:
///
/// 1. `Join` requests decode the join payload, authorize it through the
///    configured [`AuthenticationService`], add the new member, publish the
///    resulting commit, and return the welcome message in the query reply.
/// 2. `Leave` requests authenticate the leaving member, create a coordinator
///    remove commit for that member, publish the commit, and reply with an ack.
///
/// The service acts as a group manager or coordinator. In a production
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
    /// - Declare a membership queryable at `{key_expr}/mls/membership`
    /// - Process join and leave requests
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

        tracing::debug!("declaring queryable for mls/membership");
        let queryable = session
            .inner()
            .declare_queryable(MlsKeyExpr::new(key_expr).membership()?)
            .complete(true)
            .await?;

        let session = session.clone();
        let group = group.clone();
        let key_expr = key_expr.to_owned();
        let auth_service = authentication_service.clone();

        let task_handle = tokio::spawn(async move {
            while let Ok(query) = queryable.recv_async().await {
                if let Err(err) = Self::handle_membership_query(
                    &session,
                    &group,
                    &key_expr,
                    auth_service.as_ref(),
                    query,
                )
                .await
                {
                    tracing::error!(key_expression = %key_expr, error = %err, "membership request failed");
                }
            }
        });

        Ok(Self {
            task_handle,
            _authentication_service: authentication_service,
        })
    }

    /// Decodes a membership request and dispatches it to the specialized
    /// join or leave handler.
    #[tracing::instrument(skip(session, group, authentication_service, query), fields(key_expression = %key_expr))]
    async fn handle_membership_query(
        session: &MlsSession,
        group: &GroupState,
        key_expr: &OwnedKeyExpr,
        authentication_service: &dyn AuthenticationService,
        query: Query,
    ) -> Result<()> {
        let payload = match query.payload() {
            Some(payload) => payload.to_bytes(),
            None => {
                tracing::warn!("membership query missing payload");
                let _ = query.reply_err("missing membership payload").await;
                return Ok(());
            }
        };

        let request = match MembershipRequest::decode(&payload) {
            Ok(request) => request,
            Err(err) => {
                tracing::warn!(error = %err, "failed to decode membership request");
                let _ = query.reply_err(err.to_string()).await;
                return Ok(());
            }
        };

        match request {
            MembershipRequest::Join(join_request) => {
                tracing::debug!("received join query");
                Self::handle_join_query(
                    session,
                    group,
                    key_expr,
                    authentication_service,
                    query,
                    join_request,
                )
                .await
            }
            MembershipRequest::Leave(body) => {
                tracing::debug!("received leave query");
                Self::handle_leave_query(session, group, key_expr, query, &body).await
            }
        }
    }

    /// Handles a join request by validating the supplied key package,
    /// authorizing the join context, updating the local group, publishing the
    /// resulting commit, and replying with the welcome message.
    #[tracing::instrument(skip(session, group, authentication_service, query, join_request), fields(key_expression = %key_expr))]
    async fn handle_join_query(
        session: &MlsSession,
        group: &GroupState,
        key_expr: &OwnedKeyExpr,
        authentication_service: &dyn AuthenticationService,
        query: Query,
        join_request: JoinRequest,
    ) -> Result<()> {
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
            let response = JoinResponse::Denied(err.to_string()).encode();
            let _ = query.reply(mls_keyexpr.membership()?, response).await;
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
        put_commit(session.inner(), key_expr, commit).await?;

        let ratchet_tree: RatchetTreeIn = group.export_ratchet_tree().await.into();
        let join_response = (welcome, ratchet_tree);
        let response_bytes = join_response
            .tls_serialize_detached()
            .map_err(Error::TlsSerialization)?;
        let response = JoinResponse::Welcome(response_bytes).encode();

        tracing::debug!("replying to join request with welcome and ratchet tree...");
        query.reply(mls_keyexpr.membership()?, response).await?;

        Ok(())
    }

    /// Handles a leave request by authenticating the sender's leave proposal,
    /// removing that member directly from the coordinator's group state,
    /// publishing the resulting remove commit, and replying with an ack.
    #[tracing::instrument(skip(session, group, query, body), fields(key_expression = %key_expr))]
    async fn handle_leave_query(
        session: &MlsSession,
        group: &GroupState,
        key_expr: &OwnedKeyExpr,
        query: Query,
        body: &[u8],
    ) -> Result<()> {
        let protocol_message = match decode_protocol_message(body, "proposal message") {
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

        if let Err(err) = put_commit(session.inner(), key_expr, commit).await {
            tracing::warn!(error = %err, removed = %removed, "failed to publish remove commit");
            let _ = query.reply_err(err.to_string()).await;
            return Ok(());
        }

        tracing::debug!(removed = %removed, "replying to leave request with ack");
        query
            .reply(MlsKeyExpr::new(key_expr).membership()?, Vec::<u8>::new())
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
        put_commit(session.inner(), key_expr, commit).await?;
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

fn decode_len_prefixed(bytes: &[u8]) -> Result<(&[u8], &[u8])> {
    if bytes.len() < 4 {
        return Err(Error::UnexpectedMessageType(
            "truncated length prefixed field".to_string(),
        ));
    }

    let len = u32::from_be_bytes(bytes[0..4].try_into().unwrap()) as usize;
    let body = &bytes[4..];

    if body.len() < len {
        return Err(Error::UnexpectedMessageType(
            "truncated length-pefixed payload".to_string(),
        ));
    }

    Ok(body.split_at(len))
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
