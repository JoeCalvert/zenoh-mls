//! Membership service for managing MLS group membership over Zenoh.
//!
//! This module provides the [`MembershipService`] type, which owns the
//! membership control queryable for a group. Join and leave requests are
//! received on `{key_expr}/mls/membership`, translated into MLS operations by
//! the coordinator, and propagated to the rest of the group through commits.

use crate::error::{Error, Result};
use crate::mls::identity::MlsIdentity;
use openmls::prelude::tls_codec::Serialize;
use openmls::prelude::{
    DeserializeBytes, KeyPackage, KeyPackageIn, LeafNodeIndex, MlsMessageOut,
    ProcessedMessageContent, ProtocolVersion, Sender,
};
use openmls_rust_crypto::OpenMlsRustCrypto;
use openmls_traits::OpenMlsProvider;
use tokio::task::JoinHandle;
use zenoh::Session;
use zenoh::bytes::Encoding;
use zenoh::key_expr::OwnedKeyExpr;
use zenoh::query::Query;

use crate::api::session::MlsSession;
use crate::mls::group::ZenohMlsGroup;
use crate::transport::keyexprs::MlsKeyExpr;

pub(crate) enum MembershipRequest {
    Join(Vec<u8>),
    Leave(Vec<u8>),
}

impl MembershipRequest {
    pub(crate) fn encode(&self) -> Vec<u8> {
        let (tag, body) = match self {
            Self::Join(body) => (b'J', body),
            Self::Leave(body) => (b'L', body),
        };

        let mut out = Vec::with_capacity(1 + body.len());
        out.push(tag);
        out.extend_from_slice(body);
        out
    }

    fn decode(bytes: &[u8]) -> Result<Self> {
        let Some((tag, body)) = bytes.split_first() else {
            return Err(Error::UnexpectedMessageType(
                "empty memebership payload".to_string(),
            ));
        };

        match tag {
            b'J' => Ok(Self::Join(body.to_vec())),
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
/// 1. `Join` requests add the new member, publish the resulting commit, and
///    return the welcome message in the query reply.
/// 2. `Leave` requests authenticate the leaving member, create a coordinator
///    remove commit for that member, publish the commit, and reply with an ack.
///
/// The service acts as a group manager or coordinator. In a production
/// deployment, this role could be centralized (single service per group) or
/// distributed (multiple services with consensus).
pub(crate) struct MembershipService {
    /// Handle for the spawned membership task.
    pub task_handle: JoinHandle<()>,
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
    #[tracing::instrument(skip(session), fields(key_expression = %key_expr))]
    pub async fn spawn(session: MlsSession, key_expr: &OwnedKeyExpr) -> Result<Self> {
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
            .await?;

        let session = session.clone();
        let group = group.clone();
        let key_expr = key_expr.to_owned();

        let task_handle = tokio::spawn(async move {
            while let Ok(query) = queryable.recv_async().await {
                if let Err(err) =
                    Self::handle_membership_query(&session, &group, &key_expr, query).await
                {
                    tracing::error!(key_expression = %key_expr, error = %err, "membership request failed");
                }
            }
        });

        Ok(Self { task_handle })
    }

    /// Decodes a membership request and dispatches it to the specialized
    /// join or leave handler.
    #[tracing::instrument(skip(session, group), fields(key_expression = %key_expr))]
    async fn handle_membership_query(
        session: &MlsSession,
        group: &ZenohMlsGroup,
        key_expr: &OwnedKeyExpr,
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
            MembershipRequest::Join(body) => {
                tracing::debug!("received join query");
                Self::handle_join_query(session, group, key_expr, query, &body).await
            }
            MembershipRequest::Leave(body) => {
                tracing::debug!("received leave query");
                Self::handle_leave_query(session, group, key_expr, query, &body).await
            }
        }
    }

    /// Handles a join request by validating the supplied key package,
    /// updating the local group, publishing the resulting commit, and replying
    /// with the welcome message.
    #[tracing::instrument(skip(session, group, query, body), fields(key_expression = %key_expr))]
    async fn handle_join_query(
        session: &MlsSession,
        group: &ZenohMlsGroup,
        key_expr: &OwnedKeyExpr,
        query: Query,
        body: &[u8],
    ) -> Result<()> {
        let mls_keyexpr = MlsKeyExpr::new(key_expr);

        let keypackage = match Self::deserialize_key_package(session.provider(), body) {
            Ok(kp) => kp,
            Err(err) => {
                tracing::warn!(error = %err, "invalid key package in join request");
                let _ = query.reply_err(err.to_string()).await;
                return Ok(());
            }
        };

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
        Self::put_commit(session.inner(), key_expr, commit).await?;

        let welcome_bytes = welcome
            .tls_serialize_detached()
            .map_err(Error::TlsSerialization)?;

        tracing::debug!(
            welcome_len = welcome_bytes.len(),
            "replying to join request with welcome"
        );
        query
            .reply(mls_keyexpr.membership()?, welcome_bytes)
            .await?;

        Ok(())
    }

    /// Handles a leave request by authenticating the sender's leave proposal,
    /// removing that member directly from the coordinator's group state,
    /// publishing the resulting remove commit, and replying with an ack.
    #[tracing::instrument(skip(session, group, query, body), fields(key_expression = %key_expr))]
    async fn handle_leave_query(
        session: &MlsSession,
        group: &ZenohMlsGroup,
        key_expr: &OwnedKeyExpr,
        query: Query,
        body: &[u8],
    ) -> Result<()> {
        let processed_message = match group.process_message(session.provider(), body).await {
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

        if let Err(err) = Self::put_commit(session.inner(), key_expr, commit).await {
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
        group: &ZenohMlsGroup,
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
            .groups()
            .get(key_expr)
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
        Self::put_commit(session.inner(), key_expr, commit).await?;
        Ok(())
    }

    /// Publishes a commit message to the group's commit endpoint.
    #[tracing::instrument(skip(session, commit), fields(key_expression = %key_expr))]
    async fn put_commit(
        session: &Session,
        key_expr: &OwnedKeyExpr,
        commit: MlsMessageOut,
    ) -> Result<()> {
        let mls_keyexpr = MlsKeyExpr::new(key_expr);
        let commit_bytes = commit
            .tls_serialize_detached()
            .map_err(Error::TlsSerialization)?;
        tracing::debug!(commit_len = commit_bytes.len(), "publishing commit");
        session
            .put(mls_keyexpr.commits()?, commit_bytes)
            .encoding(Encoding::APPLICATION_OCTET_STREAM)
            .await?;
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
}
