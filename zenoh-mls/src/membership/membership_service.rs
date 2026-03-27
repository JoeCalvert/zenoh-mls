//! Group coordination for managing MLS group membership over Zenoh.
//!
//! This module provides the [`GroupCoordinator`] type, which acts as a
//! distribution service for handling group membership changes.

use crate::error::{Error, Result};
use crate::group::identity::MlsIdentity;
use openmls::prelude::tls_codec::Serialize;
use openmls::prelude::{
    DeserializeBytes, KeyPackage, KeyPackageIn, MlsMessageOut, ProtocolVersion,
};
use openmls_rust_crypto::OpenMlsRustCrypto;
use openmls_traits::OpenMlsProvider;
use tokio::task::JoinHandle;
use zenoh::Session;
use zenoh::bytes::{Encoding, ZBytes};
use zenoh::key_expr::OwnedKeyExpr;
use zenoh::query::Query;

use crate::api::session::MlsSession;
use crate::group::group::ZenohMlsGroup;
use crate::transport::mls_keyexpr::MlsKeyExpr;

/// Manages group membership changes and welcome message distribution.
///
/// The `GroupCoordinator` monitors a group's key package subscription endpoint
/// for new members requesting to join. When a key package is received, it:
///
/// 1. Validates and deserializes the key package
/// 2. Adds the new member to the local group (creating commit and welcome)
/// 3. Publishes the commit for existing members
/// 4. Publishes the welcome for the new member
///
/// The coordinator acts as a "group manager" or distribution service. In a
/// production deployment, this role could be centralized (single coordinator
/// per group) or distributed (multiple coordinators with consensus).
pub(crate) struct MembershipService {
    /// Handles for spawned async tasks.
    pub task_handles: Vec<JoinHandle<()>>,
}

// GroupCoordinator acts as a Distribution Service, and
// monitors group events (joins, leaves, or updates)
// and reacts accordingly
impl MembershipService {
    /// Spawns a new coordinator for the given session and key expression.
    ///
    /// The coordinator will:
    /// - Subscribe to key package submissions at `{key_expr}/mls/kp`
    /// - Process incoming join requests
    /// - Publish commits and welcome messages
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
    pub async fn spawn(session: MlsSession, key_expr: &OwnedKeyExpr) -> Result<Self> {
        let group = session
            .get_group(key_expr)
            .await
            .ok_or(Error::GroupNotFound(format!(
                "Group {} not found.",
                key_expr
            )))?;

        let mut task_handles = Vec::new();

        task_handles.push(Self::spawn_join_handler(&session, &group, key_expr).await?);
        // TODO: handles.push(Self::spawn_leave_handler)

        Ok(Self { task_handles })
    }

    /// Spawns the async task that handles join requests.
    ///
    /// Subscribes to `{key_expr}/mls/kp` and processes incoming key packages.
    async fn spawn_join_handler(
        session: &MlsSession,
        group: &ZenohMlsGroup,
        key_expr: &OwnedKeyExpr,
    ) -> Result<JoinHandle<()>> {
        let key_expr: OwnedKeyExpr = key_expr.to_owned().into();
        let mls_keyexpr = MlsKeyExpr::new(&key_expr);

        let queryable = session
            .inner()
            .declare_queryable(mls_keyexpr.join()?)
            .await?;

        let session = session.clone();
        let group = group.clone();

        Ok(tokio::spawn(async move {
            while let Ok(query) = queryable.recv_async().await {
                if let Err(err) = Self::handle_join_query(&session, &group, &key_expr, query).await
                {
                    eprintln!("join request failed: {err}");
                }
            }
        }))
    }

    async fn handle_join_query(
        session: &MlsSession,
        group: &ZenohMlsGroup,
        key_expr: &OwnedKeyExpr,
        query: Query,
    ) -> Result<()> {
        let mls_keyexpr = MlsKeyExpr::new(key_expr);
        let payload = match query.payload() {
            Some(payload) => payload,
            None => {
                let _ = query
                    .reply_err("missing join payload, expecting keypackage")
                    .await;
                return Ok(());
            }
        };

        let keypackage = match Self::deserialize_key_package(session.provider(), payload) {
            Ok(kp) => kp,
            Err(err) => {
                let _ = query.reply_err(err.to_string()).await;
                return Ok(());
            }
        };

        let (commit, welcome) = match Self::add_to_local_group(
            session.provider(),
            session.identity(),
            &group,
            keypackage,
        )
        .await
        {
            Ok(result) => result,
            Err(e) => {
                let _ = query.reply_err(e.to_string()).await;
                return Ok(());
            }
        };

        Self::put_commit(session.inner(), key_expr, commit).await?;

        let welcome_bytes = welcome
            .tls_serialize_detached()
            .map_err(Error::TlsSerialization)?;

        query.reply(mls_keyexpr.join()?, welcome_bytes).await?;

        Ok(())
    }

    /// Deserializes and validates a key package from a Zenoh sample.
    ///
    /// # Arguments
    ///
    /// * `provider` - The cryptographic backend for validation
    /// * `payload` - The Zenoh payload containing serialized key package bytes
    ///
    /// # Errors
    ///
    /// Returns an error if deserialization or validation fails.
    fn deserialize_key_package(
        provider: &OpenMlsRustCrypto,
        payload: &ZBytes,
    ) -> Result<KeyPackage> {
        let keypackage_in = KeyPackageIn::tls_deserialize_exact_bytes(&payload.to_bytes())
            .map_err(|e| Error::TlsDeserialization(e))?;
        Ok(keypackage_in.validate(provider.crypto(), ProtocolVersion::Mls10)?)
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
    async fn add_to_local_group(
        provider: &OpenMlsRustCrypto,
        identity: &MlsIdentity,
        group: &ZenohMlsGroup,
        key_package: KeyPackage,
    ) -> Result<(MlsMessageOut, MlsMessageOut)> {
        let (commit, welcome, _group_info) = group
            .add_members(provider, &identity.signature_keys(), &[key_package])
            .await?;

        group.merge_pending_commit(provider).await?;
        Ok((commit, welcome))
    }

    /// Publishes a commit message to the group's commit endpoint.
    async fn put_commit(
        session: &Session,
        key_expr: &OwnedKeyExpr,
        commit: MlsMessageOut,
    ) -> Result<()> {
        let mls_keyexpr = MlsKeyExpr::new(key_expr);
        let commit_bytes = commit
            .tls_serialize_detached()
            .map_err(|e| Error::TlsSerialization(e))?;
        session
            .put(mls_keyexpr.commits()?, commit_bytes)
            .encoding(Encoding::APPLICATION_OCTET_STREAM)
            .await?;
        Ok(())
    }

    /// Publishes a welcome message to the new member's welcome endpoint.
    async fn put_welcome(
        session: &Session,
        key_expr: &OwnedKeyExpr,
        welcome: MlsMessageOut,
    ) -> Result<()> {
        let mls_keyexpr = MlsKeyExpr::new(key_expr);
        let welcome_bytes = welcome
            .tls_serialize_detached()
            .map_err(|e| Error::TlsSerialization(e))?;
        session
            .put(mls_keyexpr.welcome()?, welcome_bytes)
            .encoding(Encoding::APPLICATION_OCTET_STREAM)
            .await?;
        Ok(())
    }
}
