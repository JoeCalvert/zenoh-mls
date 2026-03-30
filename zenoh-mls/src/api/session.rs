//! MLS session management.
//!
//! This module provides the [`MlsSession`] type, the main entry point for
//! MLS-over-Zenoh communication.

use std::{collections::HashMap, sync::Arc};

use crate::error::{Error, Result};
use crate::membership::commit_sync::CommitSync;
use crate::membership::join::join_or_create_group;
use crate::membership::leave::request_leave;
use crate::membership::membership_service::MembershipService;
use crate::membership::update::commit_self_update;
use crate::mls::registry::GroupRegistry;
use crate::{
    api::publisher::MlsPublisher, api::subscriber::MlsSubscriber, config::MlsConfig,
    mls::group::ZenohMlsGroup, mls::identity::MlsIdentity,
};
use openmls::prelude::tls_codec::Serialize;
use openmls_rust_crypto::OpenMlsRustCrypto;
use tokio::sync::RwLock;
use zenoh::{
    Session,
    bytes::{Encoding, ZBytes},
    key_expr::OwnedKeyExpr,
};

/// Main session type for MLS communication over Zenoh.
///
/// `MlsSession` manages:
/// - The underlying Zenoh session
/// - Cryptographic provider and identity
/// - Group state (mapping key expressions to MLS groups)
/// - Join services and commit synchronizers for each group
#[derive(Clone)]
pub struct MlsSession {
    inner: Arc<Session>,
    provider: Arc<OpenMlsRustCrypto>,
    identity: Arc<MlsIdentity>,
    groups: Arc<GroupRegistry>,
    local_group_refs: Arc<RwLock<HashMap<OwnedKeyExpr, usize>>>,
    coordinators: Arc<RwLock<HashMap<OwnedKeyExpr, MembershipService>>>,
    workers: Arc<RwLock<HashMap<OwnedKeyExpr, CommitSync>>>,
}

impl MlsSession {
    /// Opens a new MLS session with the given configuration.
    ///
    /// This creates:
    /// - A Zenoh session from the provided config
    /// - A default cryptographic provider (openmls_rust_crypto)
    /// - An MLS identity from the config's identity bytes
    ///
    /// # Arguments
    ///
    /// * `config` - Configuration including Zenoh settings and identity
    ///
    /// # Errors
    ///
    /// Returns an error if:
    /// - Zenoh session fails to open
    /// - Identity creation fails
    #[tracing::instrument(skip(config))]
    pub async fn open(config: MlsConfig) -> Result<Self> {
        tracing::debug!("opening session");
        let session = zenoh::open(config.zenoh_config).await?;
        let provider = Arc::new(OpenMlsRustCrypto::default());
        let identity = Arc::new(MlsIdentity::new(provider.as_ref(), &config.mls_identity)?);

        let session = Self {
            inner: Arc::new(session),
            provider,
            identity,
            groups: Arc::new(crate::mls::registry::GroupRegistry::new()),
            local_group_refs: Arc::new(RwLock::new(HashMap::new())),
            coordinators: Arc::new(RwLock::new(HashMap::new())),
            workers: Arc::new(RwLock::new(HashMap::new())),
        };

        Ok(session)
    }

    /// Declares an encrypted publisher for the given key expression.
    ///
    /// # Arguments
    ///
    /// * `key_expr` - The key expression to publish to
    ///
    /// # Returns
    ///
    /// An `MlsPublisher` that encrypts messages before publishing.
    ///
    /// # Errors
    ///
    /// Returns an error if:
    /// - Group join/creation fails
    /// - Membership service or commit synchronizer spawning fails
    /// - Zenoh publisher declaration fails
    #[tracing::instrument(skip(self))]
    pub async fn declare_publisher<'a>(
        &'a self,
        key_expr: &'a OwnedKeyExpr,
    ) -> Result<MlsPublisher<'a>> {
        tracing::debug!(key_expression=%key_expr, "joining group");
        let group = join_or_create_group(self, key_expr).await?;
        self.groups.insert(key_expr.to_owned(), group.clone()).await;
        self.ensure_membership_tasks(key_expr, true).await?;

        tracing::debug!(key_expression=%key_expr, "declaring publisher");
        let publisher = self.inner.declare_publisher(key_expr).await?;
        self.retain_local_group(key_expr).await;
        Ok(MlsPublisher::new(
            publisher,
            self.clone(),
            key_expr.to_owned(),
            group,
            self.provider.clone(),
            self.identity.clone(),
        ))
    }

    /// Declares an encrypted subscriber for the given key expression.
    ///
    /// # Arguments
    ///
    /// * `key_expr` - The key expression to subscribe to
    ///
    /// # Returns
    ///
    /// An `MlsSubscriber` that decrypts received messages.
    ///
    /// # Errors
    ///
    /// Returns an error if:
    /// - Group join/creation fails
    /// - Commit synchronizer spawning fails
    /// - Zenoh subscriber declaration fails
    #[tracing::instrument(skip(self))]
    pub async fn declare_subscriber(&self, key_expr: &OwnedKeyExpr) -> Result<MlsSubscriber> {
        tracing::debug!(key_expression=%key_expr, "joining group");
        let group = join_or_create_group(self, key_expr).await?;
        self.groups.insert(key_expr.to_owned(), group.clone()).await;
        self.ensure_membership_tasks(key_expr, false).await?;

        tracing::debug!(key_expression=%key_expr, "declaring subscriber");
        let subscriber = self.inner.declare_subscriber(key_expr).await?;
        self.retain_local_group(key_expr).await;
        Ok(MlsSubscriber::new(
            subscriber,
            self.clone(),
            key_expr.to_owned(),
            group,
            self.provider.clone(),
        ))
    }

    /// Publishes an encrypted payload to the given key expression.
    ///
    /// Encrypts the payload using MLS and publishes it to the group.
    /// The group must already exist.
    ///
    /// # Arguments
    ///
    /// * `key_expr` - The key expression to publish to
    /// * `payload` - The data to encrypt and publish
    ///
    /// # Errors
    ///
    /// Returns an error if:
    /// - The group is not found
    /// - Encryption fails
    /// - Publishing fails
    #[tracing::instrument(skip(self, payload))]
    pub async fn put(&self, key_expr: &OwnedKeyExpr, payload: impl Into<ZBytes>) -> Result<()> {
        tracing::debug!(key_expression=%key_expr, "getting group");
        let group = self
            .groups
            .get(key_expr)
            .await
            .ok_or(Error::GroupNotFound(format!(
                "Group {} not found.",
                key_expr
            )))?;

        tracing::debug!(key_expression=%key_expr, "creating MLS message");
        let encrypted_payload = group
            .create_message(
                &self.provider,
                self.identity.signature_keys(),
                payload.into().to_bytes().as_ref(),
            )
            .await?;

        let encrypted_payload_bytes = encrypted_payload
            .tls_serialize_detached()
            .map_err(Error::TlsSerialization)?;

        tracing::debug!(
            key_expression = %key_expr,
            ciphertext_len = encrypted_payload_bytes.len(),
            "putting encrypted payload"
        );
        self.inner
            .put(key_expr, encrypted_payload_bytes)
            .encoding(Encoding::APPLICATION_OCTET_STREAM)
            .await?;

        Ok(())
    }

    /// Removes a group member identified by their MLS credential bytes.
    ///
    /// This resolves the provided identity to a leaf index in the local group
    /// view and asks the coordinator-side membership service to create and
    /// publish a remove commit.
    ///
    /// # Arguments
    ///
    /// * `key_expr` - The key expression identifying the group
    /// * `identity` - Serialized credential identity bytes of the member to remove
    ///
    /// # Errors
    ///
    /// Returns an error if:
    /// - The group is not found
    /// - No member with the given identity exists in the group
    /// - The remove commit cannot be created, merged, or published
    #[tracing::instrument(skip(self, identity))]
    pub async fn remove_member(&self, key_expr: &OwnedKeyExpr, identity: &[u8]) -> Result<()> {
        tracing::debug!(key_expression = %key_expr, "removing group member");

        let group = self
            .groups
            .get(key_expr)
            .await
            .ok_or(Error::GroupNotFound(format!(
                "Group {} not found.",
                key_expr
            )))?;

        let leaf_index =
            group
                .member_leaf_index_by_identity(identity)
                .await
                .ok_or(Error::GroupNotFound(format!(
                    "Member {:?} not found in group {}",
                    identity, key_expr
                )))?;

        MembershipService::remove_member(self, key_expr, &[leaf_index]).await
    }

    #[tracing::instrument(skip(self))]
    pub async fn update_own_key_package(&self, key_expr: &OwnedKeyExpr) -> Result<()> {
        tracing::debug!(key_expression = %key_expr, "updating own group member");

        commit_self_update(self, key_expr).await?;
        Ok(())
    }

    /// Releases one local reference to a joined group.
    ///
    /// When the final local reference is dropped, this requests a leave from
    /// the group, removes the cached group state, and aborts background
    /// membership tasks associated with the key expression.
    pub(crate) async fn release_local_group(&self, key_expr: &OwnedKeyExpr) -> Result<()> {
        let should_leave = {
            let mut refs = self.local_group_refs.write().await;
            match refs.get_mut(key_expr) {
                Some(count) if *count > 1 => {
                    *count -= 1;
                    false
                }
                Some(_) => {
                    refs.remove(key_expr);
                    true
                }
                None => false,
            }
        };

        if !should_leave {
            return Ok(());
        }

        request_leave(self, key_expr).await?;
        self.groups.remove(key_expr).await;

        if let Some(service) = self.coordinators.write().await.remove(key_expr) {
            service.task_handle.abort();
        }

        if let Some(worker) = self.workers.write().await.remove(key_expr) {
            worker.abort();
        }

        Ok(())
    }

    /// Ensures the background membership tasks required for a group are running.
    async fn ensure_membership_tasks(
        &self,
        key_expr: &OwnedKeyExpr,
        needs_coordinator: bool,
    ) -> Result<()> {
        if needs_coordinator && !self.coordinators.read().await.contains_key(key_expr) {
            let coordinator = MembershipService::spawn(self.clone(), key_expr).await?;
            self.coordinators
                .write()
                .await
                .insert(key_expr.to_owned(), coordinator);
        }

        if !self.workers.read().await.contains_key(key_expr) {
            let worker = CommitSync::spawn(self.clone(), key_expr).await?;
            self.workers
                .write()
                .await
                .insert(key_expr.to_owned(), worker);
        }

        Ok(())
    }

    /// Increments the local reference count for a joined group.
    async fn retain_local_group(&self, key_expr: &OwnedKeyExpr) {
        let mut refs = self.local_group_refs.write().await;
        *refs.entry(key_expr.to_owned()).or_insert(0) += 1;
    }

    /// Returns a reference to the inner Zenoh session.
    pub(crate) fn inner(&self) -> &Session {
        &self.inner
    }

    /// Returns a reference to the cryptographic provider.
    pub(crate) fn provider(&self) -> &OpenMlsRustCrypto {
        &self.provider
    }

    /// Returns a reference to this session's identity.
    pub(crate) fn identity(&self) -> &MlsIdentity {
        &self.identity
    }

    /// Returns the registry holding this session's local MLS groups.
    pub(crate) fn groups(&self) -> &Arc<GroupRegistry> {
        &self.groups
    }

    /// Looks up a local MLS group by key expression.
    pub(crate) async fn get_group(&self, key_expr: &OwnedKeyExpr) -> Option<ZenohMlsGroup> {
        self.groups.get(key_expr).await
    }
}
