//! MLS session management.
//!
//! This module provides the [`MlsSession`] type, the main entry point for
//! MLS-over-Zenoh communication.

use std::{collections::HashMap, sync::Arc, time::Duration};

use crate::error::{Error, Result};
use crate::group::registry::GroupRegistry;
use crate::membership::commit_sync::CommitSync;
use crate::membership::join::join_or_create_group;
use crate::membership::membership_service::MembershipService;
use crate::{
    api::publisher::MlsPublisher,
    api::subscriber::MlsSubscriber,
    config::MlsConfig,
    group::identity::MlsIdentity,
    group::{group::ZenohMlsGroup, group::compute_group_id},
};
use openmls::{
    group::{MlsGroupJoinConfig, StagedWelcome},
    prelude::{DeserializeBytes, MlsMessageBodyIn, MlsMessageIn, Welcome, tls_codec::Serialize},
};
use openmls_rust_crypto::OpenMlsRustCrypto;
use tokio::sync::RwLock;
use zenoh::{
    Session,
    bytes::{Encoding, ZBytes},
    key_expr::{KeyExpr, OwnedKeyExpr},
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
    pub async fn open(config: MlsConfig) -> Result<Self> {
        let session = zenoh::open(config.zenoh_config).await?;
        let provider = Arc::new(OpenMlsRustCrypto::default());
        let identity = Arc::new(MlsIdentity::new(provider.as_ref(), &config.mls_identity)?);

        let session = Self {
            inner: Arc::new(session),
            provider,
            identity,
            groups: Arc::new(crate::group::registry::GroupRegistry::new()),
            coordinators: Arc::new(RwLock::new(HashMap::new())),
            workers: Arc::new(RwLock::new(HashMap::new())),
        };

        Ok(session)
    }

    /// Returns a reference to the inner Zenoh session.
    pub fn inner(&self) -> &Session {
        &self.inner
    }

    /// Returns a reference to the cryptographic provider.
    pub fn provider(&self) -> &OpenMlsRustCrypto {
        &self.provider
    }

    /// Returns a reference to this session's identity.
    pub fn identity(&self) -> &MlsIdentity {
        &self.identity
    }

    pub fn groups(&self) -> &Arc<GroupRegistry> {
        &self.groups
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
    pub async fn declare_publisher<'a>(
        &'a self,
        key_expr: &'a OwnedKeyExpr,
    ) -> Result<MlsPublisher<'a>> {
        let group = join_or_create_group(self, key_expr).await?;
        self.groups
            .insert(key_expr.to_owned().into(), group.clone())
            .await;

        // Spawn the membership service to handle joins
        let coordinator = MembershipService::spawn(self.clone(), key_expr).await?;
        self.coordinators
            .write()
            .await
            .insert(key_expr.to_owned().into(), coordinator);

        let worker = CommitSync::spawn(self.clone(), key_expr).await?;
        self.workers
            .write()
            .await
            .insert(key_expr.to_owned().into(), worker);

        let publisher = self.inner.declare_publisher(key_expr).await?;
        Ok(MlsPublisher::new(
            publisher,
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
    pub async fn declare_subscriber(&self, key_expr: &OwnedKeyExpr) -> Result<MlsSubscriber> {
        let group = join_or_create_group(self, key_expr).await?;

        let worker = CommitSync::spawn(self.clone(), key_expr).await?;
        self.workers
            .write()
            .await
            .insert(key_expr.to_owned().into(), worker);

        let subscriber = self.inner.declare_subscriber(key_expr).await?;
        Ok(MlsSubscriber::new(subscriber, group, self.provider.clone()))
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
    pub async fn put(&self, key_expr: &OwnedKeyExpr, payload: impl Into<ZBytes>) -> Result<()> {
        let group = self
            .groups
            .get(key_expr)
            .await
            .ok_or(Error::GroupNotFound(format!(
                "Group {} not found.",
                key_expr
            )))?;

        let encrypted_payload = group
            .create_message(
                &self.provider,
                self.identity.signature_keys(),
                payload.into().to_bytes().as_ref(),
            )
            .await?;

        let encrypted_payload_bytes = encrypted_payload
            .tls_serialize_detached()
            .map_err(|e| Error::TlsSerialization(e))?;

        self.inner
            .put(key_expr, encrypted_payload_bytes)
            .encoding(Encoding::APPLICATION_OCTET_STREAM)
            .await?;

        Ok(())
    }

    pub(crate) async fn get_group(&self, key_expr: &OwnedKeyExpr) -> Option<ZenohMlsGroup> {
        self.groups.get(key_expr).await
    }
}
