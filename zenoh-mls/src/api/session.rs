//! MLS session management.
//!
//! This module provides the [`MlsSession`] type, the main entry point for
//! MLS-over-Zenoh communication.

use std::{collections::HashMap, sync::Arc};

use crate::api::group_runtime::GroupRuntime;
use crate::error::{Error, Result};
use crate::membership::create::create_group;
use crate::membership::join::join_group;
use crate::membership::membership_service::MembershipService;
use crate::membership::update::commit_self_update;
use crate::{
    AuthenticationService, api::publisher::MlsPublisher, api::subscriber::MlsSubscriber,
    config::ZenohMlsConfig, mls::group::GroupState, mls::identity::MlsIdentity,
};
use openmls::prelude::Ciphersuite;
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
/// `MlsSession` wraps a Zenoh session with the local MLS identity and a cache
/// of joined or locally created MLS runtimes, one per key expression.
#[derive(Clone)]
pub struct MlsSession {
    inner: Arc<Session>,
    provider: Arc<OpenMlsRustCrypto>,
    identity: Arc<MlsIdentity>,
    ciphersuite: Ciphersuite,
    join_query_timeout: std::time::Duration,
    runtimes: Arc<RwLock<HashMap<OwnedKeyExpr, Arc<GroupRuntime>>>>,
}

pub enum MembershipServiceStatus {
    Disabled,
    Enabled(Arc<dyn AuthenticationService>),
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
    pub async fn open(config: ZenohMlsConfig) -> Result<Self> {
        tracing::debug!("opening session");
        let ciphersuite: Ciphersuite = config.ciphersuite.into();
        let session = zenoh::open(config.zenoh_config).await?;
        let provider = Arc::new(OpenMlsRustCrypto::default());
        let identity = Arc::new(MlsIdentity::new(
            provider.as_ref(),
            &config.mls_identity,
            ciphersuite,
        )?);

        let session = Self {
            inner: Arc::new(session),
            provider,
            identity,
            ciphersuite,
            join_query_timeout: std::time::Duration::from_millis(u64::from(
                config.join_query_timeout,
            )),
            runtimes: Arc::new(RwLock::new(HashMap::new())),
        };

        Ok(session)
    }

    /// Creates a new MLS group for `key_expr`.
    ///
    /// Call this on the node that is creating the group for the first time.
    /// Other nodes should use [`declare_publisher`](Self::declare_publisher) or
    /// [`declare_subscriber`](Self::declare_subscriber) to join an existing group.
    ///
    /// If `enable_membership_service` is [`MembershipServiceStatus::Enabled`],
    /// this node also starts serving membership requests for the new group so
    /// other nodes can join it.
    ///
    /// # Errors
    ///
    /// Returns an error if the group cannot be created or if starting the
    /// membership service fails.
    #[tracing::instrument(skip(self, enable_membership_service))]
    pub async fn enable_mls(
        &self,
        key_expr: &OwnedKeyExpr,
        enable_membership_service: MembershipServiceStatus,
    ) -> Result<GroupState> {
        let group = create_group(self, key_expr).await?;
        let runtime = self.insert_runtime(key_expr, group.clone()).await;
        match enable_membership_service {
            MembershipServiceStatus::Disabled => {}
            MembershipServiceStatus::Enabled(authentication_service) => {
                runtime
                    .spawn_membership_service(self, authentication_service)
                    .await?
            }
        }

        Ok(group)
    }

    /// Starts a local membership service for an existing local MLS group.
    ///
    /// This enables the current node to manage joins, leaves, and membership
    /// updates for `key_expr`. The group must already exist in the local
    /// session state, either because this node created it with
    /// [`enable_mls`](Self::enable_mls) or because it joined it earlier.
    ///
    /// Repeated calls are harmless: the per-group runtime only spawns the
    /// membership worker once.
    ///
    /// # Errors
    ///
    /// Returns an error if the group is not present locally or if membership
    /// service startup fails.
    #[tracing::instrument(skip(self, authentication_service))]
    pub async fn enable_membership_service(
        &self,
        key_expr: &OwnedKeyExpr,
        authentication_service: Arc<dyn AuthenticationService>,
    ) -> Result<()> {
        let runtime = self
            .get_runtime(key_expr)
            .await
            .ok_or(Error::GroupNotFound(format!(
                "Group {} not found.",
                key_expr
            )))?;

        runtime
            .spawn_membership_service(self, authentication_service)
            .await?;

        Ok(())
    }

    /// Removes local MLS state managed by this session for `key_expr`.
    ///
    /// This stops background workers and drops the cached runtime without
    /// sending a leave request on behalf of active local handles.
    #[tracing::instrument(skip(self))]
    pub async fn disable_mls(&self, key_expr: &OwnedKeyExpr) -> Result<()> {
        if let Some(runtime) = self.remove_runtime(key_expr).await {
            runtime.disable().await;
        }

        Ok(())
    }

    /// Declares a publisher for the given MLS-enabled key expression.
    ///
    /// This joins an already-existing MLS group by querying the membership
    /// service for a welcome message. It does not create the group if no
    /// coordinator is available for `key_expr`.
    ///
    /// # Arguments
    ///
    /// * `key_expr` - The key expression to publish to
    /// * `auth_data` - Opaque authentication payload sent if this call needs
    ///   to join an existing remote group
    /// # Returns
    ///
    /// An `MlsPublisher` that encrypts messages before publishing.
    ///
    /// # Errors
    ///
    /// Returns an error if:
    /// - Joining the existing group fails
    /// - No existing group is available for `key_expr`
    /// - Commit synchronizer spawning fails
    /// - Zenoh publisher declaration fails
    #[tracing::instrument(skip(self))]
    pub async fn declare_publisher<'a>(
        &'a self,
        key_expr: &'a OwnedKeyExpr,
        auth_data: Vec<u8>,
    ) -> Result<MlsPublisher<'a>> {
        let runtime = self.join_group(key_expr, &auth_data).await?;
        runtime.spawn_commit_sync(self).await?;

        tracing::debug!(key_expression=%key_expr, "declaring publisher");
        let publisher = self.inner.declare_publisher(key_expr).await?;
        runtime.retain_local();
        Ok(MlsPublisher::new(publisher, self.clone(), runtime))
    }

    /// Declares an encrypted subscriber for the given key expression.
    ///
    /// This joins an already-existing MLS group by querying the membership
    /// service for a welcome message. It does not create the group if no
    /// coordinator is available for `key_expr`.
    ///
    /// # Arguments
    ///
    /// * `key_expr` - The key expression to subscribe to
    /// * `auth_data` - Opaque authentication payload sent if this call needs
    ///   to join an existing remote group
    /// # Returns
    ///
    /// An `MlsSubscriber` that decrypts received messages.
    ///
    /// # Errors
    ///
    /// Returns an error if:
    /// - Joining the existing group fails
    /// - No existing group is available for `key_expr`
    /// - Commit synchronizer spawning fails
    /// - Zenoh subscriber declaration fails
    #[tracing::instrument(skip(self))]
    pub async fn declare_subscriber(
        &self,
        key_expr: &OwnedKeyExpr,
        auth_data: Vec<u8>,
    ) -> Result<MlsSubscriber> {
        let runtime = self.join_group(key_expr, &auth_data).await?;
        runtime.spawn_commit_sync(self).await?;

        tracing::debug!(key_expression=%key_expr, "declaring subscriber");
        let subscriber = self.inner.declare_subscriber(key_expr).await?;
        runtime.retain_local();
        Ok(MlsSubscriber::new(subscriber, self.clone(), runtime))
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
        let runtime = self
            .get_runtime(key_expr)
            .await
            .ok_or(Error::GroupNotFound(format!(
                "Group {} not found.",
                key_expr
            )))?;

        tracing::debug!(key_expression=%key_expr, "creating MLS message");
        let encrypted_payload = runtime
            .group()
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
            .get_group(key_expr)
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

    /// Rotates this member's key package inside the local MLS group.
    #[tracing::instrument(skip(self))]
    pub async fn update_own_key_package(&self, key_expr: &OwnedKeyExpr) -> Result<()> {
        tracing::debug!(key_expression = %key_expr, "updating own group member");

        commit_self_update(self, key_expr).await?;
        Ok(())
    }

    /// Returns a reference to the inner Zenoh session.
    pub(crate) fn inner(&self) -> &Session {
        &self.inner
    }

    /// Returns a reference to the cryptographic provider.
    pub(crate) fn provider(&self) -> &OpenMlsRustCrypto {
        &self.provider
    }

    /// Returns a reference to this session's local MLS identity.
    pub(crate) fn identity(&self) -> &MlsIdentity {
        &self.identity
    }

    /// Returns the configured ciphersuite for this session.
    pub(crate) fn ciphersuite(&self) -> Ciphersuite {
        self.ciphersuite
    }

    /// Returns the welcome query timeout for this session.
    pub(crate) fn join_query_timeout(&self) -> std::time::Duration {
        self.join_query_timeout
    }

    /// Returns the runtime currently associated with `key_expr`, if any.
    pub(crate) async fn get_runtime(&self, key_expr: &OwnedKeyExpr) -> Option<Arc<GroupRuntime>> {
        self.runtimes.read().await.get(key_expr).cloned()
    }

    /// Returns the local MLS group for `key_expr`, if the session has one.
    pub(crate) async fn get_group(&self, key_expr: &OwnedKeyExpr) -> Option<GroupState> {
        self.get_runtime(key_expr)
            .await
            .map(|runtime| runtime.group().clone())
    }

    /// Removes and returns the runtime associated with `key_expr`, if present.
    pub(crate) async fn remove_runtime(
        &self,
        key_expr: &OwnedKeyExpr,
    ) -> Option<Arc<GroupRuntime>> {
        self.runtimes.write().await.remove(key_expr)
    }

    /// Releases one local reference to a joined group.
    ///
    /// When the final local reference is dropped, this requests a leave from
    /// the group and removes the cached group state.
    ///
    /// Background tasks started for the group are stopped when the final local
    /// reference is released.
    pub(crate) async fn release_local_group(&self, key_expr: &OwnedKeyExpr) -> Result<()> {
        if let Some(runtime) = self.get_runtime(key_expr).await
            && runtime.release_local(self).await?
        {
            self.remove_runtime(key_expr).await;
        }

        Ok(())
    }

    /// Returns an existing runtime for `key_expr` or joins the remote group.
    async fn join_group(
        &self,
        key_expr: &OwnedKeyExpr,
        auth_data: &[u8],
    ) -> Result<Arc<GroupRuntime>> {
        if let Some(runtime) = self.get_runtime(key_expr).await {
            return Ok(runtime);
        }

        tracing::debug!(key_expression = %key_expr, "joining group");
        let group = join_group(self, key_expr, auth_data).await?;
        Ok(self.insert_runtime(key_expr, group).await)
    }

    /// Inserts a runtime for `key_expr` if absent and returns the shared entry.
    async fn insert_runtime(
        &self,
        key_expr: &OwnedKeyExpr,
        group: GroupState,
    ) -> Arc<GroupRuntime> {
        let mut runtimes = self.runtimes.write().await;
        runtimes
            .entry(key_expr.to_owned())
            .or_insert_with(|| Arc::new(GroupRuntime::new(key_expr.to_owned(), group)))
            .clone()
    }
}
