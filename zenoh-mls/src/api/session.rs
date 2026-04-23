//! MLS session management.
//!
//! This module provides the [`MlsSession`] type, the main entry point for
//! MLS-over-Zenoh communication.

use std::{collections::HashMap, sync::Arc};

use crate::api::group_runtime::GroupRuntime;
use crate::error::{Error, Result};
use crate::membership::create::create_group;
use crate::membership::join::join_group;
use crate::membership::protocol::MlsKeyExpr;
use crate::membership::remove::request_removal;
use crate::membership::update::request_self_update;
use crate::{
    AuthService, api::publisher::MlsPublisher, api::subscriber::MlsSubscriber,
    config::ZenohMlsConfig, mls::group::GroupState, mls::identity::MlsIdentity,
};
use openmls::prelude::Ciphersuite;
use openmls::prelude::tls_codec::Serialize;
use openmls_rust_crypto::OpenMlsRustCrypto;
use tokio::sync::RwLock;
use zenoh::{
    Session,
    bytes::{Encoding, ZBytes},
    handlers::fifo,
    key_expr::OwnedKeyExpr,
    pubsub::Subscriber,
    sample::Sample,
};

/// Main session type for MLS communication over Zenoh.
///
/// `MlsSession` wraps a Zenoh session with the local MLS identity and a cache
/// of joined or locally created MLS runtimes, one per key expression.
#[derive(Clone)]
pub struct MlsSession {
    inner: Arc<Session>,
    identity: Arc<MlsIdentity>,
    provider: Arc<OpenMlsRustCrypto>,
    runtimes: Arc<RwLock<HashMap<OwnedKeyExpr, Arc<GroupRuntime>>>>,
    config: Arc<SessionConfig>,
}

struct SessionConfig {
    ciphersuite: Ciphersuite,
    join_query_timeout: std::time::Duration,
    max_commit_history: usize,
    batch_grace_period: std::time::Duration,
    max_batch_size: usize,
}

impl MlsSession {
    /// Creates an `MlsSession` and opens an underlying Zenoh session with a given configuration.
    #[tracing::instrument(skip(config))]
    pub async fn open(config: ZenohMlsConfig) -> Result<Self> {
        tracing::debug!("opening session");
        let session = zenoh::open(config.zenoh_config).await?;
        let ciphersuite = config.ciphersuite;

        let provider = Arc::new(OpenMlsRustCrypto::default());
        let identity = Arc::new(MlsIdentity::new(
            provider.as_ref(),
            &config.mls_identity,
            ciphersuite,
        )?);

        let mls_session = Self {
            inner: Arc::new(session),
            identity,
            provider,
            runtimes: Arc::new(RwLock::new(HashMap::new())),
            config: Arc::new(SessionConfig {
                ciphersuite: config.ciphersuite,
                join_query_timeout: std::time::Duration::from_millis(u64::from(
                    config.join_query_timeout,
                )),
                max_commit_history: config.max_commit_history,
                batch_grace_period: std::time::Duration::from_millis(u64::from(
                    config.batch_grace_period,
                )),
                max_batch_size: config.max_batch_size.max(1),
            }),
        };

        Ok(mls_session)
    }

    /// Creates a new MLS group for `key_expr`.
    ///
    /// Enabling MLS is part of the bootstrap process of zenoh-mls,
    /// and it should performed by a trusted admin on the node that
    /// will hold the membership service that will manage all the MLS
    /// group operations.
    ///
    /// Other nodes should use [`declare_publisher`](Self::declare_publisher) or
    /// [`declare_subscriber`](Self::declare_subscriber) to join an existing group.
    #[tracing::instrument(skip(self, authentication_service))]
    pub async fn enable_mls(
        &self,
        key_expr: &OwnedKeyExpr,
        authentication_service: Arc<dyn AuthService>,
    ) -> Result<GroupState> {
        let group = create_group(self, key_expr).await?;
        let runtime = self.insert_runtime(key_expr, group.clone()).await;
        runtime
            .spawn_membership_service(
                self,
                authentication_service,
                self.config.max_commit_history,
                self.config.batch_grace_period,
                self.config.max_batch_size,
            )
            .await?;

        Ok(group)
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
    /// membership service is available for `key_expr`.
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
    pub async fn declare_publisher(
        &self,
        key_expr: &OwnedKeyExpr,
        auth_data: Vec<u8>,
    ) -> Result<MlsPublisher> {
        let mls_keyexpr = MlsKeyExpr::new(key_expr);
        let commit_subscriber = self
            .inner
            .declare_subscriber(mls_keyexpr.commits()?)
            .allowed_origin(zenoh::sample::Locality::Remote)
            .await?;

        let runtime = self
            .join_group(key_expr, &auth_data, &commit_subscriber)
            .await?;
        runtime.spawn_commit_sync(self, commit_subscriber).await?;

        tracing::debug!(key_expression=%key_expr, "declaring publisher");
        let publisher = self.inner.declare_publisher(key_expr.clone()).await?;
        runtime.retain_local();
        Ok(MlsPublisher::new(publisher, self.clone(), runtime))
    }

    /// Declares an encrypted subscriber for the given key expression.
    ///
    /// This joins an already-existing MLS group by querying the membership
    /// service for a welcome message. It does not create the group if no
    /// membership service is available for `key_expr`.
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
        let mls_keyexpr = MlsKeyExpr::new(key_expr);
        let commit_subscriber = self
            .inner
            .declare_subscriber(mls_keyexpr.commits()?)
            .allowed_origin(zenoh::sample::Locality::Remote)
            .await?;

        let runtime = self
            .join_group(key_expr, &auth_data, &commit_subscriber)
            .await?;
        runtime.spawn_commit_sync(self, commit_subscriber).await?;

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
        while runtime.group().has_pending_proposals().await
            || runtime.group().has_pending_commit().await
        {
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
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
    /// view, sends a remove proposal to the membership service, and waits for
    /// the proposal to be included in a batch commit.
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
    /// - The remove proposal cannot be created or batched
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

        request_removal(self, key_expr, leaf_index).await
    }

    /// Rotates this member's key package inside the local MLS group.
    #[tracing::instrument(skip(self))]
    pub async fn update_own_key_package(&self, key_expr: &OwnedKeyExpr) -> Result<()> {
        tracing::debug!(key_expression = %key_expr, "updating own group member");

        request_self_update(self, key_expr).await?;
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
        self.config.ciphersuite
    }

    /// Returns the welcome query timeout for this session.
    pub(crate) fn join_query_timeout(&self) -> std::time::Duration {
        self.config.join_query_timeout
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

    /// Removes the runtime for `key_expr` if it still owns `group`.
    ///
    /// This is used by background workers that hold a cloned `GroupState`.
    /// A worker can outlive removal and rejoin, so removing by key alone could
    /// otherwise discard a newer runtime for the same key expression.
    pub(crate) async fn remove_runtime_for_group(
        &self,
        key_expr: &OwnedKeyExpr,
        group: &GroupState,
    ) -> Option<Arc<GroupRuntime>> {
        let mut runtimes = self.runtimes.write().await;
        let should_remove = runtimes
            .get(key_expr)
            .is_some_and(|runtime| runtime.group().ptr_eq(group));

        if should_remove {
            runtimes.remove(key_expr)
        } else {
            None
        }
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
        commit_subscriber: &Subscriber<fifo::FifoChannelHandler<Sample>>,
    ) -> Result<Arc<GroupRuntime>> {
        if let Some(runtime) = self.get_runtime(key_expr).await {
            return Ok(runtime);
        }

        tracing::debug!(key_expression = %key_expr, "joining group");
        let group = join_group(self, key_expr, auth_data, commit_subscriber).await?;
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
