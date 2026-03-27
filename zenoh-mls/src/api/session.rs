//! MLS session management.
//!
//! This module provides the [`MlsSession`] type, the main entry point for
//! MLS-over-Zenoh communication.

use std::{collections::HashMap, sync::Arc, time::Duration};

use crate::error::{Error, Result};
use crate::group_coordinator::GroupCoordinator;
use crate::group_worker::GroupWorker;
use crate::{
    config::MlsConfig,
    group::{group::ZenohMlsGroup, group::compute_group_id},
    group::identity::MlsIdentity,
    api::publisher::MlsPublisher,
    api::subscriber::MlsSubscriber,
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
/// - Coordinators and workers for each group
#[derive(Clone)]
pub struct MlsSession {
    inner: Arc<Session>,
    provider: Arc<OpenMlsRustCrypto>,
    identity: Arc<MlsIdentity>,
    groups: Arc<RwLock<HashMap<OwnedKeyExpr, ZenohMlsGroup>>>,
    coordinators: Arc<RwLock<HashMap<OwnedKeyExpr, GroupCoordinator>>>,
    workers: Arc<RwLock<HashMap<OwnedKeyExpr, GroupWorker>>>,
}

enum WelcomeQueryResult {
    Welcome(Welcome),
    NoGroup,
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
            groups: Arc::new(RwLock::new(HashMap::new())),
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

    /// Returns a reference to the groups map.
    ///
    /// The map associates key expressions with their corresponding MLS groups.
    pub fn groups(&self) -> &Arc<RwLock<HashMap<OwnedKeyExpr, ZenohMlsGroup>>> {
        &self.groups
    }

    /// Retrieves a group by key expression.
    ///
    /// # Arguments
    ///
    /// * `key_expr` - The key expression identifying the group
    ///
    /// # Returns
    ///
    /// `Some(group)` if the group exists, `None` otherwise.
    pub async fn get_group(&self, key_expr: &OwnedKeyExpr) -> Option<ZenohMlsGroup> {
        let groups = self.groups.read().await;
        groups.get(key_expr).cloned()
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
    /// - Coordinator or worker spawning fails
    /// - Zenoh publisher declaration fails
    pub async fn declare_publisher<'a>(
        &'a self,
        key_expr: &'a OwnedKeyExpr,
    ) -> Result<MlsPublisher<'a>> {
        let group = self.join_or_create_group(key_expr).await?;
        self.publish_group_existence(key_expr).await?;
        self.groups
            .write()
            .await
            .insert(key_expr.to_owned().into(), group.clone());

        // As group manager, spawn coordinator to handle joins
        let coordinator = GroupCoordinator::spawn(self.clone(), key_expr).await?;
        self.coordinators
            .write()
            .await
            .insert(key_expr.to_owned().into(), coordinator);

        let worker = GroupWorker::spawn(self.clone(), key_expr).await?;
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
    /// - Worker spawning fails
    /// - Zenoh subscriber declaration fails
    pub async fn declare_subscriber(&self, key_expr: &OwnedKeyExpr) -> Result<MlsSubscriber> {
        let group = self.join_or_create_group(key_expr).await?;

        let worker = GroupWorker::spawn(self.clone(), key_expr).await?;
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
            .get_group(key_expr)
            .await
            .ok_or(Error::GroupNotFound(format!(
                "Group {} not found.",
                key_expr
            )))?;

        let encrypted_payload = group
            .create_message(
                &self.provider,
                &self.identity.signature_keys,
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

    /// Joins an existing group or creates a new one.
    ///
    /// This method implements the join-or-create logic:
    /// 1. Check if group already exists locally
    /// 2. If not, request a welcome message from existing members
    /// 3. If no welcome received, create a new group
    ///
    /// # Arguments
    ///
    /// * `key_expr` - The key expression identifying the group
    ///
    /// # Returns
    ///
    /// The joined or created `ZenohMlsGroup`.
    ///
    /// # Errors
    ///
    /// Returns an error if:
    /// - Welcome request fails
    /// - Group creation fails
    /// - Joining from welcome fails
    async fn join_or_create_group(&self, key_expr: &OwnedKeyExpr) -> Result<ZenohMlsGroup> {
        if let Some(group) = self.get_group(key_expr).await {
            return Ok(group);
        }

        match self
            .query_for_welcome(key_expr, Duration::from_secs(1))
            .await?
        {
            WelcomeQueryResult::Welcome(welcome) => self.join_group(key_expr, welcome).await,
            WelcomeQueryResult::NoGroup => {
                let mls_group = ZenohMlsGroup::create_mls_group(&self.provider, &self.identity)?;
                let group = ZenohMlsGroup::new(key_expr.to_owned().into(), mls_group)?;

                //self.publish_group_existence(key_expr).await?;

                self.groups
                    .write()
                    .await
                    .insert(key_expr.to_owned().into(), group.clone());

                Ok(group)
            }
        }
    }

    /// Query the group coordinator in order to get a Welcome.
    ///
    /// Tries to get from {keyexpr}/mls/join, sending KeyPackage as payload.
    /// If there is a group coordinator for keyexpr,
    /// it should return the corresponding Welcome.
    ///
    /// # Arguments
    ///
    /// * `key_expr` - The key expression identifying the group
    /// * `timeout_duration` - How long to wait for a welcome message
    ///
    /// # Returns
    ///
    /// `Ok(Some(welcome))` if a welcome was received,
    /// `Ok(None)` if timed out (no existing group),
    /// `Err(...)` if an error occurred.
    async fn query_for_welcome(
        &self,
        key_expr: &OwnedKeyExpr,
        timeout_duration: Duration,
    ) -> Result<WelcomeQueryResult> {
        let key_package_bytes = self
            .identity
            .key_package
            .key_package()
            .tls_serialize_detached()
            .map_err(Error::TlsSerialization)?;
    
        let replies = self
            .inner
            .get(format!("{}/mls/join", key_expr.as_str()))
            .payload(key_package_bytes)
            .timeout(timeout_duration)
            .await?;
    
        while let Ok(reply) = replies.recv_async().await {
            match reply.result() {
                Ok(sample) => {
                    let payload = sample.payload().to_bytes();
    
                    let (mls_message, _remaining): (MlsMessageIn, &[u8]) =
                        MlsMessageIn::tls_deserialize_bytes(&payload)
                            .map_err(Error::TlsDeserialization)?;
    
                    let welcome = match mls_message.extract() {
                        MlsMessageBodyIn::Welcome(welcome) => welcome,
                        _ => {
                            return Err(Error::UnexpectedMessageType(
                                "Expected Welcome".to_string(),
                            ));
                        }
                    };
    
                    return Ok(WelcomeQueryResult::Welcome(welcome));
                }
                Err(err) => {
                    return Err(Error::UnexpectedMessageType(format!(
                        "Join query failed: {}",
                        err
                    )));
                }
            }
        }
    
        Ok(WelcomeQueryResult::NoGroup)
    }      

    /// Joins a group from a welcome message.
    ///
    /// Creates a staged welcome from the welcome message, then
    /// constructs the MLS group and stores it.
    ///
    /// # Arguments
    ///
    /// * `key_expr` - The key expression identifying the group
    /// * `welcome` - The welcome message from the group manager
    ///
    /// # Returns
    ///
    /// The joined `ZenohMlsGroup`.
    ///
    /// # Errors
    ///
    /// Returns an error if:
    /// - Staged welcome creation fails
    /// - Group construction fails
    async fn join_group(&self, key_expr: &OwnedKeyExpr, welcome: Welcome) -> Result<ZenohMlsGroup> {
        let staged_welcome = StagedWelcome::new_from_welcome(
            self.provider.as_ref(),
            &MlsGroupJoinConfig::default(),
            welcome,
            None,
        )?;

        let mls_group = staged_welcome
            .into_group(self.provider.as_ref())
            .map_err(Error::GroupFromStagedWelcome)?;

        let group = ZenohMlsGroup::new(key_expr.clone(), mls_group)?;
        self.groups
            .write()
            .await
            .insert(key_expr.to_owned(), group.clone());
        Ok(group)
    }

    // TODO: I'm not sure if we will really need this.
    #[allow(dead_code)]
    async fn check_group_existence_in_queryable(&self, key_expr: &KeyExpr<'_>) -> Result<bool> {
        let group_id = compute_group_id(key_expr);
        let replies = self.inner.get(format!("mls/groups/{}", group_id)).await?;

        while let Ok(reply) = replies.recv_async().await {
            if reply.result().is_ok() {
                return Ok(true);
            }
        }

        Ok(false)
    }

    // TODO: I'm not sure if we will really need this.
    #[allow(dead_code)]
    async fn publish_group_existence(&self, key_expr: &OwnedKeyExpr) -> Result<()> {
        let group_id = compute_group_id(key_expr);
        self.inner
            .put(format!("mls/groups/{}", group_id), &[])
            .await?;
        Ok(())
    }
}
