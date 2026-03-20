use std::{collections::HashMap, sync::Arc, time::Duration};

use crate::error::{Error, Result};
use crate::group_coordinator::GroupCoordinator;
use crate::group_worker::GroupWorker;
use crate::{
    config::MlsConfig,
    group::{ZenohMlsGroup, compute_group_id},
    identity::MlsIdentity,
    publisher::MlsPublisher,
    subscriber::MlsSubscriber,
};
use openmls::{
    group::{MlsGroupJoinConfig, StagedWelcome},
    prelude::{DeserializeBytes, MlsMessageBodyIn, MlsMessageIn, Welcome, tls_codec::Serialize},
};
use openmls_rust_crypto::OpenMlsRustCrypto;
use tokio::sync::RwLock;
use tokio::time::timeout;
use zenoh::{
    Session,
    bytes::{Encoding, ZBytes},
    key_expr::{KeyExpr, OwnedKeyExpr},
};

#[derive(Clone)]
pub struct MlsSession {
    inner: Arc<Session>,
    provider: Arc<OpenMlsRustCrypto>,
    identity: Arc<MlsIdentity>,
    groups: Arc<RwLock<HashMap<OwnedKeyExpr, ZenohMlsGroup>>>,
    coordinators: Arc<RwLock<HashMap<OwnedKeyExpr, GroupCoordinator>>>,
    workers: Arc<RwLock<HashMap<OwnedKeyExpr, GroupWorker>>>,
}

impl MlsSession {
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

    pub fn inner(&self) -> &Session {
        &self.inner
    }

    pub fn provider(&self) -> &OpenMlsRustCrypto {
        &self.provider
    }

    pub fn identity(&self) -> &MlsIdentity {
        &self.identity
    }

    pub fn groups(&self) -> &Arc<RwLock<HashMap<OwnedKeyExpr, ZenohMlsGroup>>> {
        &self.groups
    }

    pub async fn get_group(&self, key_expr: &OwnedKeyExpr) -> Option<ZenohMlsGroup> {
        let groups = self.groups.read().await;
        groups.get(key_expr).cloned()
    }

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

    async fn join_or_create_group(&self, key_expr: &OwnedKeyExpr) -> Result<ZenohMlsGroup> {
        if let Some(group) = self.get_group(key_expr).await {
            return Ok(group);
        }

        match self
            .request_welcome(key_expr, Duration::from_secs(1))
            .await?
        {
            Some(welcome) => self.join_group(key_expr, welcome).await,
            None => {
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

    async fn request_welcome(
        &self,
        key_expr: &OwnedKeyExpr,
        timeout_duration: Duration,
    ) -> Result<Option<Welcome>> {
        // Start waiting for welcome in background BEFORE sending key package
        // to avoid race condition where welcome arrives before we subscribe
        let welcome_task = tokio::spawn({
            let session = self.clone();
            let key_expr = key_expr.clone();
            async move { session.wait_for_welcome(&key_expr, timeout_duration).await }
        });

        // Send key package so coordinator can add us
        self.put_key_package(key_expr).await?;

        // Wait for welcome message from background task
        match welcome_task
            .await
            .map_err(|e| Error::UnexpectedMessageType(format!("Join task failed: {}", e)))?
        {
            Ok(welcome) => Ok(Some(welcome)),
            Err(_) => Ok(None),
        }
    }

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

    async fn put_key_package(&self, key_expr: &OwnedKeyExpr) -> Result<()> {
        let key_package_bytes = self
            .identity
            .key_package
            .key_package()
            .tls_serialize_detached()
            .map_err(|e| Error::TlsSerialization(e))?;

        self.inner
            .put(format!("{0}/mls/kp", key_expr.as_str()), key_package_bytes)
            .encoding(Encoding::APPLICATION_OCTET_STREAM)
            .await?;

        Ok(())
    }

    async fn wait_for_welcome(
        &self,
        key_expr: &OwnedKeyExpr,
        timeout_duration: Duration,
    ) -> Result<Welcome> {
        let sub = self
            .inner
            .declare_subscriber(format!("{0}/mls/welcome", key_expr.as_str()))
            .await?;

        let welcome_sample = match timeout(timeout_duration, sub.recv_async()).await {
            Ok(result) => result?,
            Err(_) => {
                self.inner.undeclare(sub).await?;
                return Err(Error::Timeout(
                    "Waiting for Welcome message timed out".into(),
                ));
            }
        };

        let welcome_bytes = welcome_sample.payload().to_bytes();

        let (mls_message, _remaining): (MlsMessageIn, &[u8]) =
            MlsMessageIn::tls_deserialize_bytes(&welcome_bytes)
                .map_err(|e| Error::TlsDeserialization(e))?;

        let welcome = match mls_message.extract() {
            MlsMessageBodyIn::Welcome(welcome) => welcome,
            other => {
                return Err(Error::UnexpectedMessageType(format!(
                    "Expected Welcome, got {:?}",
                    std::any::type_name_of_val(&other)
                )));
            }
        };

        self.inner.undeclare(sub).await?;

        Ok(welcome)
    }

    // Not sure if this method will be needed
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

    // Same, I'm not sure if this will be needed
    async fn publish_group_existence(&self, key_expr: &OwnedKeyExpr) -> Result<()> {
        let group_id = compute_group_id(key_expr);
        self.inner
            .put(format!("mls/groups/{}", group_id), &[])
            .await?;
        Ok(())
    }
}
