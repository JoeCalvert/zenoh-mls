use std::{collections::HashMap, sync::Arc};

use crate::{
    MlsError, ZenohError,
    config::MlsConfig,
    error::Result,
    group::{ZenohMlsGroup, compute_group_id},
    identity::MlsIdentity,
    subscriber::MlsSubscriber,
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
    pubsub::Publisher,
};

#[derive(Clone)]
pub struct MlsSession {
    inner: Arc<Session>,
    provider: Arc<OpenMlsRustCrypto>,
    identity: Arc<MlsIdentity>,
    groups: Arc<RwLock<HashMap<OwnedKeyExpr, ZenohMlsGroup>>>,
}

impl MlsSession {
    pub async fn open(config: MlsConfig) -> Result<Self> {
        let session = zenoh::open(config.zenoh_config)
            .await
            .map_err(|e| ZenohError::OpenSessionError(e.into()))?;
        let provider = Arc::new(OpenMlsRustCrypto::default());
        let identity = Arc::new(MlsIdentity::new(provider.as_ref(), &config.mls_identity)?);

        let session = Self {
            inner: Arc::new(session),
            provider,
            identity,
            groups: Arc::new(RwLock::new(HashMap::new())),
        };

        /*
         * TODO: Remove comment when implemented spawn_group_manager
         * if config.group_manager {
         * session.spawn_group_manager().await?;
         * }
         */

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

    pub async fn get_group(&self, key_expr: &KeyExpr<'_>) -> Option<ZenohMlsGroup> {
        let groups = self.groups.read().await;
        groups.get(key_expr.as_keyexpr()).cloned()
    }

    pub async fn declare_publisher<'a>(
        &'a self,
        key_expr: &'a KeyExpr<'_>,
    ) -> Result<Publisher<'a>> {
        self.join_or_create_group(key_expr).await?;

        let publisher = self
            .inner
            .declare_publisher(key_expr)
            .await
            .map_err(|e| ZenohError::DeclarePubError(e.into()))?;

        Ok(publisher)
    }

    pub async fn declare_subscriber(&self, key_expr: &KeyExpr<'_>) -> Result<MlsSubscriber> {
        let group = self.join_or_create_group(key_expr).await?;

        let subscriber = self
            .inner
            .declare_subscriber(key_expr)
            .await
            .map_err(|e| ZenohError::DeclarePubError(e.into()))?;

        Ok(MlsSubscriber::new(subscriber, group, self.provider.clone()))
    }

    pub async fn put(&self, key_expr: KeyExpr<'_>, payload: impl Into<ZBytes>) -> Result<()> {
        let group = self
            .get_group(&key_expr)
            .await
            .ok_or(MlsError::GroupNotFound(format!(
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
            .map_err(|e| MlsError::TlsSerializationError(e.into()))?;

        self.inner
            .put(&key_expr, encrypted_payload_bytes)
            .encoding(Encoding::APPLICATION_OCTET_STREAM)
            .await
            .map_err(|e| ZenohError::PutError(e.into()))?;

        Ok(())
    }

    async fn join_or_create_group(&self, key_expr: &KeyExpr<'_>) -> Result<ZenohMlsGroup> {
        if let Some(group) = self.get_group(key_expr).await {
            return Ok(group);
        }

        if self.group_exists(key_expr).await? {
            self.join_group(key_expr).await
        } else {
            let mls_group = ZenohMlsGroup::create_mls_group(&self.provider, &self.identity)?;
            let group = ZenohMlsGroup::new(key_expr.to_owned().into(), mls_group)?;
            self.groups
                .write()
                .await
                .insert(key_expr.to_owned().into(), group.clone());

            Ok(group)
        }
    }

    async fn group_exists(&self, key_expr: &KeyExpr<'_>) -> Result<bool> {
        let replies = self
            .inner
            .get(format!("mls/groups/{}", compute_group_id(key_expr)))
            .await
            .map_err(|e| ZenohError::GetError(e.into()))?;

        while let Ok(reply) = replies.recv_async().await {
            if reply.result().is_ok() {
                return Ok(true);
            }
        }

        return Ok(false);
    }

    async fn join_group(&self, key_expr: &KeyExpr<'_>) -> Result<ZenohMlsGroup> {
        let welcome = self.wait_for_welcome(&key_expr).await?;

        self.put_key_package(&key_expr).await?;
        let staged_welcome = StagedWelcome::new_from_welcome(
            self.provider.as_ref(),
            &MlsGroupJoinConfig::default(),
            welcome,
            None,
        )
        .map_err(|e| MlsError::NewStagedWelcomeError(e))?;

        let mls_group = staged_welcome
            .into_group(self.provider.as_ref())
            .map_err(|e| MlsError::GroupFromStagedWelcomeError(e))?;

        let group = ZenohMlsGroup::new(key_expr.to_owned().into(), mls_group)?;
        self.groups
            .write()
            .await
            .insert(key_expr.to_owned().into(), group.clone());
        Ok(group)
    }

    async fn put_key_package(&self, key_expr: &KeyExpr<'_>) -> Result<()> {
        let key_package_bytes = self
            .identity
            .key_package
            .key_package()
            .tls_serialize_detached()
            .map_err(|e| MlsError::TlsSerializationError(e.into()))?;

        self.inner
            .put(format!("{0}/mls/kp", key_expr.as_str()), key_package_bytes)
            .encoding(Encoding::APPLICATION_OCTET_STREAM)
            .await
            .map_err(|e| ZenohError::PutError(e.into()))?;

        Ok(())
    }

    async fn wait_for_welcome(&self, key_expr: &KeyExpr<'_>) -> Result<Welcome> {
        let sub = self
            .inner
            .declare_subscriber(format!("{0}/mls/welcome", key_expr.as_str()))
            .await
            .map_err(|e| ZenohError::DeclareSubError(e.into()))?;

        let welcome_sample = sub
            .recv_async()
            .await
            .map_err(|e| ZenohError::RecvAsyncError(e.into()))?;
        let welcome_bytes = welcome_sample.payload().to_bytes();

        let (mls_message, _remaining): (MlsMessageIn, &[u8]) =
            MlsMessageIn::tls_deserialize_bytes(&welcome_bytes)
                .map_err(|e| MlsError::TlsDeserializationError(e.into()))?;

        let welcome = match mls_message.extract() {
            MlsMessageBodyIn::Welcome(welcome) => welcome,
            other => {
                return Err(MlsError::UnexpectedMessageType(format!(
                    "Expected Welcome, got {:?}",
                    std::any::type_name_of_val(&other)
                ))
                .into());
            }
        };

        self.inner
            .undeclare(sub)
            .await
            .map_err(|e| ZenohError::UndeclareError(e.into()))?;

        Ok(welcome)
    }
}
