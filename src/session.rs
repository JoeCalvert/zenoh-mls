use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
};

use crate::{
    config::MlsConfig,
    error::{Result, ZenohMlsError},
    group::{ZenohMlsGroup, compute_group_id},
    identity::MlsIdentity,
};
use openmls::{
    group::{MlsGroupJoinConfig, StagedWelcome},
    prelude::{DeserializeBytes, MlsMessageBodyIn, MlsMessageIn, Welcome, tls_codec::Serialize},
};
use openmls_rust_crypto::OpenMlsRustCrypto;
use zenoh::{
    Session,
    bytes::{Encoding, ZBytes},
    key_expr::{KeyExpr, OwnedKeyExpr},
    pubsub::Publisher,
};

#[derive(Clone)]
pub struct MlsSession {
    pub inner: Arc<Session>,
    pub provider: Arc<OpenMlsRustCrypto>,
    pub identity: Arc<MlsIdentity>,
    pub groups: Arc<Mutex<HashMap<OwnedKeyExpr, ZenohMlsGroup>>>,
}

impl MlsSession {
    pub async fn open(config: MlsConfig) -> Result<Self> {
        let session = zenoh::open(config.zenoh_config)
            .await
            .map_err(|e| ZenohMlsError::ZenohSessionFailed(e.into()))?;
        let provider = Arc::new(OpenMlsRustCrypto::default());
        let identity = Arc::new(MlsIdentity::new(provider.as_ref(), &config.mls_identity)?);

        let session = Self {
            inner: Arc::new(session),
            provider,
            identity,
            groups: Arc::new(Mutex::new(HashMap::new())),
        };

        /*
         * TODO: Remove comment when implemented spawn_group_manager
         * if config.group_manager {
         * session.spawn_group_manager().await?;
         * }
         */

        Ok(session)
    }

    async fn declare_publisher<'a>(&'a self, key_expr: &'a KeyExpr<'_>) -> Result<Publisher<'a>> {
        self.join_or_create_group(key_expr).await?;

        let publisher = self
            .inner
            .declare_publisher(key_expr)
            .await
            .map_err(|e| ZenohMlsError::ZenohError(e.into()))?;

        Ok(publisher)
    }

    async fn put(&self, key_expr: KeyExpr<'_>, payload: impl Into<ZBytes>) -> Result<()> {
        let group = self
            .get_group(&key_expr)
            .ok_or(ZenohMlsError::GroupNotFound(format!(
                "Group {} not found.",
                key_expr
            )))?;

        let encrypted_payload = group
            .inner
            .lock()
            .unwrap()
            .create_message(
                self.provider.as_ref(),
                &self.identity.signature_keys,
                payload.into().to_bytes().as_ref(),
            )
            .map_err(|e| ZenohMlsError::OpenMlsCreateMessageError(e.into()))?;

        let encrypted_payload_bytes = encrypted_payload
            .tls_serialize_detached()
            .map_err(|e| ZenohMlsError::SerializationError(e.into()))?;

        self.inner
            .put(&key_expr, encrypted_payload_bytes)
            .encoding(Encoding::APPLICATION_OCTET_STREAM)
            .await
            .map_err(|e| ZenohMlsError::ZenohError(e.into()))?;

        Ok(())
    }

    async fn join_or_create_group(&self, key_expr: &KeyExpr<'_>) -> Result<ZenohMlsGroup> {
        if let Some(group) = self.get_group(key_expr) {
            return Ok(group);
        }

        if self.group_exists(key_expr).await? {
            self.join_group(key_expr).await
        } else {
            let mls_group = ZenohMlsGroup::create_mls_group(&self.provider, &self.identity)?;
            let group = ZenohMlsGroup::new(key_expr.to_owned().into(), mls_group)?;
            self.groups
                .lock()
                .unwrap()
                .insert(key_expr.to_owned().into(), group.clone());

            Ok(group)
        }
    }

    pub fn get_group(&self, key_expr: &KeyExpr<'_>) -> Option<ZenohMlsGroup> {
        let groups = self.groups.lock().unwrap_or_else(|e| e.into_inner());
        groups.get(key_expr.as_keyexpr()).cloned()
    }

    async fn group_exists(&self, key_expr: &KeyExpr<'_>) -> Result<bool> {
        let replies = self
            .inner
            .get(format!("mls/groups/{}", compute_group_id(key_expr)))
            .await
            .map_err(|e| ZenohMlsError::ZenohError(e.into()))?;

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
        .map_err(|e| ZenohMlsError::MlsGroupJoinFailed(Box::new(e)))?;

        let mls_group = staged_welcome
            .into_group(self.provider.as_ref())
            .map_err(|e| ZenohMlsError::MlsGroupJoinFailed(Box::new(e)))?;

        let group = ZenohMlsGroup::new(key_expr.to_owned().into(), mls_group)?;
        self.groups
            .lock()
            .unwrap()
            .insert(key_expr.to_owned().into(), group.clone());
        Ok(group)
    }

    async fn put_key_package(&self, key_expr: &KeyExpr<'_>) -> Result<()> {
        let key_package_bytes = self
            .identity
            .key_package
            .key_package()
            .tls_serialize_detached()
            .map_err(|e| ZenohMlsError::SerializationError(e.into()))?;

        self.inner
            .put(format!("{0}/mls/kp", key_expr.as_str()), key_package_bytes)
            .encoding(Encoding::APPLICATION_OCTET_STREAM)
            .await
            .map_err(|e| ZenohMlsError::ZenohError(e.into()))?;

        Ok(())
    }

    async fn wait_for_welcome(&self, key_expr: &KeyExpr<'_>) -> Result<Welcome> {
        let sub = self
            .inner
            .declare_subscriber(format!("{0}/mls/welcome", key_expr.as_str()))
            .await
            .map_err(|e| ZenohMlsError::ZenohError(e.into()))?;

        let welcome_sample = sub
            .recv_async()
            .await
            .map_err(|e| ZenohMlsError::ZenohError(e.into()))?;
        let welcome_bytes = welcome_sample.payload().to_bytes();

        let (mls_message, _remaining): (MlsMessageIn, &[u8]) =
            MlsMessageIn::tls_deserialize_bytes(&welcome_bytes)
                .map_err(|e| ZenohMlsError::SerializationError(e.into()))?;

        let welcome = match mls_message.extract() {
            MlsMessageBodyIn::Welcome(welcome) => welcome,
            other => {
                return Err(ZenohMlsError::UnexpectedMlsMessageType(format!(
                    "Expected Welcome, got {:?}",
                    std::any::type_name_of_val(&other)
                )));
            }
        };

        self.inner
            .undeclare(sub)
            .await
            .map_err(|e| ZenohMlsError::ZenohError(e.into()))?;

        Ok(welcome)
    }
}
