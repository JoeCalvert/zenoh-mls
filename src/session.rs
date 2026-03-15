use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
};

use crate::{
    error::{Result, ZenohMlsError},
    group::{ZenohMlsGroup, compute_group_id},
    identity::MlsIdentity,
};
use openmls::{
    group::{MlsGroup, MlsGroupJoinConfig, StagedWelcome},
    prelude::{DeserializeBytes, MlsMessageBodyIn, MlsMessageIn, Welcome, tls_codec::Serialize},
};
use openmls_rust_crypto::OpenMlsRustCrypto;
use openmls_traits::OpenMlsProvider;
use openmls_traits::random::OpenMlsRand;
use zenoh::{
    Config, Session,
    bytes::Encoding,
    key_expr::{KeyExpr, OwnedKeyExpr},
};

pub struct MlsSession {
    inner: Session,
    provider: Arc<OpenMlsRustCrypto>,
    identity: Arc<MlsIdentity>,
    groups: Arc<Mutex<HashMap<OwnedKeyExpr, ZenohMlsGroup>>>,
}

impl MlsSession {
    pub async fn open(config: Config, identity: &[u8]) -> Result<Self> {
        let inner = zenoh::open(config)
            .await
            .map_err(|e| ZenohMlsError::ZenohSessionFailed(e.into()))?;

        let provider = Arc::new(OpenMlsRustCrypto::default());

        let identity = Arc::new(MlsIdentity::new(provider.as_ref(), &identity)?);

        Ok(Self {
            inner,
            provider,
            identity,
            groups: Arc::new(Mutex::new(HashMap::new())),
        })
    }

    async fn join_or_create_group(&self, key_expr: &KeyExpr<'_>) -> Result<ZenohMlsGroup> {
        // If group already exists and member is already part of it,
        // just return the group
        {
            let groups = self.groups.lock().unwrap();
            let groups = match self.groups.lock() {
                Ok(guard) => guard,
                Err(poisoned) => poisoned.into_inner(),
            };

            if let Some(group) = groups.get(key_expr.as_keyexpr()) {
                return Ok(group.clone());
            }
        }

        // If group exists but member is not part of it,
        // join the group
        let replies = self
            .inner
            .get(format!("mls/groups/{}", compute_group_id(&key_expr)))
            .await
            .map_err(|e| ZenohMlsError::ZenohError(e.into()))?;

        while let Ok(reply) = replies.recv_async().await {
            if reply.result().is_ok() {
                // Publish own KeyPackage, wait for Welcome message
                // and join the group
                self.put_key_package(key_expr).await?;
                let welcome = self.wait_for_welcome(key_expr).await?;
                let mls_group = self.join_group_from_welcome(welcome).await?;

                let group = ZenohMlsGroup::new(key_expr.to_owned().into(), mls_group)?;
                self.groups
                    .lock()
                    .unwrap()
                    .insert(key_expr.to_owned().into(), group.clone());
                return Ok(group);
            }
        }

        // If group doesn't exist, create it
        let mls_group = ZenohMlsGroup::create_mls_group(&self.provider, &self.identity)?;
        let group = ZenohMlsGroup::new(key_expr.to_owned().into(), mls_group)?;
        self.groups
            .lock()
            .unwrap()
            .insert(key_expr.to_owned().into(), group.clone());

        Ok(group)
    }

    async fn join_group_from_welcome(&self, welcome: Welcome) -> Result<MlsGroup> {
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

        Ok(mls_group)
    }

    async fn put_key_package(&self, key_expr: &KeyExpr<'_>) -> Result<()> {
        let key_package_bytes = self
            .identity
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

        Ok(welcome)
    }
}
