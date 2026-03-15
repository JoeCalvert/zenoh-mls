use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
};

use crate::{
    DEFAULT_CIPHERSUITE,
    error::{MlsError, Result},
};
use openmls::{group::MlsGroup, prelude::SenderRatchetConfiguration};
use openmls_rust_crypto::OpenMlsRustCrypto;
use openmls_traits::OpenMlsProvider;
use openmls_traits::random::OpenMlsRand;
use zenoh::{
    Config, Session,
    key_expr::{KeyExpr, OwnedKeyExpr},
};

use crate::identity::MlsIdentity;

pub struct MlsSession {
    inner: Session,
    provider: Arc<OpenMlsRustCrypto>,
    identity: Arc<MlsIdentity>,
    groups: Arc<Mutex<HashMap<OwnedKeyExpr, Arc<Mutex<MlsGroup>>>>>,
}

impl MlsSession {
    pub async fn open(config: Config) -> Result<Self> {
        let inner = zenoh::open(config)
            .await
            .map_err(|e| MlsError::ZenohSessionFailed(e.into()))?;

        let provider = Arc::new(OpenMlsRustCrypto::default());
        let identity_bytes = provider
            .rand()
            .random_vec(32)
            .map_err(|e| MlsError::RandomGenerationFailed(Box::new(e)))?;

        let identity = Arc::new(MlsIdentity::new(provider.as_ref(), &identity_bytes)?);

        Ok(Self {
            inner,
            provider,
            identity,
            groups: Arc::new(Mutex::new(HashMap::new())),
        })
    }

    async fn get_group(&self, key_expr: &KeyExpr<'_>) -> Result<Arc<Mutex<MlsGroup>>> {
        {
            let groups = self.groups.lock().unwrap();
            if let Some(group) = groups.get(key_expr.as_keyexpr()) {
                return Ok(group.clone());
            }
        }

        let group = Arc::new(Mutex::new(self.create_group(key_expr).await?));
        self.groups
            .lock()
            .unwrap()
            .insert(key_expr.to_owned().into(), group.clone());

        Ok(group)
    }

    async fn create_group(&self, key_expr: &KeyExpr<'_>) -> Result<MlsGroup> {
        let group = MlsGroup::builder()
            .padding_size(100)
            .sender_ratchet_configuration(SenderRatchetConfiguration::new(10, 200))
            .ciphersuite(DEFAULT_CIPHERSUITE)
            .use_ratchet_tree_extension(true)
            .build(
                self.provider.as_ref(),
                self.identity.signature_keys(),
                self.identity.credential_with_key().clone(),
            )
            .expect("Unexpected error");

        Ok(group)
    }
}
