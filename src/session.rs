use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
};

use crate::{
    error::{MlsError, Result},
    group::ZenohMlsGroup,
};
use openmls::group::MlsGroup;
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
    groups: Arc<Mutex<HashMap<OwnedKeyExpr, ZenohMlsGroup>>>,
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

    async fn join_group(&self, key_expr: &KeyExpr<'_>) -> Result<ZenohMlsGroup> {
        // If group already exists, join the group
        {
            let groups = self.groups.lock().unwrap();
            if let Some(group) = groups.get(key_expr.as_keyexpr()) {
                return Ok(group.clone());
            }
        }

        // If group doesn't exist, create it
        let group = ZenohMlsGroup::new(key_expr.to_owned().into(), &self.provider, &self.identity)?;
        self.groups
            .lock()
            .unwrap()
            .insert(key_expr.to_owned().into(), group.clone());

        Ok(group)
    }
}
