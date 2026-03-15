use std::{
    collections::HashMap,
    sync::{Arc, Mutex, RwLock},
};

use crate::error::{MlsError, Result};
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
    groups: Arc<Mutex<HashMap<OwnedKeyExpr, MlsGroup>>>,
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
}
