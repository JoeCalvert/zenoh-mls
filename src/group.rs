use std::sync::{Arc, Mutex};

use openmls::{group::MlsGroup, prelude::SenderRatchetConfiguration};
use openmls_rust_crypto::OpenMlsRustCrypto;
use sha2::{Digest, Sha256};
use zenoh::key_expr::{KeyExpr, OwnedKeyExpr, keyexpr};

use crate::ZenohMlsError;
use crate::error::Result;
use crate::{DEFAULT_CIPHERSUITE, identity::MlsIdentity};

#[derive(Clone)]
pub struct ZenohMlsGroup {
    group: Arc<Mutex<MlsGroup>>,
    group_id: String,
    key_expr: OwnedKeyExpr,
}

impl ZenohMlsGroup {
    pub fn new(key_expr: OwnedKeyExpr, group: MlsGroup) -> Result<Self> {
        Ok(Self {
            group: Arc::new(Mutex::new(group)),
            group_id: compute_group_id(&key_expr),
            key_expr,
        })
    }

    pub fn create_mls_group(
        provider: &OpenMlsRustCrypto,
        identity: &MlsIdentity,
    ) -> Result<MlsGroup> {
        let group = MlsGroup::builder()
            .padding_size(100)
            .sender_ratchet_configuration(SenderRatchetConfiguration::new(10, 200))
            .ciphersuite(DEFAULT_CIPHERSUITE)
            .use_ratchet_tree_extension(true)
            .build(
                provider,
                identity.signature_keys(),
                identity.credential_with_key().clone(),
            )
            .map_err(|e| ZenohMlsError::MlsGroupCreationFailed(Box::new(e)))?;

        Ok(group)
    }

    pub fn group_id(&self) -> &str {
        &self.group_id
    }

    pub fn key_expr(&self) -> &OwnedKeyExpr {
        &self.key_expr
    }

    pub fn inner(&self) -> &Arc<Mutex<MlsGroup>> {
        &self.group
    }
}

pub fn compute_group_id(key_expr: impl AsRef<str>) -> String {
    hex::encode(&Sha256::digest(key_expr.as_ref().as_bytes())[..16])
}
