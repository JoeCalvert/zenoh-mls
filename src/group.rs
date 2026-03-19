use std::sync::Arc;

use crate::ZenohMlsError;
use crate::error::Result;
use crate::{DEFAULT_CIPHERSUITE, identity::MlsIdentity};
use openmls::group::StagedCommit;
use openmls::prelude::group_info::GroupInfo;
use openmls::prelude::tls_codec::Deserialize;
use openmls::prelude::{
    KeyPackage, LeafNodeIndex, MlsMessageBodyIn, MlsMessageIn, MlsMessageOut, ProcessedMessage,
    ProtocolMessage,
};
use openmls::{group::MlsGroup, prelude::SenderRatchetConfiguration};
use openmls_basic_credential::SignatureKeyPair;
use openmls_rust_crypto::OpenMlsRustCrypto;
use sha2::{Digest, Sha256};
use tokio::sync::RwLock;
use zenoh::key_expr::OwnedKeyExpr;
use zenoh::key_expr::keyexpr;

#[derive(Clone)]
pub struct ZenohMlsGroup {
    inner: Arc<RwLock<MlsGroup>>,
    key_expr: OwnedKeyExpr,
}

impl ZenohMlsGroup {
    pub fn new(key_expr: OwnedKeyExpr, group: MlsGroup) -> Result<Self> {
        Ok(Self {
            inner: Arc::new(RwLock::new(group)),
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
                &identity.signature_keys,
                identity.credential_with_key().clone(),
            )
            .map_err(|e| ZenohMlsError::MlsGroupCreationFailed(Box::new(e)))?;

        Ok(group)
    }

    pub async fn create_message(
        &self,
        provider: &OpenMlsRustCrypto,
        signer: &SignatureKeyPair,
        message: &[u8],
    ) -> Result<MlsMessageOut> {
        let mut group = self.inner.write().await;
        group
            .create_message(provider, signer, message)
            .map_err(|e| ZenohMlsError::MlsCreateMessageError(e))
    }

    pub async fn process_message(
        &self,
        provider: &OpenMlsRustCrypto,
        message: &[u8],
    ) -> Result<ProcessedMessage> {
        let mls_message = MlsMessageIn::tls_deserialize_exact(message)
            .map_err(|e| ZenohMlsError::SerializationError(Box::new(e)))?;

        let protocol_message = match mls_message.extract() {
            MlsMessageBodyIn::PrivateMessage(m) => ProtocolMessage::from(m),
            MlsMessageBodyIn::PublicMessage(m) => ProtocolMessage::from(m),
            _ => {
                return Err(ZenohMlsError::UnexpectedMlsMessageType(
                    "Expected application message".to_string(),
                ));
            }
        };

        let mut group = self.inner.write().await;
        group
            .process_message(provider, protocol_message)
            .map_err(|e| ZenohMlsError::MlsProcessMessageError(e))
    }

    pub async fn add_members(
        &self,
        provider: &OpenMlsRustCrypto,
        signer: &SignatureKeyPair,
        key_package: &[KeyPackage],
    ) -> Result<(MlsMessageOut, MlsMessageOut, Option<GroupInfo>)> {
        let mut group = self.inner.write().await;
        let (commit, welcome, group_info) = group
            .add_members(provider, signer, key_package)
            .map_err(|e| ZenohMlsError::MlsGroupJoinFailed(Box::new(e)))?;

        Ok((commit, welcome, group_info))
    }

    pub async fn merge_pending_commit(&self, provider: &OpenMlsRustCrypto) -> Result<()> {
        let mut group = self.inner.write().await;
        group
            .merge_pending_commit(provider)
            .map_err(|e| ZenohMlsError::MlsGroupJoinFailed(Box::new(e)))
    }

    pub async fn merge_staged_commit(
        &self,
        provider: &OpenMlsRustCrypto,
        commit: StagedCommit,
    ) -> Result<()> {
        let mut group = self.inner.write().await;
        group
            .merge_staged_commit(provider, commit)
            .map_err(|e| ZenohMlsError::MlsGroupJoinFailed(Box::new(e)))
    }

    pub fn key_expr(&self) -> &keyexpr {
        &self.key_expr
    }

    pub async fn own_leaf_index(&self) -> LeafNodeIndex {
        let group = self.inner.read().await;
        group.own_leaf_index()
    }

    pub fn group_id(&self) -> String {
        compute_group_id(self.key_expr.as_str())
    }
}

pub fn compute_group_id(key_expr: impl AsRef<str>) -> String {
    hex::encode(&Sha256::digest(key_expr.as_ref().as_bytes())[..16])
}
