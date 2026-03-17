use crate::error::{Result, ZenohMlsError};
use crate::identity::MlsIdentity;
use openmls::prelude::tls_codec::Serialize;
use openmls::prelude::{
    DeserializeBytes, KeyPackage, KeyPackageIn, MlsMessageOut, ProtocolVersion,
};
use openmls_rust_crypto::OpenMlsRustCrypto;
use openmls_traits::OpenMlsProvider;
use tokio::task::JoinHandle;
use zenoh::Session;
use zenoh::bytes::Encoding;
use zenoh::key_expr::{KeyExpr, OwnedKeyExpr};
use zenoh::sample::Sample;

use crate::group::ZenohMlsGroup;
use crate::session::MlsSession;

pub struct GroupManager {
    pub task_handles: Vec<JoinHandle<()>>,
}

// GroupManager acts as a Distribution Service, and
// monitors group events (joins, leaves, or updates)
// and reacts accordingly
impl GroupManager {
    pub async fn spawn(session: MlsSession, key_expr: OwnedKeyExpr) -> Result<Self> {
        let group =
            session
                .get_group(&KeyExpr::from(&key_expr))
                .ok_or(ZenohMlsError::GroupNotFound(format!(
                    "Group {} not found.",
                    key_expr
                )))?;

        let mut task_handles = Vec::new();

        // handles.push(Self::spawn_join_handler)
        // handles.push(Self::spawn_leave_handler)

        Ok(Self { task_handles })
    }

    async fn spawn_join_handler(
        session: &MlsSession,
        group: &ZenohMlsGroup,
        key_expr: OwnedKeyExpr,
    ) -> Result<JoinHandle<()>> {
        let sub = session
            .inner
            .declare_subscriber(format!("{}/mls/kp", key_expr))
            .await
            .map_err(|e| ZenohMlsError::ZenohError(e.into()))?;

        let session = session.clone();
        let group = group.clone();

        Ok(tokio::spawn(async move {
            while let Ok(sample) = sub.recv_async().await {
                if let Err(e) = Self::process_key_package(&session, &group, &key_expr, sample).await
                {
                    eprintln!("Join handler error: {e}");
                }
            }
        }))
    }

    async fn process_key_package(
        session: &MlsSession,
        group: &ZenohMlsGroup,
        key_expr: &OwnedKeyExpr,
        sample: Sample,
    ) -> Result<()> {
        let keypackage = Self::deserialize_key_package(&session.provider, sample)?;
        let (commit, welcome) =
            Self::add_to_local_group(&session.provider, &session.identity, group, keypackage)?;
        Self::put_commit(&session.inner, key_expr, commit).await?;
        Self::put_welcome(&session.inner, key_expr, welcome).await?;
        Ok(())
    }

    fn deserialize_key_package(provider: &OpenMlsRustCrypto, sample: Sample) -> Result<KeyPackage> {
        let keypackage_in = KeyPackageIn::tls_deserialize_exact_bytes(&sample.payload().to_bytes())
            .map_err(|e| ZenohMlsError::SerializationError(e.into()))?;
        keypackage_in
            .validate(provider.crypto(), ProtocolVersion::Mls10)
            .map_err(|e| ZenohMlsError::SerializationError(e.into()))
    }

    fn add_to_local_group(
        provider: &OpenMlsRustCrypto,
        identity: &MlsIdentity,
        group: &ZenohMlsGroup,
        key_package: KeyPackage,
    ) -> Result<(MlsMessageOut, MlsMessageOut)> {
        let mut mls_group = group.inner().lock().unwrap_or_else(|e| e.into_inner());
        let (commit, welcome, _) = mls_group
            .add_members(provider, identity.signature_keys(), &[key_package])
            .map_err(|e| ZenohMlsError::MlsGroupJoinFailed(Box::new(e)))?;
        mls_group
            .merge_pending_commit(provider)
            .map_err(|e| ZenohMlsError::MlsGroupJoinFailed(Box::new(e)))?;
        Ok((commit, welcome))
    }

    async fn put_commit(
        session: &Session,
        key_expr: &OwnedKeyExpr,
        commit: MlsMessageOut,
    ) -> Result<()> {
        let commit_bytes = commit
            .tls_serialize_detached()
            .map_err(|e| ZenohMlsError::SerializationError(e.into()))?;
        session
            .put(format!("{}/mls/commits", key_expr), commit_bytes)
            .encoding(Encoding::APPLICATION_OCTET_STREAM)
            .await
            .map_err(|e| ZenohMlsError::ZenohError(e.into()))
    }

    async fn put_welcome(
        session: &Session,
        key_expr: &OwnedKeyExpr,
        welcome: MlsMessageOut,
    ) -> Result<()> {
        let welcome_bytes = welcome
            .tls_serialize_detached()
            .map_err(|e| ZenohMlsError::SerializationError(e.into()))?;
        session
            .put(format!("{}/mls/welcome", key_expr), welcome_bytes)
            .encoding(Encoding::APPLICATION_OCTET_STREAM)
            .await
            .map_err(|e| ZenohMlsError::ZenohError(e.into()))
    }
}
