use crate::error::{Error, Result};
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

pub struct GroupCoordinator {
    pub task_handles: Vec<JoinHandle<()>>,
}

// GroupCoordinator acts as a Distribution Service, and
// monitors group events (joins, leaves, or updates)
// and reacts accordingly
impl GroupCoordinator {
    pub async fn spawn(session: MlsSession, key_expr: &KeyExpr<'_>) -> Result<Self> {
        let group = session
            .get_group(key_expr)
            .await
            .ok_or(Error::GroupNotFound(format!(
                "Group {} not found.",
                key_expr
            )))?;

        let mut task_handles = Vec::new();

        task_handles.push(Self::spawn_join_handler(&session, &group, &key_expr.to_owned()).await?);
        // TODO: handles.push(Self::spawn_leave_handler)

        Ok(Self { task_handles })
    }

    async fn spawn_join_handler(
        session: &MlsSession,
        group: &ZenohMlsGroup,
        key_expr: &KeyExpr<'_>,
    ) -> Result<JoinHandle<()>> {
        let key_expr: OwnedKeyExpr = key_expr.to_owned().into();
        let sub = session
            .inner()
            .declare_subscriber(format!("{}/mls/kp", &key_expr))
            .await?;

        let session = session.clone();
        let group = group.clone();

        Ok(tokio::spawn(async move {
            while let Ok(sample) = sub.recv_async().await {
                let _ = Self::process_key_package(&session, &group, &key_expr, sample).await;
            }
        }))
    }

    async fn process_key_package(
        session: &MlsSession,
        group: &ZenohMlsGroup,
        key_expr: &OwnedKeyExpr,
        sample: Sample,
    ) -> Result<()> {
        let key_expr = key_expr.to_owned();
        let keypackage = Self::deserialize_key_package(session.provider(), sample)?;
        let (commit, welcome) =
            Self::add_to_local_group(session.provider(), session.identity(), group, keypackage)
                .await?;
        Self::put_commit(session.inner(), &key_expr, commit).await?;
        Self::put_welcome(session.inner(), &key_expr, welcome).await?;
        Ok(())
    }

    fn deserialize_key_package(provider: &OpenMlsRustCrypto, sample: Sample) -> Result<KeyPackage> {
        let keypackage_in = KeyPackageIn::tls_deserialize_exact_bytes(&sample.payload().to_bytes())
            .map_err(|e| Error::TlsDeserialization(e))?;
        Ok(keypackage_in.validate(provider.crypto(), ProtocolVersion::Mls10)?)
    }

    async fn add_to_local_group(
        provider: &OpenMlsRustCrypto,
        identity: &MlsIdentity,
        group: &ZenohMlsGroup,
        key_package: KeyPackage,
    ) -> Result<(MlsMessageOut, MlsMessageOut)> {
        let (commit, welcome, _group_info) = group
            .add_members(provider, &identity.signature_keys, &[key_package])
            .await?;

        group.merge_pending_commit(provider).await?;
        Ok((commit, welcome))
    }

    async fn put_commit(
        session: &Session,
        key_expr: &OwnedKeyExpr,
        commit: MlsMessageOut,
    ) -> Result<()> {
        let commit_bytes = commit
            .tls_serialize_detached()
            .map_err(|e| Error::TlsSerialization(e))?;
        session
            .put(format!("{}/mls/commits", key_expr), commit_bytes)
            .encoding(Encoding::APPLICATION_OCTET_STREAM)
            .await?;
        Ok(())
    }

    async fn put_welcome(
        session: &Session,
        key_expr: &OwnedKeyExpr,
        welcome: MlsMessageOut,
    ) -> Result<()> {
        let welcome_bytes = welcome
            .tls_serialize_detached()
            .map_err(|e| Error::TlsSerialization(e))?;
        session
            .put(format!("{}/mls/welcome", key_expr), welcome_bytes)
            .encoding(Encoding::APPLICATION_OCTET_STREAM)
            .await?;
        Ok(())
    }
}
