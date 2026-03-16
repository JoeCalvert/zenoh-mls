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
    group::{MlsGroup, MlsGroupJoinConfig, StagedWelcome},
    prelude::{
        DeserializeBytes, KeyPackage, KeyPackageIn, MlsMessageBodyIn, MlsMessageIn, MlsMessageOut,
        ProcessedMessageContent, ProtocolMessage, ProtocolVersion, Sender, Welcome,
        tls_codec::{Deserialize, Serialize},
    },
};
use openmls_rust_crypto::OpenMlsRustCrypto;
use openmls_traits::OpenMlsProvider;
use zenoh::{
    Config, Session,
    bytes::Encoding,
    key_expr::{KeyExpr, OwnedKeyExpr},
    sample::Sample,
};

pub struct MlsSession {
    zenoh_session: Session,
    provider: Arc<OpenMlsRustCrypto>,
    identity: Arc<MlsIdentity>,
    groups: Arc<Mutex<HashMap<OwnedKeyExpr, ZenohMlsGroup>>>,
    task_handles: Mutex<Vec<tokio::task::JoinHandle<()>>>,
}

impl MlsSession {
    pub async fn open(config: MlsConfig) -> Result<Self> {
        let zenoh_session = zenoh::open(config.zenoh_config)
            .await
            .map_err(|e| ZenohMlsError::ZenohSessionFailed(e.into()))?;
        let provider = Arc::new(OpenMlsRustCrypto::default());
        let identity = Arc::new(MlsIdentity::new(provider.as_ref(), &config.mls_identity)?);

        let session = Self {
            zenoh_session,
            provider,
            identity,
            groups: Arc::new(Mutex::new(HashMap::new())),
            task_handles: Mutex::new(Vec::new()),
        };

        /*
         * TODO: Remove comment when implemented spawn_group_manager
         * if config.group_manager {
         * session.spawn_group_manager().await?;
         * }
         */

        Ok(session)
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

    fn get_group(&self, key_expr: &KeyExpr<'_>) -> Option<ZenohMlsGroup> {
        let groups = self.groups.lock().unwrap_or_else(|e| e.into_inner());
        groups.get(key_expr.as_keyexpr()).cloned()
    }

    async fn group_exists(&self, key_expr: &KeyExpr<'_>) -> Result<bool> {
        let replies = self
            .zenoh_session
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
            .key_package()
            .tls_serialize_detached()
            .map_err(|e| ZenohMlsError::SerializationError(e.into()))?;

        self.zenoh_session
            .put(format!("{0}/mls/kp", key_expr.as_str()), key_package_bytes)
            .encoding(Encoding::APPLICATION_OCTET_STREAM)
            .await
            .map_err(|e| ZenohMlsError::ZenohError(e.into()))?;

        Ok(())
    }

    async fn wait_for_welcome(&self, key_expr: &KeyExpr<'_>) -> Result<Welcome> {
        let sub = self
            .zenoh_session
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

        self.zenoh_session
            .undeclare(sub)
            .await
            .map_err(|e| ZenohMlsError::ZenohError(e.into()))?;

        Ok(welcome)
    }

    async fn add_to_group(&self, key_expr: OwnedKeyExpr) -> Result<()> {
        let group = self
            .groups
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&key_expr)
            .ok_or(ZenohMlsError::GroupNotFound(key_expr.to_string()))?
            .clone();

        let sub = self
            .zenoh_session
            .declare_subscriber(format!("{}/mls/kp", key_expr.as_str()))
            .await
            .map_err(|e| ZenohMlsError::ZenohError(e.into()))?;

        let session = self.zenoh_session.clone();
        let provider = self.provider.clone();
        let identity = self.identity.clone();

        let handle = tokio::spawn(async move {
            while let Ok(sample) = sub.recv_async().await {
                if let Err(e) = Self::process_key_package(
                    &session, &provider, &identity, &group, &key_expr, sample,
                )
                .await
                {
                    eprintln!("Failed to process key package: {e}");
                }
            }
        });

        self.task_handles.lock().unwrap().push(handle);
        Ok(())
    }

    async fn process_key_package(
        session: &Session,
        provider: &OpenMlsRustCrypto,
        identity: &MlsIdentity,
        group: &ZenohMlsGroup,
        key_expr: &OwnedKeyExpr,
        sample: Sample,
    ) -> Result<()> {
        let keypackage = Self::deserialize_key_package(provider, sample)?;
        let (commit, welcome) = Self::add_to_local_group(provider, identity, group, keypackage)?;
        Self::put_commit(session, key_expr, commit).await?;
        Self::put_welcome(session, key_expr, welcome).await?;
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

    async fn process_commits(&self, key_expr: OwnedKeyExpr) -> Result<()> {
        let group = self
            .groups
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&key_expr)
            .ok_or(ZenohMlsError::GroupNotFound(key_expr.to_string()))?
            .clone();

        let sub = self
            .zenoh_session
            .declare_subscriber(format!("{}/mls/commits", key_expr.as_str()))
            .await
            .map_err(|e| ZenohMlsError::ZenohError(e.into()))?;

        let provider = self.provider.clone();

        let handle = tokio::spawn(async move {
            while let Ok(sample) = sub.recv_async().await {
                if let Err(e) = Self::process_commit(&provider, &group, sample).await {
                    eprintln!("Failed to process commit: {e}");
                }
            }
        });

        self.task_handles.lock().unwrap().push(handle);
        Ok(())
    }

    fn process_commit(
        provider: &OpenMlsRustCrypto,
        group: &ZenohMlsGroup,
        sample: Sample,
    ) -> Result<()> {
        let mls_message = MlsMessageIn::tls_deserialize_exact(&sample.payload().to_bytes())
            .map_err(|e| ZenohMlsError::SerializationError(e.into()))?;

        let protocol_message = mls_message
            .try_into_protocol_message()
            .map_err(|e| ZenohMlsError::SerializationError(e.into()))?;

        let mut mls_group = group.inner().lock().unwrap_or_else(|e| e.into_inner());

        let own_leaf_index = mls_group.own_leaf_index();

        if let ProtocolMessage::PublicMessage(ref public_message) = protocol_message {
            if public_message.sender() == &Sender::Member(own_leaf_index) {
                return Ok(());
            }
        }

        let processed_message = mls_group
            .process_message(provider, protocol_message)
            .map_err(|e| ZenohMlsError::MlsGroupJoinFailed(Box::new(e)))?;

        match processed_message.into_content() {
            ProcessedMessageContent::StagedCommitMessage(commit) => mls_group
                .merge_staged_commit(provider, *commit)
                .map_err(|e| ZenohMlsError::MlsGroupJoinFailed(Box::new(e))),
            _ => Err(ZenohMlsError::UnexpectedMlsMessageType(
                "Expected StagedCommitMessage".to_string(),
            )),
        }
    }

    pub async fn shutdown(&self) {
        let handles: Vec<_> = self.task_handles.lock().unwrap().drain(..).collect();
        for handle in handles {
            match handle.await {
                Ok(()) => {}
                Err(e) => eprintln!("Task failed: {e}"),
            }
        }
    }
}

impl Drop for MlsSession {
    fn drop(&mut self) {
        let handles: Vec<_> = self.task_handles.lock().unwrap().drain(..).collect();
        for handle in handles {
            handle.abort();
        }
    }
}
