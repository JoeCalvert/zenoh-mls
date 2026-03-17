use openmls::prelude::tls_codec::Deserialize;
use openmls::prelude::{MlsMessageIn, ProcessedMessageContent, ProtocolMessage, Sender};
use openmls_rust_crypto::OpenMlsRustCrypto;
use tokio::task::JoinHandle;
use zenoh::key_expr::KeyExpr;
use zenoh::sample::Sample;

use crate::ZenohMlsError;
use crate::error::Result;
use crate::group::ZenohMlsGroup;
use crate::session::MlsSession;

pub struct GroupWorker {
    task_handle: JoinHandle<()>,
}

// GroupWorker monitors commits on a given key expression and updated MlsGroups accordingly
impl GroupWorker {
    pub async fn spawn(session: MlsSession, key_expr: KeyExpr<'_>) -> Result<Self> {
        let group = session
            .get_group(&key_expr)
            .ok_or(ZenohMlsError::GroupNotFound(format!(
                "Group {} not found.",
                key_expr
            )))?;

        let sub = session
            .inner
            .declare_subscriber(format!("{}/mls/commits", group.key_expr().as_str()))
            .await
            .map_err(|e| ZenohMlsError::ZenohError(e.into()))?; // TODO: Fix error type

        let task_handle = tokio::spawn(async move {
            while let Ok(sample) = sub.recv_async().await {
                if let Err(e) = Self::process_commit(&session.provider, &group, sample).await {
                    eprintln!("Failed to process commit: {e}");
                }
            }
        });

        Ok(Self { task_handle })
    }

    async fn process_commit(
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
}
