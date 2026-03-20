use openmls::prelude::tls_codec::Deserialize;
use openmls::prelude::{MlsMessageIn, ProcessedMessageContent, ProtocolMessage, Sender};
use openmls_rust_crypto::OpenMlsRustCrypto;
use tokio::task::JoinHandle;
use zenoh::key_expr::{KeyExpr, OwnedKeyExpr};
use zenoh::sample::Sample;

use crate::error::{Error, Result};
use crate::group::ZenohMlsGroup;
use crate::session::MlsSession;

pub struct GroupWorker {
    task_handle: JoinHandle<()>,
}

// GroupWorker monitors commits on a given group and updates local MlsGroups accordingly
impl GroupWorker {
    pub async fn spawn(session: MlsSession, key_expr: &OwnedKeyExpr) -> Result<Self> {
        let group = session
            .get_group(&key_expr)
            .await
            .ok_or(Error::GroupNotFound(format!(
                "Group {} not found.",
                key_expr
            )))?;

        let sub = session
            .inner()
            .declare_subscriber(format!("{}/mls/commits", group.key_expr().as_str()))
            .await?;

        let task_handle = tokio::spawn(async move {
            while let Ok(sample) = sub.recv_async().await {
                if let Err(e) =
                    Self::process_commit(session.provider(), &group, sample.clone()).await
                {
                    eprintln!("Failed to process commit: {e}");
                }
                let _ = Self::process_commit(session.provider(), &group, sample).await;
            }
        });

        Ok(Self { task_handle })
    }

    async fn process_commit(
        provider: &OpenMlsRustCrypto,
        group: &ZenohMlsGroup,
        sample: Sample,
    ) -> Result<()> {
        let payload = sample.payload().to_bytes();
        let mls_message = MlsMessageIn::tls_deserialize_exact(&payload)
            .map_err(|e| Error::TlsDeserialization(e))?;
        let protocol_message = mls_message
            .try_into_protocol_message()
            .map_err(|e| Error::ProtocolMessage(e))?;

        let own_leaf_index = group.own_leaf_index().await;
        if let ProtocolMessage::PublicMessage(ref public_message) = protocol_message {
            if public_message.sender() == &Sender::Member(own_leaf_index) {
                return Ok(());
            }
        }

        let processed_message = group.process_message(provider, &payload).await?;

        match processed_message.into_content() {
            ProcessedMessageContent::StagedCommitMessage(commit) => {
                group.merge_staged_commit(provider, *commit).await
            }
            _ => Err(Error::UnexpectedMessageType(
                "Expected StagedCommitMessage".to_string(),
            )),
        }
    }
}
