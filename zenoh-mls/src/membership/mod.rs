use std::{future::Future, pin::Pin, time::Duration};

use crate::{
    MlsSession,
    error::{Error, Result},
    membership::keyexprs::MlsKeyExpr,
    mls::group::GroupState,
};
use openmls::prelude::tls_codec::{Deserialize, Serialize};
use openmls::prelude::{MlsMessageBodyIn, MlsMessageIn, MlsMessageOut, ProtocolMessage};
use zenoh::{Session, bytes::Encoding, key_expr::OwnedKeyExpr};

const NUM_RETRIES: usize = 3;
const BASE_DELAY: u64 = 50;

pub(crate) mod create;

pub(crate) mod join;
pub(crate) mod leave;
pub(crate) mod remove;
pub(crate) mod update;

pub(crate) mod commit_sync;
pub(crate) mod membership_service;

pub(crate) mod keyexprs;
pub(crate) mod protocol;

/// Decodes a wire-format MLS message into a [`ProtocolMessage`].
///
/// Callers at the transport boundary use this before handing the message to
/// [`GroupState`](crate::mls::group::GroupState) for processing.
pub(crate) fn decode_protocol_message(
    payload: &[u8],
    expected_message_type: &'static str,
) -> Result<ProtocolMessage> {
    match MlsMessageIn::tls_deserialize_exact(payload)
        .map_err(Error::TlsDeserialization)?
        .extract()
    {
        MlsMessageBodyIn::PrivateMessage(message) => Ok(ProtocolMessage::from(message)),
        MlsMessageBodyIn::PublicMessage(message) => Ok(ProtocolMessage::from(message)),
        _ => Err(Error::UnexpectedMessageType(format!(
            "Expected {expected_message_type}"
        ))),
    }
}

pub(crate) async fn retry_pending_commit<F>(
    session: &MlsSession,
    group: &GroupState,
    endpoint: OwnedKeyExpr,
    operation_name: &'static str,
    mut create_commit: F,
) -> Result<()>
where
    F: FnMut() -> Pin<Box<dyn Future<Output = Result<MlsMessageOut>>>>,
{
    let mut last_err = None;

    for i in 0..NUM_RETRIES {
        let attempt = i + 1;
        let commit = create_commit().await?;
        let commit_bytes = commit
            .tls_serialize_detached()
            .map_err(Error::TlsSerialization)?;

        match send_membership_request(session, endpoint.clone(), commit_bytes, operation_name).await
        {
            Ok(()) => {
                group.merge_pending_commit(session.provider()).await?;
                tracing::info!("{operation_name} attempt {attempt} completed successfully");
                return Ok(());
            }
            Err(err) => {
                tracing::debug!(
                    "{operation_name} attempt {attempt} failed: {err}, clearing pending commit and retrying..."
                );
                last_err = Some(err);
                clear_and_backoff(group, session, i).await?;
            }
        }
    }

    Err(last_err.expect("retry loop exhausted without recording an error"))
}

async fn send_membership_request(
    session: &MlsSession,
    endpoint: OwnedKeyExpr,
    commit_bytes: Vec<u8>,
    operation_name: &'static str,
) -> Result<()> {
    tracing::debug!("sending query to {operation_name} group");
    let replies = session
        .inner()
        .get(endpoint)
        .payload(commit_bytes)
        .await
        .map_err(Error::ZenohGet)?;

    let reply = replies.recv_async().await.map_err(Error::ZenohRecvAsync)?;

    match reply.result() {
        Ok(_) => Ok(()),
        Err(err) => Err(Error::UnexpectedMessageType(format!(
            "{operation_name} request failed: {err}"
        ))),
    }
}

async fn clear_and_backoff(group: &GroupState, session: &MlsSession, attempt: usize) -> Result<()> {
    group.clear_pending_commit(session.provider()).await?;

    if attempt + 1 < NUM_RETRIES {
        tokio::time::sleep(Duration::from_millis(
            BASE_DELAY * ((attempt as u64) + 1) + rand::random_range(0..25_u64),
        ))
        .await;
    }

    Ok(())
}

/// Publishes a commit message to the group's commit endpoint.
#[tracing::instrument(skip(session, commit), fields(key_expression = %key_expr))]
pub(crate) async fn put_commit(
    session: &Session,
    key_expr: &OwnedKeyExpr,
    commit: MlsMessageOut,
) -> Result<Vec<u8>> {
    let mls_keyexpr = MlsKeyExpr::new(key_expr);
    let commit_bytes = commit
        .tls_serialize_detached()
        .map_err(Error::TlsSerialization)?;
    tracing::debug!(commit_len = commit_bytes.len(), "publishing commit");
    session
        .put(mls_keyexpr.commits()?, &commit_bytes)
        .encoding(Encoding::APPLICATION_OCTET_STREAM)
        .await?;
    Ok(commit_bytes)
}
