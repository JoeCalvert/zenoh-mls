use std::{future::Future, pin::Pin, time::Duration};

use crate::{
    MlsSession,
    error::{Error, Result},
    membership::protocol::{MembershipRequest, MembershipResponse, MlsKeyExpr},
    mls::group::GroupState,
};
use openmls::prelude::tls_codec::{Deserialize, Serialize};
use openmls::prelude::{MlsMessageBodyIn, MlsMessageIn, MlsMessageOut, ProtocolMessage};
use zenoh::{Session, bytes::Encoding, key_expr::OwnedKeyExpr};

const NUM_RETRIES: usize = 3;
const BASE_DELAY: u64 = 50;

#[derive(Clone, Copy)]
enum PendingState {
    Commit,
    Proposal,
}

pub(crate) mod create;

pub(crate) mod join;
pub(crate) mod leave;
pub(crate) mod remove;
pub(crate) mod update;

pub(crate) mod commit_sync;
pub(crate) mod service;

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
    key_expr: &OwnedKeyExpr,
    operation_name: &'static str,
    to_request: impl Fn(Vec<u8>) -> MembershipRequest,
    create_commit: F,
) -> Result<()>
where
    F: FnMut() -> Pin<Box<dyn Future<Output = Result<MlsMessageOut>>>>,
{
    retry_membership_request(
        session,
        group,
        key_expr,
        operation_name,
        PendingState::Commit,
        to_request,
        create_commit,
    )
    .await
}

pub(crate) async fn retry_pending_proposal<F>(
    session: &MlsSession,
    group: &GroupState,
    key_expr: &OwnedKeyExpr,
    operation_name: &'static str,
    to_request: impl Fn(Vec<u8>) -> MembershipRequest,
    create_proposal: F,
) -> Result<()>
where
    F: FnMut() -> Pin<Box<dyn Future<Output = Result<MlsMessageOut>>>>,
{
    retry_membership_request(
        session,
        group,
        key_expr,
        operation_name,
        PendingState::Proposal,
        to_request,
        create_proposal,
    )
    .await
}

async fn retry_membership_request<F>(
    session: &MlsSession,
    group: &GroupState,
    key_expr: &OwnedKeyExpr,
    operation_name: &'static str,
    pending_state: PendingState,
    to_request: impl Fn(Vec<u8>) -> MembershipRequest,
    mut create_message: F,
) -> Result<()>
where
    F: FnMut() -> Pin<Box<dyn Future<Output = Result<MlsMessageOut>>>>,
{
    let mut last_err = None;

    for i in 0..NUM_RETRIES {
        let attempt = i + 1;
        let message = create_message().await?;
        let message_bytes = message
            .tls_serialize_detached()
            .map_err(Error::TlsSerialization)?;
        let request = to_request(message_bytes);

        match send_membership_request(session, key_expr, request, operation_name).await {
            Ok(()) => {
                if let PendingState::Commit = pending_state {
                    group.merge_pending_commit(session.provider()).await?;
                }
                tracing::info!("{operation_name} attempt {attempt} completed successfully");
                return Ok(());
            }
            Err(err) => {
                tracing::debug!(
                    "{operation_name} attempt {attempt} failed: {err}, clearing pending MLS state and retrying..."
                );
                last_err = Some(err);
                clear_and_backoff(group, session, pending_state, i).await?;
            }
        }
    }

    Err(last_err.expect("retry loop exhausted without recording an error"))
}

async fn send_membership_request(
    session: &MlsSession,
    key_expr: &OwnedKeyExpr,
    request: MembershipRequest,
    operation_name: &'static str,
) -> Result<()> {
    let mls_keyexpr = MlsKeyExpr::new(key_expr);
    let payload = postcard::to_stdvec(&request)
        .map_err(|err| Error::UnexpectedMessageType(err.to_string()))?;

    tracing::debug!("sending {operation_name} request to membership service");
    let replies = session
        .inner()
        .get(mls_keyexpr.membership()?)
        .payload(payload)
        .await
        .map_err(Error::ZenohGet)?;

    let reply = replies.recv_async().await.map_err(Error::ZenohRecvAsync)?;

    match reply.result() {
        Ok(sample) => {
            let payload = sample.payload().to_bytes();
            let response: MembershipResponse = postcard::from_bytes(&payload)
                .map_err(|err| Error::UnexpectedMessageType(err.to_string()))?;

            match response {
                MembershipResponse::Applied { .. } => Ok(()),
                MembershipResponse::Rejected { reason } => Err(Error::UnexpectedMessageType(
                    format!("{operation_name} request rejected: {reason}"),
                )),
                MembershipResponse::Joined { .. } => Err(Error::UnexpectedMessageType(format!(
                    "{operation_name} request received join response"
                ))),
            }
        }
        Err(err) => {
            let error_payload = err.payload().to_bytes();
            let error_message = String::from_utf8_lossy(&error_payload);
            let error_message = error_message.trim();
            let message = if error_message.is_empty() {
                format!("{operation_name} request failed: {err}")
            } else {
                format!("{operation_name} request failed: {error_message}")
            };

            Err(Error::UnexpectedMessageType(message))
        }
    }
}

async fn clear_and_backoff(
    group: &GroupState,
    session: &MlsSession,
    pending_state: PendingState,
    attempt: usize,
) -> Result<()> {
    match pending_state {
        PendingState::Commit => group.clear_pending_commit(session.provider()).await?,
        PendingState::Proposal => group.clear_pending_proposals(session.provider()).await?,
    }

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
