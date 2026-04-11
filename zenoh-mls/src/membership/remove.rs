//! Client-side member removal flow for an MLS group.
//!
//! This module creates a local MLS remove commit, submits it to the membership
//! service on `{key_expr}/mls/remove`, and waits for the membership service
//! acknowledgement.

use openmls::prelude::{LeafNodeIndex, tls_codec::Serialize};
use zenoh::key_expr::OwnedKeyExpr;

use crate::{
    MlsSession,
    error::{Error, Result},
    membership::keyexprs::MlsKeyExpr,
};

/// Requests that the membership service authorize and fan out a remove commit.
#[tracing::instrument(skip(session), fields(key_expression = %key_expr))]
pub(crate) async fn request_removal(
    session: &MlsSession,
    key_expr: &OwnedKeyExpr,
    members: &[LeafNodeIndex],
) -> Result<()> {
    let group = session
        .get_group(key_expr)
        .await
        .ok_or(Error::GroupNotFound(format!(
            "Group {} not found.",
            key_expr
        )))?;

    let (commit, _welcome_option, _group_info) = group
        .remove_members(
            session.provider(),
            session.identity().signature_keys(),
            members,
        )
        .await?;

    let remove_bytes = commit
        .tls_serialize_detached()
        .map_err(Error::TlsSerialization)?;

    let request_result = send_remove_request(session, key_expr, remove_bytes).await;

    match request_result {
        Ok(()) => group.merge_pending_commit(session.provider()).await,
        Err(err) => {
            group.clear_pending_commit(session.provider()).await?;
            Err(err)
        }
    }
}

async fn send_remove_request(
    session: &MlsSession,
    key_expr: &OwnedKeyExpr,
    remove_bytes: Vec<u8>,
) -> Result<()> {
    tracing::debug!("sending query to remove group");
    let replies = session
        .inner()
        .get(MlsKeyExpr::new(key_expr).remove()?)
        .payload(remove_bytes)
        .await
        .map_err(Error::ZenohGet)?;

    let reply = replies.recv_async().await.map_err(Error::ZenohRecvAsync)?;

    match reply.result() {
        Ok(_) => Ok(()),
        Err(err) => Err(Error::UnexpectedMessageType(format!(
            "remove request failed: {err}"
        ))),
    }
}
