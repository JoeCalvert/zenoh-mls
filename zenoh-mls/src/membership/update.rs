//! Client-side self-update flow for an MLS group.
//!
//! This module creates a local MLS self-update commit, submits it to the
//! membership service on `{key_expr}/mls/update`, and waits for the membership
//! service acknowledgement.

use openmls::prelude::tls_codec::Serialize;
use zenoh::key_expr::OwnedKeyExpr;

use crate::error::Result;
use crate::membership::keyexprs::MlsKeyExpr;
use crate::{Error, MlsSession};

/// Requests that the membership service approve and fan out a self-update
/// commit for the local member.
#[tracing::instrument(skip(session), fields(key_expression = %key_expr))]
pub(crate) async fn commit_self_update(
    session: &MlsSession,
    key_expr: &OwnedKeyExpr,
) -> Result<()> {
    let group = session
        .get_group(key_expr)
        .await
        .ok_or(Error::GroupNotFound(format!(
            "Group {} not found.",
            key_expr
        )))?;

    let (commit, _welcome, _group_info) = group
        .self_update(session.provider(), session.identity().signature_keys())
        .await?;

    let commit_bytes = commit
        .tls_serialize_detached()
        .map_err(Error::TlsSerialization)?;

    tracing::debug!("sending query to update group");
    let replies = session
        .inner()
        .get(MlsKeyExpr::new(key_expr).update()?)
        .payload(commit_bytes)
        .await
        .map_err(Error::ZenohGet)?;

    let reply = replies.recv_async().await.map_err(Error::ZenohRecvAsync)?;

    match reply.result() {
        Ok(_) => {
            group.merge_pending_commit(session.provider()).await?;
            Ok(())
        }
        Err(err) => Err(Error::UnexpectedMessageType(format!(
            "update request failed: {err}"
        ))),
    }
}
