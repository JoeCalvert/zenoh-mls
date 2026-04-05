//! Client-side self-leave flow for an MLS group.
//!
//! This module creates a local MLS leave proposal, submits it to the
//! membership service on `{key_expr}/mls/leave`, and waits for the membership
//! service acknowledgement.

use openmls::prelude::tls_codec::Serialize;
use zenoh::key_expr::OwnedKeyExpr;
use zenoh::sample::Locality;

use crate::error::Result;
use crate::transport::keyexprs::MlsKeyExpr;
use crate::{Error, MlsSession};

/// Requests that the membership service remove the local member from the MLS
/// group.
#[tracing::instrument(skip(session), fields(key_expression = %key_expr))]
pub(crate) async fn request_leave(session: &MlsSession, key_expr: &OwnedKeyExpr) -> Result<()> {
    let group = session
        .get_group(key_expr)
        .await
        .ok_or(Error::GroupNotFound(format!(
            "Group {} not found.",
            key_expr
        )))?;

    let leave = group
        .leave_group(session.provider(), session.identity().signature_keys())
        .await?;

    let leave_bytes = leave
        .tls_serialize_detached()
        .map_err(Error::TlsSerialization)?;

    tracing::debug!("sending query to leave group");
    let replies = session
        .inner()
        .get(MlsKeyExpr::new(key_expr).leave()?)
        .target(zenoh::query::QueryTarget::BestMatching)
        .allowed_destination(Locality::Remote)
        .payload(leave_bytes)
        .await
        .map_err(Error::ZenohGet)?;

    let reply = replies.recv_async().await.map_err(Error::ZenohRecvAsync)?;

    match reply.result() {
        Ok(_) => Ok(()),
        Err(err) => Err(Error::UnexpectedMessageType(format!(
            "leave request failed: {err}"
        ))),
    }
}
