//! Client-side self-leave flow for an MLS group.
//!
//! This module creates a local MLS leave proposal, wraps it in a membership
//! request, submits it to the coordinator on `{key_expr}/mls/membership`, and
//! waits for the coordinator's acknowledgement.

use openmls::prelude::tls_codec::Serialize;
use zenoh::key_expr::OwnedKeyExpr;
use zenoh::sample::Locality;

use crate::error::Result;
use crate::membership::membership_service::MembershipRequest;
use crate::transport::keyexprs::MlsKeyExpr;
use crate::{Error, MlsSession};

/// Requests that the coordinator remove the local member from the MLS group.
#[tracing::instrument(skip(session), fields(key_expression = %key_expr))]
pub(crate) async fn request_leave(session: &MlsSession, key_expr: &OwnedKeyExpr) -> Result<()> {
    let group = session
        .groups()
        .get(key_expr)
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
    let payload = MembershipRequest::Leave(leave_bytes).encode();

    tracing::debug!("sending query to leave group");
    let replies = session
        .inner()
        .get(MlsKeyExpr::new(key_expr).membership()?)
        .target(zenoh::query::QueryTarget::BestMatching)
        .allowed_destination(Locality::Remote)
        .payload(payload)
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
