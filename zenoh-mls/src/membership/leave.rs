//! Client-side self-leave flow for an MLS group.
//!
//! This module creates a local MLS leave proposal, submits it to the
//! membership service on `{key_expr}/mls/membership`, and waits for the membership
//! service acknowledgement.

use zenoh::key_expr::OwnedKeyExpr;

use crate::error::Result;
use crate::membership::{protocol::MembershipRequest, retry_pending_proposal};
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

    let group_for_proposal = group.clone();
    let session_for_proposal = session.clone();
    retry_pending_proposal(
        session,
        &group,
        key_expr,
        "leave",
        |proposal| MembershipRequest::Leave { proposal },
        move || {
            let group = group_for_proposal.clone();
            let session = session_for_proposal.clone();
            Box::pin(async move {
                group
                    .leave_group(session.provider(), session.identity().signature_keys())
                    .await
            })
        },
    )
    .await
}
