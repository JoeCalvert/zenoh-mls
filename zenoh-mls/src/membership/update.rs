//! Client-side self-update flow for an MLS group.
//!
//! This module creates a local MLS self-update proposal, submits it to the
//! membership service on `{key_expr}/mls/membership`, and waits for the membership
//! service acknowledgement.

use zenoh::key_expr::OwnedKeyExpr;

use crate::error::Result;
use crate::membership::protocol::MembershipRequest;
use crate::membership::retry::retry_pending_proposal;
use crate::{Error, MlsSession};

/// Requests that the membership service approve and fan out a self-update
/// proposal for the local member.
#[tracing::instrument(skip(session), fields(key_expression = %key_expr))]
pub(crate) async fn request_self_update(
    session: &MlsSession,
    key_expr: &OwnedKeyExpr,
) -> Result<()> {
    let group = session
        .get_group(key_expr)
        .await
        .ok_or(Error::GroupNotFound(
            format!("Group {key_expr} not found.",),
        ))?;

    let group_for_proposal = group.clone();
    let session_for_proposal = session.clone();
    retry_pending_proposal(
        session,
        &group,
        key_expr,
        |proposal| MembershipRequest::Update { proposal },
        move || {
            let group = group_for_proposal.clone();
            let session = session_for_proposal.clone();
            Box::pin(async move {
                group
                    .propose_self_update(session.provider(), session.identity().signature_keys())
                    .await
            })
        },
    )
    .await
}
