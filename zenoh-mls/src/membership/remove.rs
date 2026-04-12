//! Client-side member removal flow for an MLS group.
//!
//! This module creates a local MLS remove proposal, submits it to the membership
//! service on `{key_expr}/mls/membership`, and waits for the membership service
//! acknowledgement.

use openmls::prelude::LeafNodeIndex;
use zenoh::key_expr::OwnedKeyExpr;

use crate::{
    MlsSession,
    error::{Error, Result},
    membership::protocol::MembershipRequest,
    membership::retry::retry_pending_proposal,
};

/// Requests that the membership service authorize and fan out a remove proposal.
#[tracing::instrument(skip(session), fields(key_expression = %key_expr))]
pub(crate) async fn request_removal(
    session: &MlsSession,
    key_expr: &OwnedKeyExpr,
    member: LeafNodeIndex,
) -> Result<()> {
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
        |proposal| MembershipRequest::Remove { proposal },
        move || {
            let group = group_for_proposal.clone();
            let session = session_for_proposal.clone();
            Box::pin(async move {
                group
                    .propose_remove_member(
                        session.provider(),
                        session.identity().signature_keys(),
                        member,
                    )
                    .await
            })
        },
    )
    .await
}
