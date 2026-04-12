//! Client-side member removal flow for an MLS group.
//!
//! This module creates a local MLS remove commit, submits it to the membership
//! service on `{key_expr}/mls/membership`, and waits for the membership service
//! acknowledgement.

use openmls::prelude::LeafNodeIndex;
use zenoh::key_expr::OwnedKeyExpr;

use crate::{
    MlsSession,
    error::{Error, Result},
    membership::protocol::MembershipRequest,
    membership::retry_pending_commit,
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

    let members = members.to_vec();
    let group_for_commit = group.clone();
    let session_for_commit = session.clone();
    retry_pending_commit(
        session,
        &group,
        key_expr,
        "remove",
        |proposal| MembershipRequest::Remove { proposal },
        move || {
            let group = group_for_commit.clone();
            let session = session_for_commit.clone();
            let members = members.clone();
            Box::pin(async move {
                let (commit, _welcome_option, _group_info) = group
                    .remove_members(
                        session.provider(),
                        session.identity().signature_keys(),
                        &members,
                    )
                    .await?;
                Ok(commit)
            })
        },
    )
    .await
}
