//! Client-side self-update flow for an MLS group.
//!
//! This module creates a local MLS self-update commit, submits it to the
//! membership service on `{key_expr}/mls/membership`, and waits for the membership
//! service acknowledgement.

use zenoh::key_expr::OwnedKeyExpr;

use crate::error::Result;
use crate::membership::protocol::MembershipRequest;
use crate::membership::retry_pending_commit;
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
        .ok_or(Error::GroupNotFound(
            format!("Group {key_expr} not found.",),
        ))?;

    let group_for_commit = group.clone();
    let session_for_commit = session.clone();
    retry_pending_commit(
        session,
        &group,
        key_expr,
        "self-update",
        |proposal| MembershipRequest::Update { proposal },
        move || {
            let group = group_for_commit.clone();
            let session = session_for_commit.clone();
            Box::pin(async move {
                let (commit, _welcome, _group_info) = group
                    .self_update(session.provider(), session.identity().signature_keys())
                    .await?;
                Ok(commit)
            })
        },
    )
    .await
}
