//! Client-side self-update flow for an MLS group.
//!
//! This module creates a local MLS self-update commit and fans it out for the rest of the group members.

use zenoh::key_expr::OwnedKeyExpr;

use crate::error::Result;
use crate::membership::put_commit;
use crate::{Error, MlsSession};

/// Commits self update for MLS KeyPackage.
#[tracing::instrument(skip(session), fields(key_expression = %key_expr))]
pub(crate) async fn commit_self_update(
    session: &MlsSession,
    key_expr: &OwnedKeyExpr,
) -> Result<()> {
    let group = session
        .groups()
        .get(key_expr)
        .await
        .ok_or(Error::GroupNotFound(format!(
            "Group {} not found.",
            key_expr
        )))?;

    let (commit, _welcome, _group_info) = group
        .self_update(session.provider(), session.identity().signature_keys())
        .await?;

    group.merge_pending_commit(session.provider()).await?;

    tracing::debug!("publishing self update commit");
    put_commit(session.inner(), key_expr, commit).await?;

    Ok(())
}
