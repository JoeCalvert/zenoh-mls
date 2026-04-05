use zenoh::key_expr::OwnedKeyExpr;

use crate::{MlsSession, error::Result, mls::group::GroupState};

pub(crate) async fn create_group(
    session: &MlsSession,
    key_expr: &OwnedKeyExpr,
) -> Result<GroupState> {
    tracing::debug!("checking if group is already present in local registry...");
    if let Some(group) = session.get_group(key_expr).await {
        tracing::debug!("group exists in local registry, returning.");
        return Ok(group);
    }

    tracing::debug!("group not present in local registry, creating...");
    let mls_group = GroupState::create(
        session.provider(),
        session.identity(),
        session.ciphersuite(),
    )?;
    GroupState::new(mls_group)
}
