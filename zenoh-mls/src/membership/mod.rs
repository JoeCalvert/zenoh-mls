use crate::{
    error::{Error, Result},
    transport::keyexprs::MlsKeyExpr,
};
use openmls::prelude::{MlsMessageOut, tls_codec::Serialize};
use zenoh::{Session, bytes::Encoding, key_expr::OwnedKeyExpr};

pub(crate) mod commit_sync;
pub(crate) mod create;
pub(crate) mod join;
pub(crate) mod leave;
pub(crate) mod membership_service;
pub(crate) mod update;

/// Publishes a commit message to the group's commit endpoint.
#[tracing::instrument(skip(session, commit), fields(key_expression = %key_expr))]
pub(crate) async fn put_commit(
    session: &Session,
    key_expr: &OwnedKeyExpr,
    commit: MlsMessageOut,
) -> Result<()> {
    let mls_keyexpr = MlsKeyExpr::new(key_expr);
    let commit_bytes = commit
        .tls_serialize_detached()
        .map_err(Error::TlsSerialization)?;
    tracing::debug!(commit_len = commit_bytes.len(), "publishing commit");
    session
        .put(mls_keyexpr.commits()?, commit_bytes)
        .encoding(Encoding::APPLICATION_OCTET_STREAM)
        .await?;
    Ok(())
}
