use crate::{
    error::{Error, Result},
    membership::keyexprs::MlsKeyExpr,
};
use openmls::prelude::tls_codec::{Deserialize, Serialize};
use openmls::prelude::{MlsMessageBodyIn, MlsMessageIn, MlsMessageOut, ProtocolMessage};
use zenoh::{Session, bytes::Encoding, key_expr::OwnedKeyExpr};

pub(crate) mod create;

pub(crate) mod join;
pub(crate) mod leave;
pub(crate) mod remove;
pub(crate) mod update;

pub(crate) mod commit_sync;
pub(crate) mod membership_service;

pub(crate) mod keyexprs;
pub(crate) mod protocol;

/// Decodes a wire-format MLS message into a [`ProtocolMessage`].
///
/// Callers at the transport boundary use this before handing the message to
/// [`GroupState`](crate::mls::group::GroupState) for processing.
pub(crate) fn decode_protocol_message(
    payload: &[u8],
    expected_message_type: &'static str,
) -> Result<ProtocolMessage> {
    match MlsMessageIn::tls_deserialize_exact(payload)
        .map_err(Error::TlsDeserialization)?
        .extract()
    {
        MlsMessageBodyIn::PrivateMessage(message) => Ok(ProtocolMessage::from(message)),
        MlsMessageBodyIn::PublicMessage(message) => Ok(ProtocolMessage::from(message)),
        _ => Err(Error::UnexpectedMessageType(format!(
            "Expected {expected_message_type}"
        ))),
    }
}

/// Publishes a commit message to the group's commit endpoint.
#[tracing::instrument(skip(session, commit), fields(key_expression = %key_expr))]
pub(crate) async fn put_commit(
    session: &Session,
    key_expr: &OwnedKeyExpr,
    commit: MlsMessageOut,
) -> Result<Vec<u8>> {
    let mls_keyexpr = MlsKeyExpr::new(key_expr);
    let commit_bytes = commit
        .tls_serialize_detached()
        .map_err(Error::TlsSerialization)?;
    tracing::debug!(commit_len = commit_bytes.len(), "publishing commit");
    session
        .put(mls_keyexpr.commits()?, &commit_bytes)
        .encoding(Encoding::APPLICATION_OCTET_STREAM)
        .await?;
    Ok(commit_bytes)
}
