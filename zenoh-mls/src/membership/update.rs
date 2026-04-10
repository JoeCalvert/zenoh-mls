//! Client-side self-update flow for an MLS group.
//!
//! This module creates a local MLS self-update commit, submits it to the
//! membership service on `{key_expr}/mls/update`, and waits for the membership
//! service acknowledgement.

use std::time::Duration;

use openmls::prelude::tls_codec::Serialize;
use openmls_rust_crypto::OpenMlsRustCrypto;
use zenoh::key_expr::OwnedKeyExpr;

use crate::error::Result;
use crate::membership::keyexprs::MlsKeyExpr;
use crate::mls::group::GroupState;
use crate::{Error, MlsSession};

const NUM_RETRIES: usize = 3;
const BASE_DELAY: u64 = 50;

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

    let mut last_err = None;

    for i in 0..NUM_RETRIES {
        let attempt = i + 1;

        let (commit, _welcome, _group_info) = group
            .self_update(session.provider(), session.identity().signature_keys())
            .await?;

        let commit_bytes = commit
            .tls_serialize_detached()
            .map_err(Error::TlsSerialization)?;

        tracing::debug!("sending query to update group");
        let replies = session
            .inner()
            .get(MlsKeyExpr::new(key_expr).update()?)
            .payload(commit_bytes)
            .await;

        let replies = match replies {
            Ok(replies) => replies,
            Err(err) => {
                tracing::debug!(
                    "self-update attempt {attempt} transport failed: {err}, clearing update commit and retrying..."
                );
                last_err = Some(Error::ZenohGet(err));
                clear_and_backoff(&group, session.provider(), i).await?;
                continue;
            }
        };

        let reply = match replies.recv_async().await {
            Ok(reply) => reply,
            Err(err) => {
                tracing::debug!(
                    "self-update attempt {attempt} reply receive failed: {err}, clearing update commit and retrying..."
                );
                last_err = Some(Error::ZenohRecvAsync(err));
                clear_and_backoff(&group, session.provider(), i).await?;
                continue;
            }
        };

        match reply.result() {
            Ok(_) => {
                group.merge_pending_commit(session.provider()).await?;
                tracing::info!("self-update attempt {attempt} completed successfully");
                return Ok(());
            }
            Err(err) => {
                tracing::debug!(
                    "self-update attempt {attempt} failed: {err}, clearing update commit and retrying..."
                );
                last_err = Some(Error::UnexpectedMessageType(format!(
                    "update request failed: {err}"
                )));
                clear_and_backoff(&group, session.provider(), i).await?;
            }
        }
    }

    Err(last_err.expect("self-update retry loop exhausted without recording an error"))
}

async fn clear_and_backoff(
    group: &GroupState,
    provider: &OpenMlsRustCrypto,
    attempt: usize,
) -> Result<()> {
    group.clear_pending_commit(provider).await?;

    if attempt + 1 < NUM_RETRIES {
        tokio::time::sleep(Duration::from_millis(
            BASE_DELAY * ((attempt as u64) + 1) + rand::random_range(0..25_u64),
        ))
        .await;
    }

    Ok(())
}
