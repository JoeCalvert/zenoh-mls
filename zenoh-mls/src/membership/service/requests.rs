use openmls::prelude::tls_codec::Serialize;
use openmls::prelude::{
    DeserializeBytes, KeyPackageIn, ProcessedMessageContent, ProtocolMessage, ProtocolVersion,
    RatchetTreeIn, Sender,
};
use openmls_traits::OpenMlsProvider;
use sha2::{Digest, Sha256};
use zenoh::bytes::Encoding;
use zenoh::query::Query;

use crate::error::{Error, Result};
use crate::membership::protocol::{MembershipRequest, MembershipResponse, decode_protocol_message};
use crate::{AuthContext, AuthOperation};

use super::OperationContext;

#[tracing::instrument(skip(ctx, query), fields(key_expression = %ctx.key_expr))]
pub(super) async fn handle(query: Query, ctx: &mut OperationContext<'_>) -> Result<()> {
    let payload = match query.payload() {
        Some(payload) => payload.to_bytes().to_vec(),
        None => {
            return reply(
                &query,
                ctx,
                MembershipResponse::Rejected {
                    reason: "missing membership payload".to_string(),
                },
            )
            .await;
        }
    };

    let request: MembershipRequest = match postcard::from_bytes(&payload) {
        Ok(request) => request,
        Err(err) => {
            return reply(
                &query,
                ctx,
                MembershipResponse::Rejected {
                    reason: err.to_string(),
                },
            )
            .await;
        }
    };

    match request {
        MembershipRequest::Join {
            key_package,
            auth_data,
        } => join(query, ctx, key_package, auth_data).await,
        MembershipRequest::Leave { proposal } => leave(query, ctx, proposal).await,
        MembershipRequest::Update { proposal } => update(query, ctx, proposal).await,
        MembershipRequest::Remove { proposal } => remove(query, ctx, proposal).await,
    }
}

async fn reply(
    query: &Query,
    ctx: &OperationContext<'_>,
    response: MembershipResponse,
) -> Result<()> {
    let payload = postcard::to_stdvec(&response)
        .map_err(|err| Error::UnexpectedMessageType(err.to_string()))?;

    query.reply(ctx.mls_key_expr.membership()?, payload).await?;
    Ok(())
}

async fn publish_commit(ctx: &mut OperationContext<'_>, commit_bytes: &[u8]) -> Result<u64> {
    ctx.session
        .inner()
        .put(ctx.mls_key_expr.commits()?, commit_bytes.to_vec())
        .encoding(Encoding::APPLICATION_OCTET_STREAM)
        .await?;

    ctx.commit_history.record(commit_bytes)
}

async fn join(
    query: Query,
    ctx: &mut OperationContext<'_>,
    key_package: Vec<u8>,
    auth_data: Vec<u8>,
) -> Result<()> {
    let keypackage_in = match KeyPackageIn::tls_deserialize_exact_bytes(&key_package) {
        Ok(keypackage_in) => keypackage_in,
        Err(err) => {
            tracing::warn!(error = %err, "invalid key package in join request");
            return reply(
                &query,
                ctx,
                MembershipResponse::Rejected {
                    reason: err.to_string(),
                },
            )
            .await;
        }
    };
    let keypackage =
        match keypackage_in.validate(ctx.session.provider().crypto(), ProtocolVersion::Mls10) {
            Ok(keypackage) => keypackage,
            Err(err) => {
                tracing::warn!(error = %err, "invalid key package in join request");
                return reply(
                    &query,
                    ctx,
                    MembershipResponse::Rejected {
                        reason: err.to_string(),
                    },
                )
                .await;
            }
        };

    let leaf_node = keypackage.leaf_node();
    let credential = leaf_node.credential();
    let join_context = AuthContext {
        key_expr: ctx.key_expr.clone(),
        credential_identity: credential.serialized_content().to_vec(),
        signature_key: leaf_node.signature_key().as_slice().to_vec(),
        key_package_hash: Some(Sha256::digest(&key_package).into()),
        auth_data,
        operation: AuthOperation::Join,
    };

    if let Err(err) = ctx.authentication_service.authorize(&join_context).await {
        tracing::warn!(error = %err, "join authorization failed");
        return reply(
            &query,
            ctx,
            MembershipResponse::Rejected {
                reason: err.to_string(),
            },
        )
        .await;
    }

    let (commit, welcome, _group_info) = match ctx
        .group
        .add_members(
            ctx.session.provider(),
            ctx.session.identity().signature_keys(),
            &[keypackage],
        )
        .await
    {
        Ok(result) => result,
        Err(err) => {
            tracing::warn!(error = %err, "failed to add member to group");
            return reply(
                &query,
                ctx,
                MembershipResponse::Rejected {
                    reason: err.to_string(),
                },
            )
            .await;
        }
    };

    if let Err(err) = ctx.group.merge_pending_commit(ctx.session.provider()).await {
        tracing::warn!(error = %err, "failed to merge join commit");
        return reply(
            &query,
            ctx,
            MembershipResponse::Rejected {
                reason: err.to_string(),
            },
        )
        .await;
    }

    tracing::debug!("publishing join commit");
    let commit_bytes = commit
        .tls_serialize_detached()
        .map_err(Error::TlsSerialization)?;
    let commit_epoch = publish_commit(ctx, &commit_bytes).await?;

    let welcome = welcome
        .tls_serialize_detached()
        .map_err(Error::TlsSerialization)?;
    let ratchet_tree: RatchetTreeIn = ctx.group.export_ratchet_tree().await.into();
    let ratchet_tree = ratchet_tree
        .tls_serialize_detached()
        .map_err(Error::TlsSerialization)?;

    tracing::debug!("replying to join request with welcome and ratchet tree...");
    reply(
        &query,
        ctx,
        MembershipResponse::Joined {
            welcome,
            ratchet_tree,
            commit_epoch,
        },
    )
    .await
}

#[tracing::instrument(skip(ctx, query), fields(key_expression = %ctx.key_expr))]
async fn leave(query: Query, ctx: &mut OperationContext<'_>, proposal: Vec<u8>) -> Result<()> {
    let protocol_message = match decode_protocol_message(&proposal) {
        Ok(message) => message,
        Err(err) => {
            tracing::warn!(error = %err, "invalid leave request message type");
            return reply(
                &query,
                ctx,
                MembershipResponse::Rejected {
                    reason: err.to_string(),
                },
            )
            .await;
        }
    };

    let processed_message = match ctx
        .group
        .process_message(ctx.session.provider(), protocol_message)
        .await
    {
        Ok(message) => message,
        Err(err) => {
            tracing::warn!(error = %err, "failed to process leave request");
            return reply(
                &query,
                ctx,
                MembershipResponse::Rejected {
                    reason: err.to_string(),
                },
            )
            .await;
        }
    };

    let ProcessedMessageContent::ProposalMessage(queued_proposal) =
        processed_message.into_content()
    else {
        tracing::warn!("leave request did not contain a proposal message");
        return reply(
            &query,
            ctx,
            MembershipResponse::Rejected {
                reason: "expected leave proposal message".to_string(),
            },
        )
        .await;
    };

    let Sender::Member(index) = queued_proposal.sender() else {
        tracing::warn!("leave proposal sender was not a group member");
        return reply(
            &query,
            ctx,
            MembershipResponse::Rejected {
                reason: "expected leave proposal from a member".to_string(),
            },
        )
        .await;
    };
    let removed = *index;

    let (commit, _welcome, _group_info) = match ctx
        .group
        .remove_members(
            ctx.session.provider(),
            ctx.session.identity().signature_keys(),
            &[removed],
        )
        .await
    {
        Ok(result) => result,
        Err(err) => {
            tracing::warn!(error = %err, removed = %removed, "failed to remove member from group");
            return reply(
                &query,
                ctx,
                MembershipResponse::Rejected {
                    reason: err.to_string(),
                },
            )
            .await;
        }
    };

    if let Err(err) = ctx.group.merge_pending_commit(ctx.session.provider()).await {
        tracing::warn!(error = %err, removed = %removed, "failed to merge leave commit");
        return reply(
            &query,
            ctx,
            MembershipResponse::Rejected {
                reason: err.to_string(),
            },
        )
        .await;
    }

    let commit_bytes = commit
        .tls_serialize_detached()
        .map_err(Error::TlsSerialization)?;
    let commit_epoch = match publish_commit(ctx, &commit_bytes).await {
        Ok(commit_epoch) => commit_epoch,
        Err(err) => {
            tracing::warn!(error = %err, removed = %removed, "failed to publish leave commit");
            return reply(
                &query,
                ctx,
                MembershipResponse::Rejected {
                    reason: err.to_string(),
                },
            )
            .await;
        }
    };

    tracing::debug!(removed = %removed, "replying to leave request with ack");
    reply(&query, ctx, MembershipResponse::Applied { commit_epoch }).await
}

#[tracing::instrument(skip(ctx, query), fields(key_expression = %ctx.key_expr))]
async fn update(query: Query, ctx: &mut OperationContext<'_>, proposal: Vec<u8>) -> Result<()> {
    let protocol_message = match decode_protocol_message(&proposal) {
        Ok(message) => message,
        Err(err) => {
            tracing::warn!(error = %err, "invalid update request message type");
            return reply(
                &query,
                ctx,
                MembershipResponse::Rejected {
                    reason: err.to_string(),
                },
            )
            .await;
        }
    };

    let processed_message = match ctx
        .group
        .process_message(ctx.session.provider(), protocol_message)
        .await
    {
        Ok(message) => message,
        Err(err) => {
            tracing::warn!(error = %err, "failed to process update request");
            return reply(
                &query,
                ctx,
                MembershipResponse::Rejected {
                    reason: err.to_string(),
                },
            )
            .await;
        }
    };

    let ProcessedMessageContent::StagedCommitMessage(commit) = processed_message.into_content()
    else {
        return reply(
            &query,
            ctx,
            MembershipResponse::Rejected {
                reason: "expected staged commit message".to_string(),
            },
        )
        .await;
    };

    if let Err(err) = ctx
        .group
        .merge_staged_commit(ctx.session.provider(), *commit)
        .await
    {
        tracing::warn!(error = %err, "failed to merge staged update commit");
        return reply(
            &query,
            ctx,
            MembershipResponse::Rejected {
                reason: err.to_string(),
            },
        )
        .await;
    }

    let commit_epoch = match publish_commit(ctx, &proposal).await {
        Ok(commit_epoch) => commit_epoch,
        Err(err) => {
            tracing::warn!(error = %err, "failed to publish update commit");
            return reply(
                &query,
                ctx,
                MembershipResponse::Rejected {
                    reason: err.to_string(),
                },
            )
            .await;
        }
    };

    tracing::debug!("replying to update request with ack");
    reply(&query, ctx, MembershipResponse::Applied { commit_epoch }).await
}

#[tracing::instrument(skip(ctx, query), fields(key_expression = %ctx.key_expr))]
async fn remove(query: Query, ctx: &mut OperationContext<'_>, proposal: Vec<u8>) -> Result<()> {
    let protocol_message = match decode_protocol_message(&proposal) {
        Ok(message) => message,
        Err(err) => {
            tracing::warn!(error = %err, "invalid remove request message type");
            return reply(
                &query,
                ctx,
                MembershipResponse::Rejected {
                    reason: err.to_string(),
                },
            )
            .await;
        }
    };

    let own_leaf_index = ctx.group.own_leaf_index().await;
    if let ProtocolMessage::PublicMessage(ref public_message) = protocol_message
        && public_message.sender() == &Sender::Member(own_leaf_index)
    {
        return local_remove(query, ctx, proposal).await;
    }

    let processed_message = match ctx
        .group
        .process_message(ctx.session.provider(), protocol_message)
        .await
    {
        Ok(message) => message,
        Err(err) => {
            if ctx.group.has_pending_commit().await {
                tracing::debug!(error = %err, "falling back to local pending remove commit");
                return local_remove(query, ctx, proposal).await;
            }

            tracing::warn!(error = %err, "failed to process remove request");
            return reply(
                &query,
                ctx,
                MembershipResponse::Rejected {
                    reason: err.to_string(),
                },
            )
            .await;
        }
    };

    let Sender::Member(sender_index) = processed_message.sender() else {
        tracing::warn!("remove request sender was not a group member");
        return reply(
            &query,
            ctx,
            MembershipResponse::Rejected {
                reason: "expected remove request from a member".to_string(),
            },
        )
        .await;
    };
    let sender_index = *sender_index;

    let Some((credential_identity, signature_key)) =
        ctx.group.member_auth_material(sender_index).await
    else {
        tracing::warn!(sender = %sender_index, "remove request sender was not found");
        return reply(
            &query,
            ctx,
            MembershipResponse::Rejected {
                reason: "remove request sender was not found".to_string(),
            },
        )
        .await;
    };

    let remove_context = AuthContext {
        key_expr: ctx.key_expr.clone(),
        credential_identity,
        signature_key,
        key_package_hash: None,
        auth_data: Vec::new(),
        operation: AuthOperation::Remove,
    };

    if let Err(err) = ctx.authentication_service.authorize(&remove_context).await {
        tracing::warn!(error = %err, "remove authorization failed");
        return reply(
            &query,
            ctx,
            MembershipResponse::Rejected {
                reason: err.to_string(),
            },
        )
        .await;
    }

    let ProcessedMessageContent::StagedCommitMessage(commit) = processed_message.into_content()
    else {
        return reply(
            &query,
            ctx,
            MembershipResponse::Rejected {
                reason: "expected staged commit message".to_string(),
            },
        )
        .await;
    };

    if let Err(err) = ctx
        .group
        .merge_staged_commit(ctx.session.provider(), *commit)
        .await
    {
        tracing::warn!(error = %err, "failed to merge staged remove commit");
        return reply(
            &query,
            ctx,
            MembershipResponse::Rejected {
                reason: err.to_string(),
            },
        )
        .await;
    }

    let commit_epoch = match publish_commit(ctx, &proposal).await {
        Ok(commit_epoch) => commit_epoch,
        Err(err) => {
            tracing::warn!(error = %err, "failed to publish remove commit");
            return reply(
                &query,
                ctx,
                MembershipResponse::Rejected {
                    reason: err.to_string(),
                },
            )
            .await;
        }
    };

    tracing::debug!("replying to remove request with ack");
    reply(&query, ctx, MembershipResponse::Applied { commit_epoch }).await
}

async fn local_remove(
    query: Query,
    ctx: &mut OperationContext<'_>,
    payload: Vec<u8>,
) -> Result<()> {
    let own_leaf_index = ctx.group.own_leaf_index().await;
    let Some((credential_identity, signature_key)) =
        ctx.group.member_auth_material(own_leaf_index).await
    else {
        return reply(
            &query,
            ctx,
            MembershipResponse::Rejected {
                reason: "remove request sender was not found".to_string(),
            },
        )
        .await;
    };

    let remove_context = AuthContext {
        key_expr: ctx.key_expr.clone(),
        credential_identity,
        signature_key,
        key_package_hash: None,
        auth_data: Vec::new(),
        operation: AuthOperation::Remove,
    };

    if let Err(err) = ctx.authentication_service.authorize(&remove_context).await {
        tracing::warn!(error = %err, "remove authorization failed");
        return reply(
            &query,
            ctx,
            MembershipResponse::Rejected {
                reason: err.to_string(),
            },
        )
        .await;
    }

    let commit_epoch = match publish_commit(ctx, &payload).await {
        Ok(commit_epoch) => commit_epoch,
        Err(err) => {
            tracing::warn!(error = %err, "failed to publish remove commit");
            return reply(
                &query,
                ctx,
                MembershipResponse::Rejected {
                    reason: err.to_string(),
                },
            )
            .await;
        }
    };

    tracing::debug!("replying to local remove request with ack");
    reply(&query, ctx, MembershipResponse::Applied { commit_epoch }).await
}
