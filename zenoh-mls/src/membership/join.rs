use std::time::Duration;

use openmls::{
    group::{MlsGroupJoinConfig, StagedWelcome},
    prelude::{
        DeserializeBytes, MlsMessageBodyIn, MlsMessageIn, ProcessedMessageContent, RatchetTreeIn,
        Welcome,
    },
};
use zenoh::{handlers::fifo, key_expr::OwnedKeyExpr, pubsub::Subscriber, sample::Sample};

use crate::membership::protocol::{
    MembershipRequest, MembershipResponse, MlsKeyExpr, decode_protocol_message,
};
use crate::{Error, MlsSession, Result, mls::group::GroupState};
use openmls::prelude::tls_codec::Serialize;

pub(crate) enum WelcomeQueryResult {
    Welcome(Welcome, RatchetTreeIn),
    NoGroup,
}

/// Joins a pre-existing MLS group.
///
/// 1. Check if group already exists locally
/// 2. If not, request a welcome message from existing members
///
/// # Arguments
///
/// * `key_expr` - The key expression identifying the group
///
/// # Returns
///
/// The joined [`GroupState`].
///
/// # Errors
///
/// Returns an error if:
/// - Welcome request fails
/// - Joining from welcome fails
/// - No existing group is available for `key_expr`
#[tracing::instrument(skip(session), fields(key_expression = %key_expr))]
pub(crate) async fn join_group(
    session: &MlsSession,
    key_expr: &OwnedKeyExpr,
    auth_data: &[u8],
    commit_subscriber: &Subscriber<fifo::FifoChannelHandler<Sample>>,
) -> Result<GroupState> {
    tracing::debug!("checking if we are already part of the group...");
    if let Some(group) = session.get_group(key_expr).await {
        return Ok(group);
    }

    tracing::debug!("trying to join group");
    match query_for_welcome(session, key_expr, auth_data, session.join_query_timeout()).await? {
        WelcomeQueryResult::Welcome(welcome, ratchet_tree) => {
            get_group_from_welcome(session, key_expr, welcome, ratchet_tree, commit_subscriber)
                .await
        }
        WelcomeQueryResult::NoGroup => Err(Error::GroupNotFound(format!(
            "No existing group found for {key_expr}.",
        ))),
    }
}

/// Query the group's join endpoint in order to get a Welcome.
///
/// Sends a serialized [`MembershipRequest::Join`] containing the local `KeyPackage` and
/// application auth payload to `{key_expr}/mls/membership`.
/// If a membership service is listening for the key expression and authorizes
/// the request, it returns the corresponding Welcome.
///
/// # Arguments
///
/// * `key_expr` - The key expression identifying the group
/// * `timeout_duration` - How long to wait for a welcome message
///
/// # Returns
///
/// `Ok(WelcomeQueryResult::Welcome(_))` if a welcome was received,
/// `Ok(WelcomeQueryResult::NoGroup)` if the query timed out without a reply,
/// `Err(...)` if an error occurred.
#[tracing::instrument(skip(session), fields(key_expression = %key_expr))]
pub(crate) async fn query_for_welcome(
    session: &MlsSession,
    key_expr: &OwnedKeyExpr,
    auth_data: &[u8],
    timeout_duration: Duration,
) -> Result<WelcomeQueryResult> {
    let mls_keyexpr = MlsKeyExpr::new(key_expr);
    let key_package_bytes = session
        .identity()
        .create_key_package(session.provider(), session.ciphersuite())?
        .tls_serialize_detached()
        .map_err(Error::TlsSerialization)?;

    let payload = postcard::to_stdvec(&MembershipRequest::Join {
        key_package: key_package_bytes,
        auth_data: auth_data.to_vec(),
    })
    .map_err(|err| Error::UnexpectedMessageType(err.to_string()))?;

    tracing::debug!("sending join request to membership service");
    let replies = session
        .inner()
        .get(mls_keyexpr.membership()?)
        .payload(payload)
        .timeout(timeout_duration)
        .await?;

    if let Ok(reply) = replies.recv_async().await {
        match reply.result() {
            Ok(sample) => {
                let payload = sample.payload().to_bytes();
                let response: MembershipResponse = postcard::from_bytes(&payload)
                    .map_err(|err| Error::UnexpectedMessageType(err.to_string()))?;

                match response {
                    MembershipResponse::Joined {
                        welcome,
                        ratchet_tree,
                        ..
                    } => {
                        let mls_message = MlsMessageIn::tls_deserialize_exact_bytes(&welcome)
                            .map_err(Error::TlsDeserialization)?;
                        let ratchet_tree =
                            RatchetTreeIn::tls_deserialize_exact_bytes(&ratchet_tree)
                                .map_err(Error::TlsDeserialization)?;

                        let MlsMessageBodyIn::Welcome(welcome) = mls_message.extract() else {
                            return Err(Error::UnexpectedMessageType(
                                "Expected Welcome".to_string(),
                            ));
                        };

                        return Ok(WelcomeQueryResult::Welcome(welcome, ratchet_tree));
                    }
                    MembershipResponse::Rejected { reason } => {
                        return Err(Error::AuthorizationDenied(reason));
                    }
                    MembershipResponse::Applied { .. } => {
                        return Err(Error::UnexpectedMessageType(
                            "Expected Joined membership response".to_string(),
                        ));
                    }
                }
            }
            Err(err) => {
                let error_payload = err.payload().to_bytes();
                let error_message = String::from_utf8_lossy(&error_payload);
                let error_message = error_message.trim();
                let message = if error_message.is_empty() {
                    format!("Join query failed: {err}",)
                } else {
                    format!("Join query failed: {error_message}",)
                };

                return Err(Error::UnexpectedMessageType(message));
            }
        }
    }

    Ok(WelcomeQueryResult::NoGroup)
}

/// Gets a group from a welcome message.
///
/// Creates a staged welcome from the welcome message, then
/// constructs the MLS group and catches it up with any commits published
/// before the welcome reply was received.
///
/// # Arguments
///
/// * `key_expr` - The key expression identifying the group
/// * `welcome` - The welcome message from the membership service
///
/// # Returns
///
/// The joined [`GroupState`].
///
/// # Errors
///
/// Returns an error if:
/// - Staged welcome creation fails
/// - Group construction fails
/// - Post-welcome commit catch-up fails
async fn get_group_from_welcome(
    session: &MlsSession,
    key_expr: &OwnedKeyExpr,
    welcome: Welcome,
    ratchet_tree: RatchetTreeIn,
    commit_subscriber: &Subscriber<fifo::FifoChannelHandler<Sample>>,
) -> Result<GroupState> {
    let staged_welcome = StagedWelcome::build_from_welcome(
        session.provider(),
        &MlsGroupJoinConfig::default(),
        welcome,
    )?
    .with_ratchet_tree(ratchet_tree)
    .replace_old_group()
    .build()?;

    let group = staged_welcome
        .into_group(session.provider())
        .map_err(Error::GroupFromStagedWelcome)?;
    let group = GroupState::new(group)?;

    replay_buffered_commits(session, key_expr, &group, commit_subscriber).await?;

    Ok(group)
}

/// Replays commits buffered by the commit subscriber during the join query.
///
/// The subscriber is declared before the welcome is requested. Once the
/// welcome has been converted into a local group, any queued commits are
/// applied in epoch order. Commits older than the freshly joined epoch are
/// already reflected in the welcome and are skipped.
async fn replay_buffered_commits(
    session: &MlsSession,
    key_expr: &OwnedKeyExpr,
    group: &GroupState,
    commit_subscriber: &Subscriber<fifo::FifoChannelHandler<Sample>>,
) -> Result<()> {
    let mut commits = Vec::new();

    while let Some(sample) = commit_subscriber
        .try_recv()
        .map_err(Error::ZenohRecvAsync)?
    {
        let payload = sample.payload().to_bytes();
        let protocol_message = decode_protocol_message(&payload)?;
        let epoch = protocol_message.epoch().as_u64();
        commits.push((epoch, protocol_message));
    }

    commits.sort_by_key(|(epoch, _)| *epoch);

    for (commit_epoch, protocol_message) in commits {
        let current_epoch = group.epoch().await;

        if commit_epoch < current_epoch {
            tracing::debug!(
                key_expression = %key_expr,
                commit_epoch,
                current_epoch,
                "skipping buffered commit already reflected in welcome"
            );
            continue;
        }

        if commit_epoch > current_epoch {
            return Err(Error::UnexpectedMessageType(format!(
                "buffered commit for epoch {commit_epoch} cannot be applied at local epoch {current_epoch}"
            )));
        }

        replay_commit(session, group, protocol_message).await?;
    }

    Ok(())
}

async fn replay_commit(
    session: &MlsSession,
    group: &GroupState,
    protocol_message: openmls::prelude::ProtocolMessage,
) -> Result<()> {
    let processed_message = group
        .process_message(session.provider(), protocol_message)
        .await?;

    match processed_message.into_content() {
        ProcessedMessageContent::ProposalMessage(proposal) => {
            group
                .store_pending_proposal(session.provider(), *proposal)
                .await?;
        }
        ProcessedMessageContent::StagedCommitMessage(commit) => {
            if commit.self_removed() {
                return Err(Error::UnexpectedMessageType(
                    "post-welcome catch-up removed local member".to_string(),
                ));
            }

            group
                .merge_staged_commit(session.provider(), *commit)
                .await?;
        }
        _ => {
            return Err(Error::UnexpectedMessageType(
                "Expected ProposalMessage or StagedCommitMessage".to_string(),
            ));
        }
    }

    Ok(())
}
