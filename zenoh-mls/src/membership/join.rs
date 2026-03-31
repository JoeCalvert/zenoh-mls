use std::time::Duration;

use openmls::{
    group::{MlsGroupJoinConfig, StagedWelcome},
    prelude::{DeserializeBytes, MlsMessageBodyIn, MlsMessageIn, RatchetTreeIn, Welcome},
    treesync::RatchetTree,
};
use zenoh::key_expr::OwnedKeyExpr;

use crate::membership::membership_service::MembershipRequest;
use crate::transport::keyexprs::MlsKeyExpr;
use crate::{Error, MlsSession, Result, mls::group::ZenohMlsGroup};
use openmls::prelude::tls_codec::Serialize;

pub(crate) enum WelcomeQueryResult {
    Welcome(Welcome, RatchetTreeIn),
    NoGroup,
}

struct JoinResponse {
    welcome: Welcome,
    ratchet_tree: RatchetTree,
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
/// The joined `ZenohMlsGroup`.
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
) -> Result<ZenohMlsGroup> {
    tracing::debug!("checking if we are already part of the group...");
    if let Some(group) = session.groups().get(key_expr).await {
        return Ok(group);
    }

    tracing::debug!("trying to join group");
    match query_for_welcome(session, key_expr, Duration::from_secs(1)).await? {
        WelcomeQueryResult::Welcome(welcome, ratchet_tree) => {
            get_group_from_welcome(session, key_expr, welcome, ratchet_tree).await
        }
        WelcomeQueryResult::NoGroup => Err(Error::GroupNotFound(format!(
            "No existing group found for {}.",
            key_expr
        ))),
    }
}

/// Query the group's membership endpoint in order to get a Welcome.
///
/// Sends a serialized [`MembershipRequest::Join`] to
/// `{key_expr}/mls/membership`. If a coordinator is listening for the key
/// expression, it should return the corresponding Welcome.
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
    timeout_duration: Duration,
) -> Result<WelcomeQueryResult> {
    let mls_keyexpr = MlsKeyExpr::new(key_expr);
    let key_package_bytes = session
        .identity()
        .key_package()
        .tls_serialize_detached()
        .map_err(Error::TlsSerialization)?;
    let payload = MembershipRequest::Join(key_package_bytes).encode();

    tracing::debug!("sending query with KeyPackage to mls/membership");
    let replies = session
        .inner()
        .get(mls_keyexpr.membership()?)
        .payload(payload)
        .timeout(timeout_duration)
        .target(zenoh::query::QueryTarget::BestMatching)
        .await?;

    if let Ok(reply) = replies.recv_async().await {
        match reply.result() {
            Ok(sample) => {
                let payload = sample.payload().to_bytes();

                let (mls_message, ratchet_tree): (MlsMessageIn, RatchetTreeIn) =
                    <(MlsMessageIn, RatchetTreeIn)>::tls_deserialize_exact_bytes(&payload)
                        .map_err(Error::TlsDeserialization)?;

                let welcome = match mls_message.extract() {
                    MlsMessageBodyIn::Welcome(welcome) => welcome,
                    _ => {
                        return Err(Error::UnexpectedMessageType("Expected Welcome".to_string()));
                    }
                };

                return Ok(WelcomeQueryResult::Welcome(welcome, ratchet_tree));
            }
            Err(err) => {
                return Err(Error::UnexpectedMessageType(format!(
                    "Join query failed: {}",
                    err
                )));
            }
        }
    }

    Ok(WelcomeQueryResult::NoGroup)
}

/// Gets a group from a welcome message.
///
/// Creates a staged welcome from the welcome message, then
/// constructs the MLS group and stores it.
///
/// # Arguments
///
/// * `key_expr` - The key expression identifying the group
/// * `welcome` - The welcome message from the membership service
///
/// # Returns
///
/// The joined `ZenohMlsGroup`.
///
/// # Errors
///
/// Returns an error if:
/// - Staged welcome creation fails
/// - Group construction fails
async fn get_group_from_welcome(
    session: &MlsSession,
    key_expr: &OwnedKeyExpr,
    welcome: Welcome,
    ratchet_tree: RatchetTreeIn,
) -> Result<ZenohMlsGroup> {
    let staged_welcome = StagedWelcome::new_from_welcome(
        session.provider(),
        &MlsGroupJoinConfig::default(),
        welcome,
        Some(ratchet_tree.into()),
    )?;

    let mls_group = staged_welcome
        .into_group(session.provider())
        .map_err(Error::GroupFromStagedWelcome)?;

    let group = ZenohMlsGroup::new(key_expr.clone(), mls_group)?;
    session
        .groups()
        .insert(key_expr.to_owned(), group.clone())
        .await;
    Ok(group)
}
