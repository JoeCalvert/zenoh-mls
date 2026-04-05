use std::time::Duration;

use openmls::{
    group::{MlsGroupJoinConfig, StagedWelcome},
    prelude::{DeserializeBytes, MlsMessageBodyIn, MlsMessageIn, RatchetTreeIn, Welcome},
};
use zenoh::{key_expr::OwnedKeyExpr, sample::Locality};

use crate::membership::membership_service::{JoinRequest, JoinResponse};
use crate::transport::keyexprs::MlsKeyExpr;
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
) -> Result<GroupState> {
    tracing::debug!("checking if we are already part of the group...");
    if let Some(group) = session.get_group(key_expr).await {
        return Ok(group);
    }

    tracing::debug!("trying to join group");
    match query_for_welcome(session, key_expr, auth_data, session.join_query_timeout()).await? {
        WelcomeQueryResult::Welcome(welcome, ratchet_tree) => {
            get_group_from_welcome(session, key_expr, welcome, ratchet_tree).await
        }
        WelcomeQueryResult::NoGroup => Err(Error::GroupNotFound(format!(
            "No existing group found for {}.",
            key_expr
        ))),
    }
}

/// Query the group's join endpoint in order to get a Welcome.
///
/// Sends a serialized [`JoinRequest`] containing the local `KeyPackage` and
/// application auth payload to `{key_expr}/mls/join`.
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
        .key_package()
        .tls_serialize_detached()
        .map_err(Error::TlsSerialization)?;

    let payload = postcard::to_stdvec(&JoinRequest {
        key_package: key_package_bytes,
        auth_data: auth_data.to_vec(),
    })
    .map_err(|err| Error::UnexpectedMessageType(err.to_string()))?;

    tracing::debug!("sending query with KeyPackage to mls/join");
    let replies = session
        .inner()
        .get(mls_keyexpr.join()?)
        .payload(payload)
        .target(zenoh::query::QueryTarget::BestMatching)
        .allowed_destination(Locality::Remote)
        .timeout(timeout_duration)
        .await?;

    if let Ok(reply) = replies.recv_async().await {
        match reply.result() {
            Ok(sample) => {
                let payload = sample.payload().to_bytes();
                let join_response: JoinResponse = postcard::from_bytes(&payload)
                    .map_err(|err| Error::UnexpectedMessageType(err.to_string()))?;

                match join_response {
                    JoinResponse::Welcome(payload) => {
                        let (mls_message, ratchet_tree): (MlsMessageIn, RatchetTreeIn) =
                            <(MlsMessageIn, RatchetTreeIn)>::tls_deserialize_exact_bytes(&payload)
                                .map_err(Error::TlsDeserialization)?;

                        let welcome = match mls_message.extract() {
                            MlsMessageBodyIn::Welcome(welcome) => welcome,
                            _ => {
                                return Err(Error::UnexpectedMessageType(
                                    "Expected Welcome".to_string(),
                                ));
                            }
                        };

                        return Ok(WelcomeQueryResult::Welcome(welcome, ratchet_tree));
                    }
                    JoinResponse::Denied(reason) => {
                        return Err(Error::AuthorizationDenied(reason));
                    }
                }
            }
            Err(err) => {
                let error_payload = err.payload().to_bytes();
                let error_message = String::from_utf8_lossy(&error_payload);
                let error_message = error_message.trim();
                let message = if error_message.is_empty() {
                    format!("Join query failed: {}", err)
                } else {
                    format!("Join query failed: {}", error_message)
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
/// constructs the MLS group and stores it.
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
async fn get_group_from_welcome(
    session: &MlsSession,
    _key_expr: &OwnedKeyExpr,
    welcome: Welcome,
    ratchet_tree: RatchetTreeIn,
) -> Result<GroupState> {
    let staged_welcome = StagedWelcome::new_from_welcome(
        session.provider(),
        &MlsGroupJoinConfig::default(),
        welcome,
        Some(ratchet_tree),
    )?;

    let mls_group = staged_welcome
        .into_group(session.provider())
        .map_err(Error::GroupFromStagedWelcome)?;

    GroupState::new(mls_group)
}
