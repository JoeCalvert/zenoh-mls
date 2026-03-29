use std::time::Duration;

use openmls::{
    group::{MlsGroupJoinConfig, StagedWelcome},
    prelude::{DeserializeBytes, MlsMessageBodyIn, MlsMessageIn, Welcome},
};
use zenoh::key_expr::OwnedKeyExpr;

use crate::membership::membership_service::MembershipRequest;
use crate::transport::keyexprs::MlsKeyExpr;
use crate::{Error, MlsSession, Result, mls::group::ZenohMlsGroup};
use openmls::prelude::tls_codec::Serialize;

enum WelcomeQueryResult {
    Welcome(Welcome),
    NoGroup,
}

/// Joins an existing group or creates a new one.
///
/// This method implements the join-or-create logic:
/// 1. Check if group already exists locally
/// 2. If not, request a welcome message from existing members
/// 3. If no welcome received, create a new group
///
/// # Arguments
///
/// * `key_expr` - The key expression identifying the group
///
/// # Returns
///
/// The joined or created `ZenohMlsGroup`.
///
/// # Errors
///
/// Returns an error if:
/// - Welcome request fails
/// - Group creation fails
/// - Joining from welcome fails
#[tracing::instrument(skip(session), fields(key_expression = %key_expr))]
pub(crate) async fn join_or_create_group(
    session: &MlsSession,
    key_expr: &OwnedKeyExpr,
) -> Result<ZenohMlsGroup> {
    tracing::debug!("checking if alerady joined group");
    if let Some(group) = session.groups().get(key_expr).await {
        return Ok(group);
    }

    tracing::debug!("trying to join group");
    match query_for_welcome(session, key_expr, Duration::from_secs(1)).await? {
        WelcomeQueryResult::Welcome(welcome) => join_group(session, key_expr, welcome).await,
        WelcomeQueryResult::NoGroup => {
            tracing::debug!("group does not exist, creating group...");

            let mls_group =
                ZenohMlsGroup::create_mls_group(session.provider(), session.identity())?;
            let group = ZenohMlsGroup::new(key_expr.to_owned(), mls_group)?;

            //self.publish_group_existence(key_expr).await?;

            session
                .groups()
                .insert(key_expr.to_owned(), group.clone())
                .await;

            Ok(group)
        }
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
/// `Ok(Some(welcome))` if a welcome was received,
/// `Ok(None)` if timed out (no existing group),
/// `Err(...)` if an error occurred.
#[tracing::instrument(skip(session), fields(key_expression = %key_expr))]
async fn query_for_welcome(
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
        .await?;

    if let Ok(reply) = replies.recv_async().await {
        match reply.result() {
            Ok(sample) => {
                let payload = sample.payload().to_bytes();

                let (mls_message, _remaining): (MlsMessageIn, &[u8]) =
                    MlsMessageIn::tls_deserialize_bytes(&payload)
                        .map_err(Error::TlsDeserialization)?;

                let welcome = match mls_message.extract() {
                    MlsMessageBodyIn::Welcome(welcome) => welcome,
                    _ => {
                        return Err(Error::UnexpectedMessageType("Expected Welcome".to_string()));
                    }
                };

                return Ok(WelcomeQueryResult::Welcome(welcome));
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

/// Joins a group from a welcome message.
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
pub(crate) async fn join_group(
    session: &MlsSession,
    key_expr: &OwnedKeyExpr,
    welcome: Welcome,
) -> Result<ZenohMlsGroup> {
    let staged_welcome = StagedWelcome::new_from_welcome(
        session.provider(),
        &MlsGroupJoinConfig::default(),
        welcome,
        None,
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
