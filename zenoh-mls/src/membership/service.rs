//! Membership service for managing MLS group membership over Zenoh.
//!
//! This module provides the [`MembershipService`] type, which owns the
//! membership control queryable for a group. Join, leave, update, and remove
//! requests are received on `{key_expr}/mls/membership`. Commit-history
//! requests are served from `{key_expr}/mls/commits/history`. These requests
//! are translated into MLS operations by the membership service and propagated
//! to the rest of the group through commits when applicable.

use std::sync::Arc;

use tokio::task::JoinHandle;
use zenoh::key_expr::OwnedKeyExpr;
use zenoh::query::Query;

use crate::AuthService;
use crate::api::session::MlsSession;
use crate::error::{Error, Result};
use crate::membership::history::CommitHistory;
use crate::membership::protocol::MlsKeyExpr;
use crate::mls::group::GroupState;

mod requests;

/// Manages group membership changes and welcome message distribution.
///
/// The `MembershipService` monitors a group's membership and commit-history
/// queryables:
///
/// 1. `Join` requests decode the join payload, authorize it through the
///    configured [`AuthService`](crate::AuthService), add the new member,
///    publish the resulting commit, and return the welcome message in the
///    query reply.
/// 2. `Leave` requests authenticate the leaving member, create a membership
///    service remove commit for that member, publish the commit, and reply
///    with an ack.
/// 3. `Update` requests validate the sender's self-update commit, merge it
///    into the membership service's group state, publish it, and reply with an
///    ack.
/// 4. `Remove` requests validate the sender's remove commit, authorize the
///    sender through the configured [`AuthService`](crate::AuthService), merge
///    it into the membership service's group state, publish it, and reply with
///    an ack.
/// 5. `CommitHistory` requests return the stored commits needed by lagging
///    members to advance from a prior epoch, or report that the history is not
///    available.
///
/// The service acts as a group manager. In a production
/// deployment, this role could be centralized (single service per group) or
/// distributed (multiple services with consensus).
pub(crate) struct MembershipService {
    /// Handle for the spawned membership task.
    task_handle: JoinHandle<()>,
}

/// Shared state reused while handling a single membership-service query.
pub(super) struct OperationContext<'a> {
    pub(super) session: &'a MlsSession,
    pub(super) group: &'a GroupState,
    pub(super) key_expr: &'a OwnedKeyExpr,
    pub(super) mls_key_expr: MlsKeyExpr<'a>,
    pub(super) authentication_service: &'a dyn AuthService,
    pub(super) commit_history: &'a mut CommitHistory,
}

/// Query variants served by the membership service.
enum MlsQuery {
    Membership(Query),
    CommitHistory(Query),
}

impl MembershipService {
    /// Spawns a new membership service for the given session and key expression.
    ///
    /// The service will:
    /// - Declare the membership and commit-history queryables at
    ///   `{key_expr}/mls/membership` and `{key_expr}/mls/commits/history`
    /// - Process join, leave, update, remove, and commit-history requests
    /// - Authorize join and remove requests with the supplied authentication service
    /// - Publish the resulting commits and welcome messages
    ///
    /// # Arguments
    ///
    /// * `session` - The MLS session containing group state
    /// * `key_expr` - The key expression identifying the group
    ///
    /// # Errors
    ///
    /// Returns an error if:
    /// - The group is not found in the session
    /// - Queryable declaration fails
    #[tracing::instrument(skip(session, authentication_service), fields(key_expression = %key_expr))]
    pub async fn spawn(
        session: MlsSession,
        key_expr: &OwnedKeyExpr,
        authentication_service: Arc<dyn AuthService>,
        max_commit_history: usize,
    ) -> Result<Self> {
        tracing::debug!("spawning membership service...");
        let group = session
            .get_group(key_expr)
            .await
            .ok_or(Error::GroupNotFound(
                format!("Group {key_expr} not found.",),
            ))?;

        let mls_key_expr = MlsKeyExpr::new(key_expr);

        tracing::debug!("declaring queryables for membership operations and commit history...");

        let membership_queryable = session
            .inner()
            .declare_queryable(mls_key_expr.membership()?)
            .complete(true)
            .await?;

        let commit_history_queryable = session
            .inner()
            .declare_queryable(mls_key_expr.commit_history()?)
            .complete(true)
            .await?;

        let session = session.clone();
        let group = group.clone();
        let key_expr = key_expr.to_owned();
        let auth_service = authentication_service.clone();
        let mut commit_history = CommitHistory::new(max_commit_history);

        let task_handle = tokio::spawn(async move {
            let mls_key_expr = MlsKeyExpr::new(&key_expr);
            loop {
                let operation = tokio::select! {
                    membership_result = membership_queryable.recv_async() => {
                        match membership_result {
                            Ok(query) => MlsQuery::Membership(query),
                            Err(err) => {
                                tracing::debug!(key_expression = %key_expr, error = %err, "join queryable closed");
                                break;
                            }
                        }
                    }
                    commit_history_result = commit_history_queryable.recv_async() => {
                        match commit_history_result {
                            Ok(query) => MlsQuery::CommitHistory(query),
                            Err(err) => {
                                tracing::debug!(key_expression = %key_expr, error = %err, "commit history queryable closed");
                                break;
                            }
                        }
                    }
                };

                let mut ctx = OperationContext {
                    session: &session,
                    group: &group,
                    key_expr: &key_expr,
                    mls_key_expr: mls_key_expr.clone(),
                    authentication_service: auth_service.as_ref(),
                    commit_history: &mut commit_history,
                };
                if let Err(err) = operation.handle(&mut ctx).await {
                    tracing::error!(
                        key_expression = %key_expr,
                        error = %err,
                        "membership request failed"
                    );
                }
            }
        });

        Ok(Self { task_handle })
    }

    /// Aborts the background task that serves membership queries.
    pub(crate) fn abort(self) {
        self.task_handle.abort();
    }
}

impl MlsQuery {
    async fn handle(self, ctx: &mut OperationContext<'_>) -> Result<()> {
        match self {
            Self::Membership(query) => requests::handle(query, ctx).await,
            Self::CommitHistory(query) => {
                ctx.commit_history
                    .handle_query(query, ctx.key_expr, &ctx.mls_key_expr, ctx.group)
                    .await
            }
        }
    }
}
