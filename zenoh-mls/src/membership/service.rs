//! Membership service for managing MLS group membership over Zenoh.
//!
//! This module provides the [`MembershipService`] type, which owns the
//! membership control queryable for a group. Join, leave, update, and remove
//! requests are received on `{key_expr}/mls/membership`. Commit-history
//! requests are served from `{key_expr}/mls/commits/history`. Membership
//! operations are queued briefly and then committed in a single MLS commit.

use std::sync::Arc;
use std::time::Duration;

use tokio::task::JoinHandle;
use zenoh::key_expr::OwnedKeyExpr;
use zenoh::query::Query;

use crate::AuthService;
use crate::api::session::MlsSession;
use crate::error::{Error, Result};
use crate::membership::batch::MembershipBatch;
use crate::membership::history::CommitHistory;
use crate::membership::protocol::MlsKeyExpr;

mod requests;

/// Manages group membership changes and welcome message distribution.
///
/// The `MembershipService` monitors a group's membership and commit-history
/// queryables:
///
/// 1. `Join` requests decode and authorize key packages, then add accepted
///    members in the next batch commit.
/// 2. `Leave`, `Update`, and `Remove` requests validate and queue standalone
///    MLS proposals for the next batch commit.
/// 3. `Remove` requests additionally authorize the proposing member through the
///    configured [`AuthService`](crate::AuthService).
/// 4. The batch worker publishes queued standalone proposals first, publishes
///    the single commit covering the batch, and replies to all waiting queries.
/// 5. `CommitHistory` requests return the stored proposal/commit messages
///    needed by lagging members to advance from a prior epoch, or report that
///    the history is not available.
///
/// The service acts as a group manager. In a production
/// deployment, this role could be centralized (single service per group) or
/// distributed (multiple services with consensus).
pub(crate) struct MembershipService {
    /// Handle for the spawned membership task.
    task_handle: JoinHandle<()>,
    batch: MembershipBatch,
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
        batch_grace_period: Duration,
        max_batch_size: usize,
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

        let key_expr = key_expr.to_owned();
        let batch = MembershipBatch::spawn(
            session.clone(),
            group.clone(),
            key_expr.clone(),
            authentication_service.clone(),
            batch_grace_period,
            max_batch_size,
        )?;
        let batch_sender = batch.sender();
        let commit_history = CommitHistory::new(max_commit_history);

        let task_handle = tokio::spawn(async move {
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

                let result = match operation {
                    MlsQuery::Membership(query) => requests::handle(query, &batch_sender).await,
                    MlsQuery::CommitHistory(query) => {
                        let mls_key_expr = MlsKeyExpr::new(&key_expr);
                        commit_history
                            .handle_query(query, &key_expr, &mls_key_expr, &group)
                            .await
                    }
                };

                if let Err(err) = result {
                    tracing::error!(
                        key_expression = %key_expr,
                        error = %err,
                        "membership request failed"
                    );
                }
            }
        });

        Ok(Self { task_handle, batch })
    }

    /// Aborts the background task that serves membership queries.
    pub(crate) fn abort(self) {
        self.task_handle.abort();
        self.batch.abort();
    }
}
