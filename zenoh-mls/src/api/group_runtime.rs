//! Per-group runtime state owned by an [`MlsSession`](crate::MlsSession).

use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};
use std::time::Duration;

use tokio::sync::Mutex;
use zenoh::handlers::fifo;
use zenoh::key_expr::OwnedKeyExpr;
use zenoh::pubsub::Subscriber;
use zenoh::sample::Sample;

use crate::{
    AuthService, MlsSession,
    error::Result,
    membership::{commit_sync::CommitSync, leave::request_leave, service::MembershipService},
    mls::group::GroupState,
};

/// Internal state for one MLS-enabled key expression.
///
/// A `GroupRuntime` keeps together the local group state, background workers,
/// and local handle reference count for a single key expression.
pub(crate) struct GroupRuntime {
    key_expr: OwnedKeyExpr,
    group: GroupState,
    local_refs: AtomicUsize,
    membership_service: Mutex<Option<MembershipService>>,
    commit_sync: Mutex<Option<CommitSync>>,
}

impl GroupRuntime {
    /// Creates runtime state for a single local MLS group.
    pub(crate) fn new(key_expr: OwnedKeyExpr, group: GroupState) -> Self {
        Self {
            key_expr,
            group,
            local_refs: AtomicUsize::new(0),
            membership_service: Mutex::new(None),
            commit_sync: Mutex::new(None),
        }
    }

    /// Returns the key expression this runtime is bound to.
    pub(crate) fn key_expr(&self) -> &OwnedKeyExpr {
        &self.key_expr
    }

    /// Returns the local MLS group state.
    pub(crate) fn group(&self) -> &GroupState {
        &self.group
    }

    /// Increments the number of local publishers/subscribers using the group.
    pub(crate) fn retain_local(&self) {
        self.local_refs.fetch_add(1, Ordering::SeqCst);
    }

    /// Releases one local handle and leaves the group when the last one drops.
    ///
    /// Returns `true` when this runtime should be removed from the session map.
    pub(crate) async fn release_local(&self, session: &MlsSession) -> Result<bool> {
        let previous = self.local_refs.load(Ordering::SeqCst);
        if previous == 0 {
            return Ok(false);
        }

        if self.local_refs.fetch_sub(1, Ordering::SeqCst) != 1 {
            return Ok(false);
        }

        let members = self.group.members().await;
        if members.len() > 1 {
            request_leave(session, &self.key_expr).await?;
        }

        self.abort_background_tasks().await;
        Ok(true)
    }

    /// Stops any background workers associated with this runtime.
    pub(crate) async fn disable(&self) {
        self.abort_background_tasks().await;
    }

    /// Starts commit synchronization if it is not already running.
    pub(crate) async fn spawn_commit_sync(
        &self,
        session: &MlsSession,
        subscriber: Subscriber<fifo::FifoChannelHandler<Sample>>,
    ) -> Result<()> {
        let mut worker = self.commit_sync.lock().await;
        if worker.is_none() {
            *worker = Some(CommitSync::spawn(session.clone(), &self.key_expr, subscriber).await?);
        }
        Ok(())
    }

    /// Starts the membership service if it is not already running.
    ///
    /// The supplied authentication service is forwarded to the per-group
    /// membership worker and used to authorize incoming join requests.
    pub(crate) async fn spawn_membership_service(
        &self,
        session: &MlsSession,
        authentication_service: Arc<dyn AuthService>,
        max_commit_history: usize,
        batch_grace_period: Duration,
        max_batch_size: usize,
    ) -> Result<()> {
        let mut worker = self.membership_service.lock().await;
        if worker.is_none() {
            *worker = Some(
                MembershipService::spawn(
                    session.clone(),
                    &self.key_expr,
                    authentication_service,
                    max_commit_history,
                    batch_grace_period,
                    max_batch_size,
                )
                .await?,
            );
        }
        Ok(())
    }

    /// Aborts all per-group background workers.
    async fn abort_background_tasks(&self) {
        if let Some(service) = self.membership_service.lock().await.take() {
            service.abort();
        }

        if let Some(worker) = self.commit_sync.lock().await.take() {
            worker.abort();
        }
    }
}
