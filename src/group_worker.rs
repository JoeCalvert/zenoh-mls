use tokio::task::JoinHandle;
use zenoh::key_expr::KeyExpr;

use crate::ZenohMlsError;
use crate::error::Result;
use crate::session::MlsSession;

pub struct GroupWorker {
    session: MlsSession,
    task_handle: JoinHandle<()>,
}

// GroupWorker monitors commits on a given key expression and updated MlsGroups accordingly
impl GroupWorker {
    pub async fn spawn(session: MlsSession, key_expr: KeyExpr<'_>) -> Result<Self> {
        let group = session
            .get_group(&key_expr)
            .ok_or(ZenohMlsError::GroupNotFound(format!(
                "Group {} not found.",
                key_expr
            )))?;

        let sub = session
            .zenoh_session
            .declare_subscriber(format!("{}/mls/commits", group.key_expr().as_str()))
            .await
            .map_err(|e| ZenohMlsError::ZenohError(e.into()))?; // TODO: Fix error type

        let task_handle = tokio::spawn(async move {});

        Ok(Self {
            session,
            task_handle,
        })
    }
}
