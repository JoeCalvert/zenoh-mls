//! MLS message history served by the membership service.

use std::collections::VecDeque;

use zenoh::key_expr::OwnedKeyExpr;
use zenoh::query::Query;

use crate::error::{Error, Result};
use crate::membership::protocol::{CommitHistoryRequest, CommitHistoryResponse, MlsKeyExpr};
use crate::mls::group::GroupState;

// `epoch` is the MLS message epoch. A member at epoch N needs the proposal
// messages and commit tagged with epoch N to advance to epoch N + 1.
#[derive(Debug)]
struct StoredMessage {
    epoch: u64,
    bytes: Vec<u8>,
}

pub(crate) struct CommitHistory {
    max_entries: usize,
    commits: VecDeque<StoredMessage>,
}

impl CommitHistory {
    pub(crate) fn new(max_entries: usize) -> Self {
        Self {
            max_entries,
            commits: VecDeque::with_capacity(max_entries),
        }
    }

    /// Handles a commit-history query by decoding the requested epoch, building
    /// the catch-up response from the recorded MLS messages, and replying on
    /// the commit-history queryable.
    #[tracing::instrument(skip(self, query, mls_key_expr, group), fields(key_expression = %key_expr))]
    pub(crate) async fn handle_query(
        &self,
        query: Query,
        key_expr: &OwnedKeyExpr,
        mls_key_expr: &MlsKeyExpr<'_>,
        group: &GroupState,
    ) -> Result<()> {
        let payload = match query.payload() {
            Some(payload) => payload.to_bytes().to_vec(),
            None => {
                let _ = query
                    .reply_err("missing commit history payload".to_string())
                    .await;
                return Ok(());
            }
        };

        let commit_request: CommitHistoryRequest = match postcard::from_bytes(&payload) {
            Ok(request) => request,
            Err(err) => {
                let _ = query.reply_err(err.to_string()).await;
                return Ok(());
            }
        };

        let response = self.response(commit_request.current_epoch, group.epoch().await);
        let response = postcard::to_stdvec(&response)
            .map_err(|err| Error::UnexpectedMessageType(err.to_string()))?;
        query
            .reply(mls_key_expr.commit_history()?, response)
            .await?;

        Ok(())
    }

    /// Builds the catch-up response for a member reporting its current epoch.
    fn response(&self, current_epoch: u64, service_epoch: u64) -> CommitHistoryResponse {
        if current_epoch == service_epoch {
            return CommitHistoryResponse::Commits {
                commits: Vec::new(),
            };
        }

        if current_epoch > service_epoch {
            return CommitHistoryResponse::Unavailable {
                oldest_available_epoch: self
                    .commits
                    .front()
                    .map_or(service_epoch, |commit| commit.epoch),
                service_epoch,
            };
        }

        if let Some(oldest_available_epoch) = self.commits.front().map(|commit| commit.epoch) {
            if current_epoch < oldest_available_epoch {
                return CommitHistoryResponse::Unavailable {
                    oldest_available_epoch,
                    service_epoch,
                };
            }

            return CommitHistoryResponse::Commits {
                commits: self
                    .commits
                    .iter()
                    .filter(|commit| commit.epoch >= current_epoch)
                    .take(self.max_entries)
                    .map(|commit| commit.bytes.clone())
                    .collect(),
            };
        }

        CommitHistoryResponse::Unavailable {
            oldest_available_epoch: service_epoch,
            service_epoch,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn stored_message(epoch: u64, payload: &[u8]) -> StoredMessage {
        StoredMessage {
            epoch,
            bytes: payload.to_vec(),
        }
    }

    #[test]
    fn response_returns_missing_commits_from_current_epoch() {
        let commit_history = CommitHistory {
            max_entries: 2,
            commits: VecDeque::from([
                stored_message(3, b"commit-3"),
                stored_message(4, b"commit-4"),
            ]),
        };

        let response = commit_history.response(3, 5);

        match response {
            CommitHistoryResponse::Commits { commits } => {
                assert_eq!(commits, vec![b"commit-3".to_vec(), b"commit-4".to_vec()]);
            }
            CommitHistoryResponse::Unavailable { .. } => {
                panic!("expected cached commits to be available")
            }
        }
    }

    #[test]
    fn response_reports_unavailable_when_request_is_too_old() {
        let commit_history = CommitHistory {
            max_entries: 2,
            commits: VecDeque::from([
                stored_message(4, b"commit-4"),
                stored_message(5, b"commit-5"),
            ]),
        };

        let response = commit_history.response(3, 6);

        match response {
            CommitHistoryResponse::Unavailable {
                oldest_available_epoch,
                service_epoch,
            } => {
                assert_eq!(oldest_available_epoch, 4);
                assert_eq!(service_epoch, 6);
            }
            CommitHistoryResponse::Commits { .. } => panic!("expected history to be unavailable"),
        }
    }
}
