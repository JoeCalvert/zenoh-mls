//! MLS message history served by the membership service.

use std::collections::VecDeque;

use zenoh::key_expr::OwnedKeyExpr;
use zenoh::query::Query;

use crate::error::{Error, Result};
use crate::membership::protocol::{
    CommitHistoryRequest, CommitHistoryResponse, MlsKeyExpr, decode_protocol_message,
};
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

    pub(crate) fn record(&mut self, message_bytes: &[u8]) -> Result<u64> {
        let epoch = Self::message_epoch(message_bytes)?;

        self.push(StoredMessage {
            epoch,
            bytes: message_bytes.to_vec(),
        });

        Ok(epoch)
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

    /// Keeps the bounded MLS message cache aligned with the newest published epoch.
    fn push(&mut self, stored_message: StoredMessage) {
        self.commits.push_back(stored_message);

        while self.commits.len() > self.max_entries {
            self.commits.pop_front();
        }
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
                    .map(|commit| commit.bytes.clone())
                    .collect(),
            };
        }

        CommitHistoryResponse::Unavailable {
            oldest_available_epoch: service_epoch,
            service_epoch,
        }
    }

    /// Extracts the MLS epoch encoded in a serialized MLS message.
    fn message_epoch(message_bytes: &[u8]) -> Result<u64> {
        let message = decode_protocol_message(message_bytes)?;
        Ok(message.epoch().as_u64())
    }
}

#[cfg(test)]
mod tests {
    use openmls::prelude::tls_codec::Serialize;
    use openmls_rust_crypto::OpenMlsRustCrypto;

    use super::*;
    use crate::mls::identity::MlsIdentity;
    use openmls::prelude::Ciphersuite;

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

    #[test]
    fn push_prunes_oldest_entries() {
        let mut commit_history = CommitHistory::new(2);

        commit_history.push(stored_message(1, b"one"));
        commit_history.push(stored_message(2, b"two"));
        commit_history.push(stored_message(3, b"three"));

        let epochs: Vec<u64> = commit_history
            .commits
            .iter()
            .map(|commit| commit.epoch)
            .collect();
        assert_eq!(epochs, vec![2, 3]);
    }

    #[tokio::test]
    async fn message_epoch_matches_group_epoch_before_merge() {
        let provider = OpenMlsRustCrypto::default();
        let creator = MlsIdentity::new(
            &provider,
            b"creator",
            Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519,
        )
        .unwrap();
        let joiner = MlsIdentity::new(
            &provider,
            b"joiner",
            Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519,
        )
        .unwrap();
        let group = GroupState::new(
            GroupState::create(
                &provider,
                &creator,
                Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519,
            )
            .unwrap(),
        )
        .unwrap();

        let epoch_before_commit = group.epoch().await;
        let (commit, _welcome, _group_info) = group
            .add_members(
                &provider,
                creator.signature_keys(),
                &[joiner.key_package().clone()],
            )
            .await
            .unwrap();
        let commit_bytes = commit.tls_serialize_detached().unwrap();

        assert_eq!(
            CommitHistory::message_epoch(&commit_bytes).unwrap(),
            epoch_before_commit
        );
    }
}
