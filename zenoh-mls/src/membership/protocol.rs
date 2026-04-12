//! Shared wire-format messages exchanged with the membership service.

use crate::error::{Error, Result};
use serde::{Deserialize, Serialize as SerdeSerialize};
use zenoh::key_expr::OwnedKeyExpr;

const COMMITS: &str = "commits";
const COMMIT_HISTORY: &str = "commits/history";
const MEMBERSHIP: &str = "membership";

#[derive(SerdeSerialize, Deserialize)]
pub(crate) enum MembershipRequest {
    Join {
        key_package: Vec<u8>,
        auth_data: Vec<u8>,
    },
    Leave {
        proposal: Vec<u8>,
    },
    Update {
        proposal: Vec<u8>,
    },
    Remove {
        proposal: Vec<u8>,
    },
}

impl MembershipRequest {
    pub(crate) fn operation_name(&self) -> &'static str {
        match self {
            Self::Join { .. } => "join",
            Self::Leave { .. } => "leave",
            Self::Update { .. } => "self-update",
            Self::Remove { .. } => "remove",
        }
    }
}

#[derive(SerdeSerialize, Deserialize)]
pub(crate) enum MembershipResponse {
    Joined {
        welcome: Vec<u8>,
        ratchet_tree: Vec<u8>,
        commit_epoch: u64,
    },
    Applied {
        commit_epoch: u64,
    },
    Rejected {
        reason: String,
    },
}

#[derive(SerdeSerialize, Deserialize)]
pub(crate) struct CommitHistoryRequest {
    pub(crate) current_epoch: u64,
}

#[derive(SerdeSerialize, Deserialize)]
pub(crate) enum CommitHistoryResponse {
    Commits {
        commits: Vec<Vec<u8>>,
    },
    Unavailable {
        oldest_available_epoch: u64,
        service_epoch: u64,
    },
}

#[derive(Clone)]
pub(crate) struct MlsKeyExpr<'a> {
    base: &'a OwnedKeyExpr,
}

impl<'a> MlsKeyExpr<'a> {
    /// Creates a key-expression helper rooted at the MLS group base path.
    pub fn new(key_expr: &OwnedKeyExpr) -> MlsKeyExpr<'_> {
        MlsKeyExpr { base: key_expr }
    }

    fn mls_endpoint(&self, endpoint: &str) -> Result<OwnedKeyExpr> {
        let key_expr = format!("{}/mls/{endpoint}", self.base.as_str());
        key_expr
            .clone()
            .try_into()
            .map_err(|source| Error::ZenohInvalidKeyExpression { key_expr, source })
    }

    /// Returns the key expression used to publish live MLS commits.
    pub(crate) fn commits(&self) -> Result<OwnedKeyExpr> {
        self.mls_endpoint(COMMITS)
    }

    /// Returns the key expression used to query stored commit history.
    pub(crate) fn commit_history(&self) -> Result<OwnedKeyExpr> {
        self.mls_endpoint(COMMIT_HISTORY)
    }

    /// Returns the key expression used for membership operations (join, update, leave, remove).
    pub(crate) fn membership(&self) -> Result<OwnedKeyExpr> {
        self.mls_endpoint(MEMBERSHIP)
    }
}
