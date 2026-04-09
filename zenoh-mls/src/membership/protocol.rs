//! Shared wire-format messages exchanged with the membership service.

use serde::{Deserialize, Serialize as SerdeSerialize};

#[derive(SerdeSerialize, Deserialize)]
pub(crate) struct JoinRequest {
    pub(crate) key_package: Vec<u8>,
    pub(crate) auth_data: Vec<u8>,
}

#[derive(SerdeSerialize, Deserialize)]
pub(crate) enum JoinResponse {
    Welcome(Vec<u8>),
    Denied(String),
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
