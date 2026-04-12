use zenoh::query::Query;

use crate::error::{Error, Result};
use crate::membership::{batch::MembershipBatchSender, protocol::MembershipRequest};

#[tracing::instrument(skip(batch, query))]
pub(super) async fn handle(query: Query, batch: &MembershipBatchSender) -> Result<()> {
    let payload = match query.payload() {
        Some(payload) => payload.to_bytes().to_vec(),
        None => {
            return batch
                .reply_rejected(&query, "missing membership payload".to_string())
                .await;
        }
    };

    let request: MembershipRequest = match postcard::from_bytes(&payload) {
        Ok(request) => request,
        Err(err) => {
            return batch.reply_rejected(&query, err.to_string()).await;
        }
    };

    batch
        .submit_membership(query, request)
        .await
        .map_err(|err| {
            Error::UnexpectedMessageType(format!("failed to enqueue membership request: {err}"))
        })
}
