//! Batched membership operation processing.
//!
//! The membership service queues join, update, leave, and remove operations for
//! a short grace period, then creates one MLS commit covering the accepted
//! operations. Standalone proposals are published before the commit so every
//! member can resolve proposal references while processing the commit.

use std::{collections::VecDeque, sync::Arc, time::Duration};

use openmls::prelude::tls_codec::Serialize;
use openmls::{
    group::{ProcessMessageError, ValidationError},
    prelude::{
        DeserializeBytes, KeyPackage, KeyPackageIn, ProcessedMessageContent, Proposal,
        ProtocolMessage, ProtocolVersion, RatchetTreeIn, Sender,
    },
};
use openmls_traits::OpenMlsProvider;
use sha2::{Digest, Sha256};
use tokio::{sync::mpsc, task::JoinHandle};
use zenoh::{bytes::Encoding, key_expr::OwnedKeyExpr, query::Query};

use crate::{
    AuthContext, AuthOperation, AuthService, MlsSession,
    error::{Error, Result},
    membership::protocol::{
        MembershipRequest, MembershipResponse, MlsKeyExpr, decode_protocol_message,
    },
    mls::group::GroupState,
};

enum BatchCommand {
    Membership {
        query: Query,
        request: MembershipRequest,
    },
}

struct PendingJoin {
    query: Query,
    key_package: KeyPackage,
}

struct PendingApplied {
    query: Query,
    proposal_bytes: Vec<u8>,
}

struct BatchState {
    joins: Vec<PendingJoin>,
    applied: Vec<PendingApplied>,
}

enum PreparedProposal {
    Remote(Box<openmls::group::QueuedProposal>),
    LocalPending,
}

impl BatchState {
    fn new() -> Self {
        Self {
            joins: Vec::new(),
            applied: Vec::new(),
        }
    }

    fn is_empty(&self) -> bool {
        self.joins.is_empty() && self.applied.is_empty()
    }

    fn queries(&self) -> impl Iterator<Item = &Query> {
        self.joins
            .iter()
            .map(|pending| &pending.query)
            .chain(self.applied.iter().map(|pending| &pending.query))
    }
}

/// Handle used by the membership service to enqueue work for the batch worker.
pub(crate) struct MembershipBatch {
    sender: mpsc::Sender<BatchCommand>,
    task_handle: JoinHandle<()>,
    membership_key_expr: OwnedKeyExpr,
}

#[derive(Clone)]
pub(crate) struct MembershipBatchSender {
    sender: mpsc::Sender<BatchCommand>,
    membership_key_expr: OwnedKeyExpr,
}

impl MembershipBatch {
    pub(crate) fn spawn(
        session: MlsSession,
        group: GroupState,
        key_expr: OwnedKeyExpr,
        authentication_service: Arc<dyn AuthService>,
        batch_grace_period: Duration,
        max_batch_size: usize,
    ) -> Result<Self> {
        let (sender, receiver) = mpsc::channel(64);
        let membership_key_expr = MlsKeyExpr::new(&key_expr).membership()?;
        let worker = BatchWorker {
            session,
            group,
            key_expr,
            authentication_service,
            receiver,
            batch_grace_period,
            max_batch_size: max_batch_size.max(1),
        };

        let task_handle = tokio::spawn(worker.run());
        Ok(Self {
            sender,
            task_handle,
            membership_key_expr,
        })
    }

    pub(crate) fn sender(&self) -> MembershipBatchSender {
        MembershipBatchSender {
            sender: self.sender.clone(),
            membership_key_expr: self.membership_key_expr.clone(),
        }
    }

    pub(crate) fn abort(self) {
        self.task_handle.abort();
    }
}

impl MembershipBatchSender {
    pub(crate) async fn submit_membership(
        &self,
        query: Query,
        request: MembershipRequest,
    ) -> Result<()> {
        self.sender
            .send(BatchCommand::Membership { query, request })
            .await
            .map_err(|_| Error::UnexpectedMessageType("membership batch worker stopped".into()))
    }

    pub(crate) async fn reply_rejected(&self, query: &Query, reason: String) -> Result<()> {
        let payload = postcard::to_stdvec(&MembershipResponse::Rejected { reason })
            .map_err(|err| Error::UnexpectedMessageType(err.to_string()))?;
        query
            .reply(self.membership_key_expr.clone(), payload)
            .await?;
        Ok(())
    }
}

struct BatchWorker {
    session: MlsSession,
    group: GroupState,
    key_expr: OwnedKeyExpr,
    authentication_service: Arc<dyn AuthService>,
    receiver: mpsc::Receiver<BatchCommand>,
    batch_grace_period: Duration,
    max_batch_size: usize,
}

fn is_local_pending_proposal_error(err: &Error) -> bool {
    matches!(
        err,
        Error::ProcessMessage(ProcessMessageError::ValidationError(
            ValidationError::CannotDecryptOwnMessage | ValidationError::WrongEpoch
        ))
    )
}

fn is_cannot_decrypt_own_message(err: &Error) -> bool {
    matches!(
        err,
        Error::ProcessMessage(ProcessMessageError::ValidationError(
            ValidationError::CannotDecryptOwnMessage
        ))
    )
}

impl BatchWorker {
    async fn run(mut self) {
        while let Some(command) = self.receiver.recv().await {
            if let Err(err) = self.handle_command(command).await {
                tracing::error!(
                    key_expression = %self.key_expr,
                    error = %err,
                    "membership batch command failed"
                );
            }
        }
    }

    async fn handle_command(&mut self, command: BatchCommand) -> Result<()> {
        match command {
            BatchCommand::Membership { query, request } => {
                let mut commands = VecDeque::from([BatchCommand::Membership { query, request }]);
                let mut membership_commands = 1;
                tokio::time::sleep(self.batch_grace_period).await;

                while membership_commands < self.max_batch_size {
                    let Ok(command) = self.receiver.try_recv() else {
                        break;
                    };
                    if matches!(command, BatchCommand::Membership { .. }) {
                        membership_commands += 1;
                    }
                    commands.push_back(command);
                }

                self.process_commands(commands).await
            }
        }
    }

    async fn process_commands(&mut self, mut commands: VecDeque<BatchCommand>) -> Result<()> {
        let mut batch = BatchState::new();

        while let Some(command) = commands.pop_front() {
            match command {
                BatchCommand::Membership { query, request } => {
                    self.prepare_membership(query, request, &mut batch).await?;
                }
            }
        }

        self.commit_batch(batch).await
    }

    async fn prepare_membership(
        &mut self,
        query: Query,
        request: MembershipRequest,
        batch: &mut BatchState,
    ) -> Result<()> {
        match request {
            MembershipRequest::Join {
                key_package,
                auth_data,
            } => {
                self.prepare_join(query, key_package, auth_data, batch)
                    .await
            }
            MembershipRequest::Leave { proposal } => {
                self.prepare_leave(query, proposal, batch).await
            }
            MembershipRequest::Update { proposal } => {
                self.prepare_update(query, proposal, batch).await
            }
            MembershipRequest::Remove { proposal } => {
                self.prepare_remove(query, proposal, batch).await
            }
        }
    }

    async fn prepare_join(
        &mut self,
        query: Query,
        key_package_bytes: Vec<u8>,
        auth_data: Vec<u8>,
        batch: &mut BatchState,
    ) -> Result<()> {
        let keypackage_in = match KeyPackageIn::tls_deserialize_exact_bytes(&key_package_bytes) {
            Ok(keypackage_in) => keypackage_in,
            Err(err) => return self.reject(&query, err.to_string()).await,
        };
        let key_package = match keypackage_in
            .validate(self.session.provider().crypto(), ProtocolVersion::Mls10)
        {
            Ok(key_package) => key_package,
            Err(err) => return self.reject(&query, err.to_string()).await,
        };

        let leaf_node = key_package.leaf_node();
        let join_context = AuthContext {
            key_expr: self.key_expr.clone(),
            credential_identity: leaf_node.credential().serialized_content().to_vec(),
            signature_key: leaf_node.signature_key().as_slice().to_vec(),
            key_package_hash: Some(Sha256::digest(&key_package_bytes).into()),
            auth_data,
            operation: AuthOperation::Join,
        };

        if let Err(err) = self.authentication_service.authorize(&join_context).await {
            return self.reject(&query, err.to_string()).await;
        }

        batch.joins.push(PendingJoin { query, key_package });
        Ok(())
    }

    async fn prepare_leave(
        &mut self,
        query: Query,
        proposal_bytes: Vec<u8>,
        batch: &mut BatchState,
    ) -> Result<()> {
        let prepared_proposal = self.process_proposal(&query, &proposal_bytes).await?;
        let Some(prepared_proposal) = prepared_proposal else {
            return Ok(());
        };

        let PreparedProposal::Remote(queued_proposal) = prepared_proposal else {
            batch.applied.push(PendingApplied {
                query,
                proposal_bytes,
            });
            return Ok(());
        };

        let Sender::Member(sender_index) = queued_proposal.sender() else {
            return self
                .reject(&query, "expected leave proposal from a member".to_string())
                .await;
        };

        match queued_proposal.proposal() {
            Proposal::Remove(remove) if remove.removed() == *sender_index => {}
            _ => {
                return self
                    .reject(&query, "expected self-remove proposal".to_string())
                    .await;
            }
        }

        self.store_proposal(&query, *queued_proposal).await?;
        batch.applied.push(PendingApplied {
            query,
            proposal_bytes,
        });
        Ok(())
    }

    async fn prepare_update(
        &mut self,
        query: Query,
        proposal_bytes: Vec<u8>,
        batch: &mut BatchState,
    ) -> Result<()> {
        let prepared_proposal = self.process_proposal(&query, &proposal_bytes).await?;
        let Some(prepared_proposal) = prepared_proposal else {
            return Ok(());
        };

        let PreparedProposal::Remote(queued_proposal) = prepared_proposal else {
            batch.applied.push(PendingApplied {
                query,
                proposal_bytes,
            });
            return Ok(());
        };

        if !matches!(queued_proposal.proposal(), Proposal::Update(_)) {
            return self
                .reject(&query, "expected update proposal".to_string())
                .await;
        }

        self.store_proposal(&query, *queued_proposal).await?;
        batch.applied.push(PendingApplied {
            query,
            proposal_bytes,
        });
        Ok(())
    }

    async fn prepare_remove(
        &mut self,
        query: Query,
        proposal_bytes: Vec<u8>,
        batch: &mut BatchState,
    ) -> Result<()> {
        let prepared_proposal = self.process_proposal(&query, &proposal_bytes).await?;
        let Some(prepared_proposal) = prepared_proposal else {
            return Ok(());
        };

        let PreparedProposal::Remote(queued_proposal) = prepared_proposal else {
            if !self.authorize_local_remove(&query).await? {
                return Ok(());
            }
            batch.applied.push(PendingApplied {
                query,
                proposal_bytes,
            });
            return Ok(());
        };

        if !matches!(queued_proposal.proposal(), Proposal::Remove(_)) {
            return self
                .reject(&query, "expected remove proposal".to_string())
                .await;
        }

        let Sender::Member(sender_index) = queued_proposal.sender() else {
            return self
                .reject(&query, "expected remove request from a member".to_string())
                .await;
        };
        let sender_index = *sender_index;

        let Some((credential_identity, signature_key)) =
            self.group.member_auth_material(sender_index).await
        else {
            return self
                .reject(&query, "remove request sender was not found".to_string())
                .await;
        };

        let remove_context = AuthContext {
            key_expr: self.key_expr.clone(),
            credential_identity,
            signature_key,
            key_package_hash: None,
            auth_data: Vec::new(),
            operation: AuthOperation::Remove,
        };

        if let Err(err) = self.authentication_service.authorize(&remove_context).await {
            return self.reject(&query, err.to_string()).await;
        }

        self.store_proposal(&query, *queued_proposal).await?;
        batch.applied.push(PendingApplied {
            query,
            proposal_bytes,
        });
        Ok(())
    }

    async fn process_proposal(
        &self,
        query: &Query,
        proposal_bytes: &[u8],
    ) -> Result<Option<PreparedProposal>> {
        let protocol_message = match decode_protocol_message(proposal_bytes) {
            Ok(protocol_message) => protocol_message,
            Err(err) => {
                self.reject(query, err.to_string()).await?;
                return Ok(None);
            }
        };

        let own_leaf_index = self.group.own_leaf_index().await;
        let locally_originated = matches!(
            protocol_message,
            ProtocolMessage::PublicMessage(ref public_message)
                if public_message.sender() == &Sender::Member(own_leaf_index)
        );

        if locally_originated && self.group.has_pending_proposals().await {
            tracing::debug!("using locally queued proposal for membership request");
            return Ok(Some(PreparedProposal::LocalPending));
        }

        let processed_message = match self
            .group
            .process_message(self.session.provider(), protocol_message)
            .await
        {
            Ok(processed_message) => processed_message,
            Err(err) => {
                let local_private_pending_proposal =
                    is_cannot_decrypt_own_message(&err) && self.group.has_pending_proposals().await;

                if (locally_originated && is_local_pending_proposal_error(&err))
                    || local_private_pending_proposal
                {
                    tracing::debug!(
                        error = %err,
                        "using locally queued proposal for membership request after local proposal processing error"
                    );
                    return Ok(Some(PreparedProposal::LocalPending));
                }

                self.reject(query, err.to_string()).await?;
                return Ok(None);
            }
        };

        let ProcessedMessageContent::ProposalMessage(queued_proposal) =
            processed_message.into_content()
        else {
            self.reject(query, "expected proposal message".to_string())
                .await?;
            return Ok(None);
        };

        Ok(Some(PreparedProposal::Remote(queued_proposal)))
    }

    async fn authorize_local_remove(&self, query: &Query) -> Result<bool> {
        let own_leaf_index = self.group.own_leaf_index().await;
        let Some((credential_identity, signature_key)) =
            self.group.member_auth_material(own_leaf_index).await
        else {
            self.reject(query, "remove request sender was not found".to_string())
                .await?;
            return Ok(false);
        };

        let remove_context = AuthContext {
            key_expr: self.key_expr.clone(),
            credential_identity,
            signature_key,
            key_package_hash: None,
            auth_data: Vec::new(),
            operation: AuthOperation::Remove,
        };

        if let Err(err) = self.authentication_service.authorize(&remove_context).await {
            self.reject(query, err.to_string()).await?;
            return Ok(false);
        }

        Ok(true)
    }

    async fn store_proposal(
        &self,
        query: &Query,
        queued_proposal: openmls::group::QueuedProposal,
    ) -> Result<()> {
        if let Err(err) = self
            .group
            .store_pending_proposal(self.session.provider(), queued_proposal)
            .await
        {
            self.reject(query, err.to_string()).await?;
        }
        Ok(())
    }

    async fn commit_batch(&mut self, batch: BatchState) -> Result<()> {
        if batch.is_empty() {
            return Ok(());
        }

        let key_packages: Vec<_> = batch
            .joins
            .iter()
            .map(|pending| pending.key_package.clone())
            .collect();

        let commit_result = if key_packages.is_empty() {
            self.group
                .commit_to_pending_proposals(
                    self.session.provider(),
                    self.session.identity().signature_keys(),
                )
                .await
        } else {
            self.group
                .add_members(
                    self.session.provider(),
                    self.session.identity().signature_keys(),
                    &key_packages,
                )
                .await
                .map(|(commit, welcome, group_info)| (commit, Some(welcome), group_info))
        };

        let (commit, welcome, _group_info) = match commit_result {
            Ok(result) => result,
            Err(err) => {
                let _ = self
                    .group
                    .clear_pending_proposals(self.session.provider())
                    .await;
                for query in batch.queries() {
                    self.reject(query, err.to_string()).await?;
                }
                return Ok(());
            }
        };

        if let Err(err) = self
            .group
            .merge_pending_commit(self.session.provider())
            .await
        {
            for query in batch.queries() {
                self.reject(query, err.to_string()).await?;
            }
            return Ok(());
        }

        for pending in &batch.applied {
            if let Err(err) = self.publish_mls_message(&pending.proposal_bytes).await {
                for query in batch.queries() {
                    self.reject(query, err.to_string()).await?;
                }
                return Ok(());
            }
        }

        let commit_bytes = commit
            .tls_serialize_detached()
            .map_err(Error::TlsSerialization)?;
        let commit_epoch = match self.publish_mls_message(&commit_bytes).await {
            Ok(commit_epoch) => commit_epoch,
            Err(err) => {
                for query in batch.queries() {
                    self.reject(query, err.to_string()).await?;
                }
                return Ok(());
            }
        };

        let ratchet_tree: RatchetTreeIn = self.group.export_ratchet_tree().await.into();
        let ratchet_tree = ratchet_tree
            .tls_serialize_detached()
            .map_err(Error::TlsSerialization)?;
        let welcome = welcome
            .map(|welcome| welcome.tls_serialize_detached())
            .transpose()
            .map_err(Error::TlsSerialization)?;

        for pending in &batch.joins {
            let Some(welcome) = welcome.as_ref() else {
                self.reject(&pending.query, "join batch did not create a welcome".into())
                    .await?;
                continue;
            };

            self.reply(
                &pending.query,
                MembershipResponse::Joined {
                    welcome: welcome.clone(),
                    ratchet_tree: ratchet_tree.clone(),
                    commit_epoch,
                },
            )
            .await?;
        }

        for pending in &batch.applied {
            self.reply(&pending.query, MembershipResponse::Applied { commit_epoch })
                .await?;
        }

        Ok(())
    }

    async fn publish_mls_message(&mut self, message_bytes: &[u8]) -> Result<u64> {
        let mls_key_expr = MlsKeyExpr::new(&self.key_expr);
        self.session
            .inner()
            .put(mls_key_expr.commits()?, message_bytes.to_vec())
            .encoding(Encoding::APPLICATION_OCTET_STREAM)
            .await?;

        Ok(decode_protocol_message(message_bytes)?.epoch().as_u64())
    }

    async fn reject(&self, query: &Query, reason: String) -> Result<()> {
        self.reply(query, MembershipResponse::Rejected { reason })
            .await
    }

    async fn reply(&self, query: &Query, response: MembershipResponse) -> Result<()> {
        let mls_key_expr = MlsKeyExpr::new(&self.key_expr);
        let payload = postcard::to_stdvec(&response)
            .map_err(|err| Error::UnexpectedMessageType(err.to_string()))?;
        query.reply(mls_key_expr.membership()?, payload).await?;
        Ok(())
    }
}
