//! MLS group management and operations.
//!
//! This module provides the [`GroupState`] type, which wraps an MLS group with
//! thread-safe access.

use std::sync::Arc;

use crate::Error;
use crate::error::Result;
use crate::mls::identity::MlsIdentity;
use openmls::group::{QueuedProposal, StagedCommit};
use openmls::prelude::Ciphersuite;
use openmls::prelude::group_info::GroupInfo;
use openmls::prelude::{
    KeyPackage, LeafNodeIndex, LeafNodeParameters, MlsMessageOut, ProcessedMessage,
    ProtocolMessage, Welcome,
};
use openmls::treesync::RatchetTree;
use openmls::{group::MlsGroup, prelude::SenderRatchetConfiguration};
use openmls_basic_credential::SignatureKeyPair;
use openmls_rust_crypto::OpenMlsRustCrypto;
use openmls_traits::OpenMlsProvider;
use tokio::sync::RwLock;

/// A thread-safe wrapper around an MLS group.
///
/// This type provides synchronized access to an underlying [`MlsGroup`].
#[derive(Clone)]
pub struct GroupState {
    inner: Arc<RwLock<MlsGroup>>,
}

impl GroupState {
    /// Creates a new `GroupState` from an existing MLS group.
    ///
    /// # Arguments
    ///
    /// * `group` - The underlying MLS group
    pub fn new(group: MlsGroup) -> Result<Self> {
        Ok(Self {
            inner: Arc::new(RwLock::new(group)),
        })
    }

    /// Returns true if both handles point at the same local group state.
    pub(crate) fn ptr_eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.inner, &other.inner)
    }

    /// Creates a new MLS group with the configured ciphersuite.
    ///
    /// # Arguments
    ///
    /// * `provider` - The cryptographic backend
    /// * `identity` - The identity of the group creator
    pub fn create(
        provider: &OpenMlsRustCrypto,
        identity: &MlsIdentity,
        ciphersuite: Ciphersuite,
    ) -> Result<MlsGroup> {
        let group = MlsGroup::builder()
            .padding_size(100)
            .sender_ratchet_configuration(SenderRatchetConfiguration::new(10, 200))
            .ciphersuite(ciphersuite)
            .use_ratchet_tree_extension(true)
            .build(
                provider,
                identity.signature_keys(),
                identity.credential_with_key().clone(),
            )?;

        Ok(group)
    }

    /// Creates an encrypted message from plaintext data.
    ///
    /// This encrypts the given message for all current group members using
    /// the MLS protocol. The returned message can be sent to the group via
    /// Zenoh.
    ///
    /// # Arguments
    ///
    /// * `provider` - The cryptographic backend
    /// * `signer` - The signature keypair for signing the message
    /// * `message` - The plaintext message to encrypt
    ///
    /// # Returns
    ///
    /// An encrypted MLS message
    pub async fn create_message(
        &self,
        provider: &OpenMlsRustCrypto,
        signer: &SignatureKeyPair,
        message: &[u8],
    ) -> Result<MlsMessageOut> {
        let mut group = self.inner.write().await;
        Ok(group.create_message(provider, signer, message)?)
    }

    /// Processes a decoded MLS protocol message.
    ///
    /// Decrypts and validates the message, returning the processed content.
    /// The caller should check the returned [`ProcessedMessage`] for the
    /// actual message content or staged commits.
    ///
    /// Decoding from the wire format is handled by the caller.
    ///
    /// # Arguments
    ///
    /// * `provider` - The cryptographic backend
    /// * `message` - The decoded MLS protocol message
    ///
    /// # Returns
    ///
    /// The processed message, which may contain:
    /// - Application message content
    /// - A staged commit (for group changes)
    /// - Other control information
    pub async fn process_message(
        &self,
        provider: &OpenMlsRustCrypto,
        message: ProtocolMessage,
    ) -> Result<ProcessedMessage> {
        let mut group = self.inner.write().await;
        Ok(group.process_message(provider, message)?)
    }

    /// Adds new members to the group.
    ///
    /// Creates a commit proposal to add the given key packages to the group,
    /// along with welcome messages for the new members.
    ///
    /// # Arguments
    ///
    /// * `provider` - The cryptographic backend
    /// * `signer` - The signature keypair for signing the commit
    /// * `key_package` - Key packages of members to add
    ///
    /// # Returns
    ///
    /// A tuple of:
    /// - Commit message to broadcast to existing members
    /// - Welcome message to send to new members
    /// - Optional group info (if configured)
    pub async fn add_members(
        &self,
        provider: &OpenMlsRustCrypto,
        signer: &SignatureKeyPair,
        key_package: &[KeyPackage],
    ) -> Result<(MlsMessageOut, MlsMessageOut, Option<GroupInfo>)> {
        let mut group = self.inner.write().await;
        let (commit, welcome, group_info) = group.add_members(provider, signer, key_package)?;

        Ok((commit, welcome, group_info))
    }

    /// Removes members from the group.
    ///
    /// Creates a commit that removes the specified leaf indices from the
    /// current group membership.
    ///
    /// # Arguments
    ///
    /// * `provider` - The cryptographic backend
    /// * `signer` - The signature keypair for signing the commit
    /// * `members` - The leaf indices of members to remove
    ///
    /// # Returns
    ///
    /// A tuple of:
    /// - Commit message to broadcast to existing members
    /// - Optional welcome message generated by the commit
    /// - Optional group info (if configured)
    pub async fn remove_members(
        &self,
        provider: &OpenMlsRustCrypto,
        signer: &SignatureKeyPair,
        members: &[LeafNodeIndex],
    ) -> Result<(MlsMessageOut, Option<MlsMessageOut>, Option<GroupInfo>)> {
        let mut group = self.inner.write().await;
        let (commit, welcome_option, group_info) =
            group.remove_members(provider, signer, members)?;
        Ok((commit, welcome_option, group_info))
    }

    /// Creates a proposal to remove a member from the group.
    pub async fn propose_remove_member(
        &self,
        provider: &OpenMlsRustCrypto,
        signer: &SignatureKeyPair,
        member: LeafNodeIndex,
    ) -> Result<MlsMessageOut> {
        let mut group = self.inner.write().await;
        let (proposal, _proposal_ref) = group.propose_remove_member(provider, signer, member)?;
        Ok(proposal)
    }

    /// Creates a commit for the local member to leave the group.
    ///
    /// # Arguments
    ///
    /// * `provider` - The cryptographic backend
    /// * `signer` - The signature keypair for signing the leave commit
    ///
    /// # Returns
    ///
    /// The MLS message that announces the local member's removal.
    pub(crate) async fn leave_group(
        &self,
        provider: &OpenMlsRustCrypto,
        signer: &SignatureKeyPair,
    ) -> Result<MlsMessageOut> {
        let mut group = self.inner.write().await;
        Ok(group.leave_group(provider, signer)?)
    }

    /// Updates the local member's leaf node and commits the change.
    ///
    /// # Arguments
    ///
    /// * `provider` - The cryptographic backend
    /// * `signer` - The signature keypair for signing the update commit
    ///
    /// # Returns
    ///
    /// A tuple of:
    /// - Commit message to broadcast to the group
    /// - Optional welcome message generated by the commit
    /// - Optional group info (if configured)
    pub async fn self_update(
        &self,
        provider: &OpenMlsRustCrypto,
        signer: &SignatureKeyPair,
    ) -> Result<(MlsMessageOut, Option<Welcome>, Option<GroupInfo>)> {
        let mut group = self.inner.write().await;
        let message_bundle = group.self_update(provider, signer, LeafNodeParameters::default())?;

        let (commit, welcome, group_info) = message_bundle.into_contents();

        Ok((commit, welcome, group_info))
    }

    /// Creates a proposal for the local member to update its leaf node.
    pub async fn propose_self_update(
        &self,
        provider: &OpenMlsRustCrypto,
        signer: &SignatureKeyPair,
    ) -> Result<MlsMessageOut> {
        let mut group = self.inner.write().await;
        let (proposal, _proposal_ref) =
            group.propose_self_update(provider, signer, LeafNodeParameters::default())?;
        Ok(proposal)
    }

    /// Stores a queued proposal in the group's pending proposal queue.
    ///
    /// # Arguments
    ///
    /// * `provider` - The cryptographic backend
    /// * `proposal` - The proposal to persist for a later commit
    pub async fn store_pending_proposal(
        &self,
        provider: &OpenMlsRustCrypto,
        proposal: QueuedProposal,
    ) -> Result<()> {
        let mut group = self.inner.write().await;
        group
            .store_pending_proposal(provider.storage(), proposal)
            .map_err(|e| Error::Storage(Box::new(e)))?;
        Ok(())
    }

    /// Creates a commit that covers all currently pending proposals.
    ///
    /// # Arguments
    ///
    /// * `provider` - The cryptographic backend
    /// * `signer` - The signature keypair for signing the commit
    ///
    /// # Returns
    ///
    /// A tuple of:
    /// - Commit message to broadcast to the group
    /// - Optional welcome message generated by the commit
    /// - Optional group info (if configured)
    pub async fn commit_to_pending_proposals(
        &self,
        provider: &OpenMlsRustCrypto,
        signer: &SignatureKeyPair,
    ) -> Result<(MlsMessageOut, Option<MlsMessageOut>, Option<GroupInfo>)> {
        let mut group = self.inner.write().await;
        let (commit, welcome, group_info) = group.commit_to_pending_proposals(provider, signer)?;
        Ok((commit, welcome, group_info))
    }

    /// Merges a pending commit into the group state.
    ///
    /// After creating a commit (e.g., to add members), this applies the
    /// changes to the local group state.
    ///
    /// # Arguments
    ///
    /// * `provider` - The cryptographic backend
    pub async fn merge_pending_commit(&self, provider: &OpenMlsRustCrypto) -> Result<()> {
        let mut group = self.inner.write().await;
        Ok(group.merge_pending_commit(provider)?)
    }

    /// Merges a staged commit into the group state.
    ///
    /// # Arguments
    ///
    /// * `provider` - The cryptographic backend
    /// * `commit` - The staged commit to merge
    pub async fn merge_staged_commit(
        &self,
        provider: &OpenMlsRustCrypto,
        commit: StagedCommit,
    ) -> Result<()> {
        let mut group = self.inner.write().await;
        Ok(group.merge_staged_commit(provider, commit)?)
    }

    pub async fn clear_pending_commit(&self, provider: &OpenMlsRustCrypto) -> Result<()> {
        let mut group = self.inner.write().await;
        group
            .clear_pending_commit(provider.storage())
            .map_err(|e| Error::Storage(Box::new(e)))?;
        Ok(())
    }

    /// Clears queued proposals from the local group and provider storage.
    pub async fn clear_pending_proposals(&self, provider: &OpenMlsRustCrypto) -> Result<()> {
        let mut group = self.inner.write().await;
        group
            .clear_pending_proposals(provider.storage())
            .map_err(|e| Error::Storage(Box::new(e)))?;
        Ok(())
    }

    /// Returns whether the local group currently has queued proposals.
    pub async fn has_pending_proposals(&self) -> bool {
        let group = self.inner.read().await;
        group.has_pending_proposals()
    }

    /// Returns whether the local group currently has a pending commit.
    pub async fn has_pending_commit(&self) -> bool {
        let group = self.inner.read().await;
        group.pending_commit().is_some()
    }

    /// Returns the leaf node index of the member with the given identity.
    ///
    /// The identity is matched against the serialized credential content of
    /// each current group member.
    pub async fn member_leaf_index_by_identity(&self, identity: &[u8]) -> Option<LeafNodeIndex> {
        let group = self.inner.read().await;
        group
            .members()
            .find(|member| member.credential.serialized_content() == identity)
            .map(|member| member.index)
    }

    /// Returns the serialized credential identity and signature key for the member at `index`.
    pub async fn member_auth_material(&self, index: LeafNodeIndex) -> Option<(Vec<u8>, Vec<u8>)> {
        let group = self.inner.read().await;
        group
            .members()
            .find(|member| member.index == index)
            .map(|member| {
                (
                    member.credential.serialized_content().to_vec(),
                    member.signature_key,
                )
            })
    }

    /// Exports the current ratchet tree for onboarding new members.
    pub async fn export_ratchet_tree(&self) -> RatchetTree {
        let group = self.inner.read().await;
        group.export_ratchet_tree()
    }

    /// Returns the leaf node index for this member in the group.
    pub async fn own_leaf_index(&self) -> LeafNodeIndex {
        let group = self.inner.read().await;
        group.own_leaf_index()
    }

    /// Returns the leaf indices of all current group members.
    pub async fn members(&self) -> Vec<LeafNodeIndex> {
        let group = self.inner.read().await;
        group.members().map(|member| member.index).collect()
    }

    /// Returns the current MLS group epoch.
    pub async fn epoch(&self) -> u64 {
        let group = self.inner.read().await;
        group.epoch().as_u64()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use assert_matches::assert_matches;

    #[test]
    fn test_create_mls_group() {
        let provider = OpenMlsRustCrypto::default();

        assert_matches!(
            GroupState::create(
                &provider,
                &MlsIdentity::new(
                    &provider,
                    b"test_user",
                    Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519,
                )
                .unwrap(),
                Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519,
            ),
            Ok(_)
        );
    }
}
