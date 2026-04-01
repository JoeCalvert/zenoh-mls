//! MLS group management and operations.
//!
//! This module provides the [`ZenohMlsGroup`] type, which wraps an MLS group
//! with thread-safe access and Zenoh-specific functionality.

use std::sync::Arc;

use crate::error::{Error, Result};
use crate::{DEFAULT_CIPHERSUITE, mls::identity::MlsIdentity};
use openmls::group::{QueuedProposal, StagedCommit};
use openmls::prelude::group_info::GroupInfo;
use openmls::prelude::tls_codec::Deserialize;
use openmls::prelude::{
    KeyPackage, LeafNodeIndex, LeafNodeParameters, MlsMessageBodyIn, MlsMessageIn, MlsMessageOut,
    ProcessedMessage, ProtocolMessage, Welcome,
};
use openmls::treesync::RatchetTree;
use openmls::{group::MlsGroup, prelude::SenderRatchetConfiguration};
use openmls_basic_credential::SignatureKeyPair;
use openmls_rust_crypto::OpenMlsRustCrypto;
use openmls_traits::OpenMlsProvider;
use tokio::sync::RwLock;
use zenoh::key_expr::OwnedKeyExpr;
use zenoh::key_expr::keyexpr;

/// A thread-safe wrapper around an MLS group for Zenoh communication.
///
/// This type provides synchronized access to an underlying [`MlsGroup`] and
/// associates it with a Zenoh key expression.
#[derive(Clone)]
pub struct ZenohMlsGroup {
    inner: Arc<RwLock<MlsGroup>>,
    key_expr: OwnedKeyExpr,
}

impl ZenohMlsGroup {
    /// Creates a new `ZenohMlsGroup` from an existing MLS group.
    ///
    /// # Arguments
    ///
    /// * `key_expr` - The Zenoh key expression associated with this group
    /// * `group` - The underlying MLS group
    pub fn new(key_expr: OwnedKeyExpr, group: MlsGroup) -> Result<Self> {
        Ok(Self {
            inner: Arc::new(RwLock::new(group)),
            key_expr,
        })
    }

    /// Creates a new MLS group with the crate's default configuration.
    ///
    /// # Arguments
    ///
    /// * `provider` - The cryptographic backend
    /// * `identity` - The identity of the group creator
    pub fn create(provider: &OpenMlsRustCrypto, identity: &MlsIdentity) -> Result<MlsGroup> {
        let group = MlsGroup::builder()
            .padding_size(100)
            .sender_ratchet_configuration(SenderRatchetConfiguration::new(10, 200))
            .ciphersuite(DEFAULT_CIPHERSUITE)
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

    /// Processes an incoming MLS message.
    ///
    /// Decrypts and validates the message, returning the processed content.
    /// The caller should check the returned [`ProcessedMessage`] for the
    /// actual message content or staged commits.
    ///
    /// # Arguments
    ///
    /// * `provider` - The cryptographic backend
    /// * `message` - The serialized MLS message bytes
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
        message: &[u8],
    ) -> Result<ProcessedMessage> {
        let mls_message =
            MlsMessageIn::tls_deserialize_exact(message).map_err(Error::TlsDeserialization)?;

        let protocol_message = match mls_message.extract() {
            MlsMessageBodyIn::PrivateMessage(m) => ProtocolMessage::from(m),
            MlsMessageBodyIn::PublicMessage(m) => ProtocolMessage::from(m),
            _ => {
                return Err(Error::UnexpectedMessageType(
                    "Expected application message".to_string(),
                ));
            }
        };

        let mut group = self.inner.write().await;
        Ok(group.process_message(provider, protocol_message)?)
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

    pub async fn export_ratchet_tree(&self) -> RatchetTree {
        let group = self.inner.read().await;
        group.export_ratchet_tree()
    }

    /// Returns the Zenoh key expression associated with this group.
    pub fn key_expr(&self) -> &keyexpr {
        &self.key_expr
    }

    /// Returns the leaf node index for this member in the group.
    pub async fn own_leaf_index(&self) -> LeafNodeIndex {
        let group = self.inner.read().await;
        group.own_leaf_index()
    }

    pub async fn members(&self) -> Vec<LeafNodeIndex> {
        let group = self.inner.read().await;
        group.members().map(|member| member.index).collect()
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
            ZenohMlsGroup::create(
                &provider,
                &MlsIdentity::new(&provider, b"test_user").unwrap()
            ),
            Ok(_)
        );
    }

    #[test]
    fn test_zenoh_mls_group_new() {
        let provider = OpenMlsRustCrypto::default();
        let identity = MlsIdentity::new(&provider, b"test_user").unwrap();
        let mls_group = ZenohMlsGroup::create(&provider, &identity).unwrap();
        let key_expr: OwnedKeyExpr = "test/key".try_into().unwrap();
        let group = ZenohMlsGroup::new(key_expr, mls_group).unwrap();

        assert_eq!(group.key_expr().as_str(), "test/key");
    }
}
