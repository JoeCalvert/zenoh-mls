//! MLS identity and credential management.
//!
//! This module handles the creation and management of MLS identities,
//! which include credentials, signature keys, and key packages.

use openmls::prelude::{
    BasicCredential, Ciphersuite, CredentialWithKey, KeyPackage, KeyPackageBundle,
};
use openmls_basic_credential::SignatureKeyPair;
use openmls_rust_crypto::OpenMlsRustCrypto;
use openmls_traits::OpenMlsProvider;

use crate::error::{Error, Result};

/// Represents an MLS participant's cryptographic identity.
///
/// An identity consists of:
/// - A [`BasicCredential`] that identifies the participant
/// - A [`SignatureKeyPair`] for signing MLS messages
/// - A [`KeyPackageBundle`] that other members use to add this participant to groups
#[derive(Debug)]
pub struct MlsIdentity {
    /// The participant's basic credential.
    credential: BasicCredential,
    /// Signature keypair for signing MLS messages.
    signature_keys: SignatureKeyPair,
    /// Key package bundle for group membership operations.
    key_package: KeyPackageBundle,
}

impl MlsIdentity {
    /// Creates a new MLS identity from raw identity bytes.
    ///
    /// This generates a new signature keypair and key package based on
    /// the provided identity bytes and ciphersuite.
    ///
    /// # Arguments
    ///
    /// * `provider` - The cryptographic backend for key generation
    /// * `identity` - Raw bytes used to derive the credential (should be unique)
    ///
    /// # Errors
    ///
    /// Returns an error if:
    /// - Key generation fails
    /// - Storing the signature keys fails
    /// - Key package creation fails
    pub fn new(
        provider: &OpenMlsRustCrypto,
        identity: &[u8],
        ciphersuite: Ciphersuite,
    ) -> Result<Self> {
        let credential: BasicCredential = BasicCredential::new(identity.to_vec());
        let signature_keys = SignatureKeyPair::new(ciphersuite.signature_algorithm())?;

        signature_keys
            .store(provider.storage())
            .map_err(|e| Error::Storage(Box::new(e)))?;

        let credential_with_key = CredentialWithKey {
            credential: credential.clone().into(),
            signature_key: signature_keys.public().into(),
        };

        let key_package = KeyPackage::builder().build(
            ciphersuite,
            provider,
            &signature_keys,
            credential_with_key,
        )?;

        Ok(Self {
            credential,
            signature_keys,
            key_package,
        })
    }

    /// Returns the credential with its associated signature key.
    pub fn credential_with_key(&self) -> CredentialWithKey {
        CredentialWithKey {
            credential: self.credential.clone().into(),
            signature_key: self.signature_keys.public().into(),
        }
    }

    /// Returns the signature keypair used to sign MLS messages.
    pub fn signature_keys(&self) -> &SignatureKeyPair {
        &self.signature_keys
    }

    /// Returns the current key package advertised for joining this member.
    pub fn key_package(&self) -> &KeyPackage {
        self.key_package.key_package()
    }

    /// Creates a new key package and stores its private key material.
    pub(crate) fn create_key_package(
        &self,
        provider: &OpenMlsRustCrypto,
        ciphersuite: Ciphersuite,
    ) -> Result<KeyPackage> {
        let key_package = KeyPackage::builder().build(
            ciphersuite,
            provider,
            &self.signature_keys,
            self.credential_with_key(),
        )?;

        Ok(key_package.key_package().clone())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_provider() -> OpenMlsRustCrypto {
        OpenMlsRustCrypto::default()
    }

    #[test]
    fn test_new_identity() {
        let identity = MlsIdentity::new(
            &test_provider(),
            b"alice",
            Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519,
        )
        .unwrap();
        assert_eq!(identity.credential.identity(), b"alice");
    }

    #[test]
    fn test_credential_with_key() {
        let identity = MlsIdentity::new(
            &test_provider(),
            b"bob",
            Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519,
        )
        .unwrap();
        let credential_with_key = identity.credential_with_key();

        assert_eq!(
            credential_with_key.signature_key.as_slice(),
            identity.signature_keys.public()
        );
    }

    #[test]
    fn test_different_identities() {
        let provider = test_provider();
        assert_ne!(
            MlsIdentity::new(
                &provider,
                b"alice",
                Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519,
            )
            .unwrap()
            .credential
            .identity(),
            MlsIdentity::new(
                &provider,
                b"bob",
                Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519,
            )
            .unwrap()
            .credential
            .identity()
        );
    }
}
