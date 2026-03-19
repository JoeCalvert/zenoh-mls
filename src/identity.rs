use openmls::prelude::{BasicCredential, CredentialWithKey, KeyPackage, KeyPackageBundle};
use openmls_basic_credential::SignatureKeyPair;
use openmls_rust_crypto::OpenMlsRustCrypto;
use openmls_traits::OpenMlsProvider;

use crate::error::Result;
use crate::{DEFAULT_CIPHERSUITE, MlsError};

pub struct MlsIdentity {
    pub credential: BasicCredential,
    pub signature_keys: SignatureKeyPair,
    pub key_package: KeyPackageBundle,
}

impl MlsIdentity {
    pub fn new(provider: &OpenMlsRustCrypto, identity: &[u8]) -> Result<Self> {
        let credential: BasicCredential = BasicCredential::new(identity.to_vec());
        let signature_keys = SignatureKeyPair::new(DEFAULT_CIPHERSUITE.signature_algorithm())
            .map_err(|e| MlsError::SignatureKeyPairCreationError(e))?;

        signature_keys
            .store(provider.storage())
            .map_err(|e| MlsError::StorageError(Box::new(e)))?;

        let credential_with_key = CredentialWithKey {
            credential: credential.clone().into(),
            signature_key: signature_keys.public().into(),
        };

        let key_package = KeyPackage::builder()
            .build(
                DEFAULT_CIPHERSUITE,
                provider,
                &signature_keys,
                credential_with_key,
            )
            .map_err(|e| MlsError::KeyPackageCreationError(e))?;

        Ok(Self {
            credential,
            signature_keys,
            key_package,
        })
    }

    pub fn credential_with_key(&self) -> CredentialWithKey {
        CredentialWithKey {
            credential: self.credential.clone().into(),
            signature_key: self.signature_keys.public().into(),
        }
    }
}
