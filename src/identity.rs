use openmls::prelude::{BasicCredential, CredentialWithKey, KeyPackage, KeyPackageBundle};
use openmls_basic_credential::SignatureKeyPair;
use openmls_rust_crypto::OpenMlsRustCrypto;
use openmls_traits::OpenMlsProvider;

use crate::DEFAULT_CIPHERSUITE;
use crate::error::{Result, ZenohMlsError};

pub struct MlsIdentity {
    credential: BasicCredential,
    signature_keys: SignatureKeyPair,
    key_package: KeyPackageBundle,
}

impl MlsIdentity {
    pub fn new(provider: &OpenMlsRustCrypto, identity: &[u8]) -> Result<Self> {
        let credential: BasicCredential = BasicCredential::new(identity.to_vec());
        let signature_keys = SignatureKeyPair::new(DEFAULT_CIPHERSUITE.signature_algorithm())
            .map_err(|e| ZenohMlsError::KeyGenerationFailed(Box::new(e)))?;

        signature_keys
            .store(provider.storage())
            .map_err(|e| ZenohMlsError::StorageFailed(Box::new(e)))?;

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
            .map_err(|e| ZenohMlsError::KeyGenerationFailed(Box::new(e)))?;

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

    pub fn signature_keys(&self) -> &SignatureKeyPair {
        &self.signature_keys
    }

    pub fn key_package(&self) -> &KeyPackage {
        self.key_package.key_package()
    }
}
