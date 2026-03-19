use std::sync::Arc;

use openmls::prelude::tls_codec::Serialize;
use openmls_rust_crypto::OpenMlsRustCrypto;
use zenoh::{
    bytes::{Encoding, ZBytes},
    pubsub::Publisher,
};

use crate::{MlsError, ZenohError, error::Result, group::ZenohMlsGroup, identity::MlsIdentity};

pub struct MlsPublisher<'a> {
    inner: Publisher<'a>,
    group: ZenohMlsGroup,
    provider: Arc<OpenMlsRustCrypto>,
    identity: Arc<MlsIdentity>,
}

impl<'a> MlsPublisher<'a> {
    pub fn new(
        inner: Publisher<'a>,
        group: ZenohMlsGroup,
        provider: Arc<OpenMlsRustCrypto>,
        identity: Arc<MlsIdentity>,
    ) -> Self {
        Self {
            inner,
            group,
            provider,
            identity,
        }
    }

    pub async fn put(&self, payload: impl Into<ZBytes>) -> Result<()> {
        let encrypted_payload = self
            .group
            .create_message(
                &self.provider,
                &self.identity.signature_keys,
                payload.into().to_bytes().as_ref(),
            )
            .await?;

        let encrypted_payload_bytes = encrypted_payload
            .tls_serialize_detached()
            .map_err(|e| MlsError::TlsSerializationError(e.into()))?;

        self.inner
            .put(encrypted_payload_bytes)
            .encoding(Encoding::APPLICATION_OCTET_STREAM)
            .await
            .map_err(|e| ZenohError::PutError(e.into()))?;

        Ok(())
    }
}
