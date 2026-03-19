use std::sync::Arc;

use openmls::prelude::ProcessedMessageContent;
use openmls_rust_crypto::OpenMlsRustCrypto;
use zenoh::{handlers::fifo, pubsub::Subscriber, sample::Sample};

use crate::error::{Error, Result};
use crate::group::ZenohMlsGroup;

pub struct MlsSubscriber {
    inner: Subscriber<fifo::FifoChannelHandler<Sample>>,
    group: ZenohMlsGroup,
    provider: Arc<OpenMlsRustCrypto>,
}

impl MlsSubscriber {
    pub fn new(
        inner: Subscriber<fifo::FifoChannelHandler<Sample>>,
        group: ZenohMlsGroup,
        provider: Arc<OpenMlsRustCrypto>,
    ) -> Self {
        Self {
            inner,
            group,
            provider,
        }
    }

    pub async fn recv_async(&self) -> Result<ProcessedMessageContent> {
        let sample = self
            .inner
            .recv_async()
            .await
            .map_err(|e| Error::ZenohRecvAsync(e.into()))?;

        println!(
            "Received encrypted message: {:?}",
            sample.payload().to_bytes()
        ); // TODO: use proper logging

        let processed_message = self
            .group
            .process_message(&self.provider, &sample.payload().to_bytes())
            .await?;

        let content = processed_message.into_content();
        println!("Decrypted message content: {:?}", &content);

        Ok(content)
    }
}
