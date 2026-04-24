use std::{sync::Arc, time::Duration};

use openmls::prelude::ProcessedMessageContent;
use zenoh::Config;
use zenoh_mls::{AllowAllAuthService, MlsSession, ZenohMlsConfig};

use crate::common::{MESSAGES, PAYLOAD_BYTES, RECV_TIMEOUT, encode_message};

#[derive(Debug)]
pub(crate) struct OverheadRow {
    pub(crate) payload_bytes: usize,
    pub(crate) plain_zenoh_bytes: usize,
    pub(crate) mls_ciphertext_avg_bytes: f64,
    pub(crate) mls_ciphertext_min_bytes: usize,
    pub(crate) mls_ciphertext_max_bytes: usize,
    pub(crate) overhead_avg_bytes: f64,
    pub(crate) overhead_pct: f64,
    pub(crate) samples: usize,
}

pub(crate) async fn run() -> Vec<OverheadRow> {
    let key_expr = "bench/overhead/zenoh-mls/p1/s1".parse().unwrap();

    let membership_session = MlsSession::open(ZenohMlsConfig {
        mls_identity: b"membership-service".to_vec(),
        ..Default::default()
    })
    .await
    .unwrap();
    let publisher_session = MlsSession::open(ZenohMlsConfig {
        mls_identity: b"publisher-0".to_vec(),
        ..Default::default()
    })
    .await
    .unwrap();
    let subscriber_session = MlsSession::open(ZenohMlsConfig {
        mls_identity: b"subscriber-0".to_vec(),
        ..Default::default()
    })
    .await
    .unwrap();

    membership_session
        .enable_mls(&key_expr, Arc::new(AllowAllAuthService))
        .await
        .unwrap();

    tokio::time::sleep(Duration::from_millis(250)).await;

    let publisher = publisher_session
        .declare_publisher(&key_expr, b"publisher-0".to_vec())
        .await
        .unwrap();
    let subscriber = subscriber_session
        .declare_subscriber(&key_expr, b"subscriber-0".to_vec())
        .await
        .unwrap();

    let observer_session = zenoh::open(Config::default()).await.unwrap();
    let observer = observer_session
        .declare_subscriber(key_expr.clone())
        .await
        .unwrap();

    tokio::time::sleep(Duration::from_millis(500)).await;

    let mut rows = Vec::with_capacity(PAYLOAD_BYTES.len());
    let mut sequence = 0u64;

    for &payload_bytes in PAYLOAD_BYTES {
        let payload = vec![0u8; payload_bytes];
        let plain_zenoh_bytes = encode_message(0, sequence, 0, &payload).len();
        let mut ciphertext_lengths = Vec::with_capacity(MESSAGES);

        for _ in 0..MESSAGES {
            let encoded = encode_message(0, sequence, 0, &payload);
            sequence += 1;

            publisher.put(encoded.clone()).await.unwrap();

            let raw_sample = tokio::time::timeout(RECV_TIMEOUT, observer.recv_async())
                .await
                .expect("overhead observer recv_async timed out")
                .unwrap();
            ciphertext_lengths.push(raw_sample.payload().to_bytes().len());

            let content = tokio::time::timeout(RECV_TIMEOUT, subscriber.recv_async())
                .await
                .expect("overhead MLS subscriber recv_async timed out")
                .unwrap();
            let app_bytes = match content {
                ProcessedMessageContent::ApplicationMessage(app_msg) => app_msg.into_bytes(),
                other => panic!("expected application message, got {other:?}"),
            };
            assert_eq!(app_bytes.as_slice(), encoded.as_slice());
        }

        let min = ciphertext_lengths.iter().copied().min().unwrap_or_default();
        let max = ciphertext_lengths.iter().copied().max().unwrap_or_default();
        let avg = ciphertext_lengths.iter().sum::<usize>() as f64 / ciphertext_lengths.len() as f64;
        let overhead = avg - plain_zenoh_bytes as f64;

        rows.push(OverheadRow {
            payload_bytes,
            plain_zenoh_bytes,
            mls_ciphertext_avg_bytes: avg,
            mls_ciphertext_min_bytes: min,
            mls_ciphertext_max_bytes: max,
            overhead_avg_bytes: overhead,
            overhead_pct: overhead * 100.0 / plain_zenoh_bytes as f64,
            samples: ciphertext_lengths.len(),
        });
    }

    rows
}
