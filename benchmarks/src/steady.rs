use std::{
    sync::Arc,
    time::{Duration, Instant},
};

use futures::future::join_all;
use openmls::prelude::ProcessedMessageContent;
use tokio::task::JoinSet;
use zenoh::Config;
use zenoh_mls::{AllowAllAuthService, MlsSession, ZenohMlsConfig};

use crate::common::{
    AggregateMetrics, BenchConfig, BenchResult, RECV_TIMEOUT, Scenario, SubscriberMetrics,
    Transport, base_sequences, benchmark_key_expr, collect_results, decode_message, encode_message,
    node_ids, settle_ms, split_messages,
};

pub(crate) async fn run(config: &BenchConfig, payload: &[u8]) -> BenchResult {
    match (config.scenario, config.transport) {
        (Scenario::Saturated, Transport::Zenoh) => {
            run_saturated_zenoh_pubsub(config, payload).await
        }
        (Scenario::Saturated, Transport::ZenohMls) => {
            run_saturated_zenoh_mls_pubsub(config, payload).await
        }
        (Scenario::Sequential, Transport::Zenoh) => {
            run_sequential_zenoh_pubsub(config, payload).await
        }
        (Scenario::Sequential, Transport::ZenohMls) => {
            run_sequential_zenoh_mls_pubsub(config, payload).await
        }
        (Scenario::Churn, _) => panic!("steady benchmark runner does not handle churn scenarios"),
    }
}

async fn run_saturated_zenoh_pubsub(config: &BenchConfig, payload: &[u8]) -> BenchResult {
    let key_expr = benchmark_key_expr(config);

    let mut publisher_sessions = Vec::new();
    let mut publishers = Vec::new();
    for _ in 0..config.topology.publishers {
        let session = zenoh::open(Config::default()).await.unwrap();
        let publisher = session.declare_publisher(key_expr.clone()).await.unwrap();
        publisher_sessions.push(session);
        publishers.push(publisher);
    }

    let mut subscriber_sessions = Vec::new();
    let mut subscribers = Vec::new();
    for _ in 0..config.topology.subscribers {
        let session = zenoh::open(Config::default()).await.unwrap();
        let subscriber = session.declare_subscriber(key_expr.clone()).await.unwrap();
        subscriber_sessions.push(session);
        subscribers.push(subscriber);
    }

    println!(
        "opened zenoh sessions: {} publishers, {} subscribers",
        publisher_sessions.len(),
        subscriber_sessions.len(),
    );

    tokio::time::sleep(Duration::from_millis(settle_ms(config))).await;

    let baseline = Instant::now();
    let expected_per_subscriber = config.messages;
    let mut subscriber_tasks = JoinSet::new();
    for subscriber in subscribers {
        let expected_payload_len = payload.len();
        subscriber_tasks.spawn(async move {
            let mut metrics = SubscriberMetrics::default();
            for _ in 0..expected_per_subscriber {
                let sample = tokio::time::timeout(RECV_TIMEOUT, subscriber.recv_async())
                    .await
                    .expect("zenoh subscriber recv_async timed out")
                    .unwrap();
                let bytes = sample.payload().to_bytes();
                let (_, _, sent_at_ns, received_payload) = decode_message(bytes.as_ref());
                let latency_ns = baseline.elapsed().as_nanos().saturating_sub(sent_at_ns);

                assert_eq!(received_payload.len(), expected_payload_len);
                metrics.received_messages += 1;
                metrics.received_bytes += bytes.len() as u64;
                metrics.latencies_ns.push(latency_ns);
            }
            metrics
        });
    }

    let per_publisher = split_messages(config.messages, publishers.len());
    let base_sequences = base_sequences(&per_publisher);
    let started = Instant::now();
    let mut send_tasks = JoinSet::new();
    for (publisher_idx, publisher) in publishers.into_iter().enumerate() {
        let count = per_publisher[publisher_idx];
        let base = base_sequences[publisher_idx];
        let payload_owned = payload.to_vec();
        send_tasks.spawn(async move {
            let mut local_bytes = 0u64;
            for i in 0..count as u64 {
                let sequence = base + i;
                let encoded = encode_message(
                    publisher_idx as u32,
                    sequence,
                    baseline.elapsed().as_nanos(),
                    &payload_owned,
                );
                local_bytes += encoded.len() as u64;
                publisher.put(encoded).await.unwrap();
            }
            local_bytes
        });
    }

    let mut offered_bytes = 0u64;
    while let Some(result) = send_tasks.join_next().await {
        offered_bytes += result.unwrap();
    }
    let send_elapsed = started.elapsed();

    let aggregate = collect_results(subscriber_tasks).await;
    let completion_elapsed = started.elapsed();
    bench_result(
        config,
        offered_bytes,
        aggregate,
        send_elapsed,
        completion_elapsed,
    )
}

async fn run_saturated_zenoh_mls_pubsub(config: &BenchConfig, payload: &[u8]) -> BenchResult {
    let key_expr = benchmark_key_expr(config);
    let publisher_ids = node_ids("publisher", config.topology.publishers);
    let subscriber_ids = node_ids("subscriber", config.topology.subscribers);

    let mut publisher_sessions = Vec::new();
    for id in &publisher_ids {
        let session = MlsSession::open(ZenohMlsConfig {
            mls_identity: id.clone().into_bytes(),
            ..Default::default()
        })
        .await
        .unwrap();
        publisher_sessions.push(session);
    }

    let mut subscriber_sessions = Vec::new();
    for id in &subscriber_ids {
        let session = MlsSession::open(ZenohMlsConfig {
            mls_identity: id.clone().into_bytes(),
            ..Default::default()
        })
        .await
        .unwrap();
        subscriber_sessions.push(session);
    }

    publisher_sessions[0]
        .enable_mls(&key_expr, Arc::new(AllowAllAuthService))
        .await
        .unwrap();

    tokio::time::sleep(Duration::from_millis(250)).await;

    let mut publishers = Vec::new();
    for (session, id) in publisher_sessions.iter().zip(&publisher_ids) {
        let publisher = session
            .declare_publisher(&key_expr, id.as_bytes().to_vec())
            .await
            .unwrap();
        publishers.push(publisher);
    }

    let mut subscribers = Vec::new();
    for (session, id) in subscriber_sessions.iter().zip(&subscriber_ids) {
        let subscriber = session
            .declare_subscriber(&key_expr, id.as_bytes().to_vec())
            .await
            .unwrap();
        subscribers.push(subscriber);
    }

    println!(
        "opened zenoh-mls sessions: {} publishers, {} subscribers; membership service on publisher-0",
        publishers.len(),
        subscribers.len(),
    );

    tokio::time::sleep(Duration::from_millis(settle_ms(config))).await;

    let baseline = Instant::now();
    let expected_per_subscriber = config.messages;
    let mut subscriber_tasks = JoinSet::new();
    for subscriber in subscribers {
        let expected_payload_len = payload.len();
        subscriber_tasks.spawn(async move {
            let mut metrics = SubscriberMetrics::default();
            for _ in 0..expected_per_subscriber {
                let content = tokio::time::timeout(RECV_TIMEOUT, subscriber.recv_async())
                    .await
                    .expect("zenoh-mls subscriber recv_async timed out")
                    .unwrap();
                let bytes = match content {
                    ProcessedMessageContent::ApplicationMessage(app_msg) => app_msg.into_bytes(),
                    other => panic!("expected application message, got {other:?}"),
                };
                let (_, _, sent_at_ns, received_payload) = decode_message(bytes.as_slice());
                let latency_ns = baseline.elapsed().as_nanos().saturating_sub(sent_at_ns);

                assert_eq!(received_payload.len(), expected_payload_len);
                metrics.received_messages += 1;
                metrics.received_bytes += bytes.len() as u64;
                metrics.latencies_ns.push(latency_ns);
            }
            metrics
        });
    }

    let per_publisher = split_messages(config.messages, publishers.len());
    let base_sequences = base_sequences(&per_publisher);
    let started = Instant::now();
    let mut send_tasks = JoinSet::new();
    for (publisher_idx, publisher) in publishers.into_iter().enumerate() {
        let count = per_publisher[publisher_idx];
        let base = base_sequences[publisher_idx];
        let payload_owned = payload.to_vec();
        send_tasks.spawn(async move {
            let mut local_bytes = 0u64;
            for i in 0..count as u64 {
                let sequence = base + i;
                let encoded = encode_message(
                    publisher_idx as u32,
                    sequence,
                    baseline.elapsed().as_nanos(),
                    &payload_owned,
                );
                local_bytes += encoded.len() as u64;
                publisher.put(encoded).await.unwrap();
            }
            local_bytes
        });
    }

    let mut offered_bytes = 0u64;
    while let Some(result) = send_tasks.join_next().await {
        offered_bytes += result.unwrap();
    }
    let send_elapsed = started.elapsed();

    let aggregate = collect_results(subscriber_tasks).await;
    let completion_elapsed = started.elapsed();
    bench_result(
        config,
        offered_bytes,
        aggregate,
        send_elapsed,
        completion_elapsed,
    )
}

async fn run_sequential_zenoh_pubsub(config: &BenchConfig, payload: &[u8]) -> BenchResult {
    let key_expr = benchmark_key_expr(config);

    let mut publisher_sessions = Vec::new();
    let mut publishers = Vec::new();
    for _ in 0..config.topology.publishers {
        let session = zenoh::open(Config::default()).await.unwrap();
        let publisher = session.declare_publisher(key_expr.clone()).await.unwrap();
        publisher_sessions.push(session);
        publishers.push(publisher);
    }

    let mut subscriber_sessions = Vec::new();
    let mut subscribers = Vec::new();
    for _ in 0..config.topology.subscribers {
        let session = zenoh::open(Config::default()).await.unwrap();
        let subscriber = session.declare_subscriber(key_expr.clone()).await.unwrap();
        subscriber_sessions.push(session);
        subscribers.push(subscriber);
    }

    println!(
        "opened zenoh sessions: {} publishers, {} subscribers",
        publisher_sessions.len(),
        subscriber_sessions.len(),
    );

    tokio::time::sleep(Duration::from_millis(settle_ms(config))).await;

    let baseline = Instant::now();
    let started = Instant::now();
    let mut offered_bytes = 0u64;
    let mut delivered_messages = 0u64;
    let mut delivered_bytes = 0u64;
    let mut latencies_ns = Vec::new();

    for sequence in 0..config.messages as u64 {
        let publisher_idx = (sequence as usize) % publishers.len();
        let encoded = encode_message(
            publisher_idx as u32,
            sequence,
            baseline.elapsed().as_nanos(),
            payload,
        );
        offered_bytes += encoded.len() as u64;
        publishers[publisher_idx].put(encoded).await.unwrap();

        let samples = tokio::time::timeout(
            RECV_TIMEOUT,
            join_all(subscribers.iter().map(|subscriber| subscriber.recv_async())),
        )
        .await
        .expect("zenoh sequential recv timed out");
        for sample in samples {
            let sample = sample.unwrap();
            let bytes = sample.payload().to_bytes();
            let (_, _, sent_at_ns, received_payload) = decode_message(bytes.as_ref());
            let latency_ns = baseline.elapsed().as_nanos().saturating_sub(sent_at_ns);

            assert_eq!(received_payload.len(), payload.len());
            delivered_messages += 1;
            delivered_bytes += bytes.len() as u64;
            latencies_ns.push(latency_ns);
        }
    }

    let elapsed = started.elapsed();
    BenchResult {
        offered_messages: config.messages as u64,
        offered_bytes,
        send_failures: 0,
        delivered_messages,
        delivered_bytes,
        send_elapsed: elapsed,
        completion_elapsed: elapsed,
        latencies_ns,
        delivery_samples: None,
        churn: None,
    }
}

async fn run_sequential_zenoh_mls_pubsub(config: &BenchConfig, payload: &[u8]) -> BenchResult {
    let key_expr = benchmark_key_expr(config);
    let publisher_ids = node_ids("publisher", config.topology.publishers);
    let subscriber_ids = node_ids("subscriber", config.topology.subscribers);

    let mut publisher_sessions = Vec::new();
    for id in &publisher_ids {
        let session = MlsSession::open(ZenohMlsConfig {
            mls_identity: id.clone().into_bytes(),
            ..Default::default()
        })
        .await
        .unwrap();
        publisher_sessions.push(session);
    }

    let mut subscriber_sessions = Vec::new();
    for id in &subscriber_ids {
        let session = MlsSession::open(ZenohMlsConfig {
            mls_identity: id.clone().into_bytes(),
            ..Default::default()
        })
        .await
        .unwrap();
        subscriber_sessions.push(session);
    }

    publisher_sessions[0]
        .enable_mls(&key_expr, Arc::new(AllowAllAuthService))
        .await
        .unwrap();

    tokio::time::sleep(Duration::from_millis(250)).await;

    let mut publishers = Vec::new();
    for (session, id) in publisher_sessions.iter().zip(&publisher_ids) {
        let publisher = session
            .declare_publisher(&key_expr, id.as_bytes().to_vec())
            .await
            .unwrap();
        publishers.push(publisher);
    }

    let mut subscribers = Vec::new();
    for (session, id) in subscriber_sessions.iter().zip(&subscriber_ids) {
        let subscriber = session
            .declare_subscriber(&key_expr, id.as_bytes().to_vec())
            .await
            .unwrap();
        subscribers.push(subscriber);
    }

    println!(
        "opened zenoh-mls sessions: {} publishers, {} subscribers; membership service on publisher-0",
        publishers.len(),
        subscribers.len(),
    );

    tokio::time::sleep(Duration::from_millis(settle_ms(config))).await;

    let baseline = Instant::now();
    let started = Instant::now();
    let mut offered_bytes = 0u64;
    let mut delivered_messages = 0u64;
    let mut delivered_bytes = 0u64;
    let mut latencies_ns = Vec::new();

    for sequence in 0..config.messages as u64 {
        let publisher_idx = (sequence as usize) % publishers.len();
        let encoded = encode_message(
            publisher_idx as u32,
            sequence,
            baseline.elapsed().as_nanos(),
            payload,
        );
        offered_bytes += encoded.len() as u64;
        publishers[publisher_idx].put(encoded).await.unwrap();

        let contents = tokio::time::timeout(
            RECV_TIMEOUT,
            join_all(subscribers.iter().map(|subscriber| subscriber.recv_async())),
        )
        .await
        .expect("zenoh-mls sequential recv timed out");
        for content in contents {
            let content = content.unwrap();
            let bytes = match content {
                ProcessedMessageContent::ApplicationMessage(app_msg) => app_msg.into_bytes(),
                other => panic!("expected application message, got {other:?}"),
            };
            let (_, _, sent_at_ns, received_payload) = decode_message(bytes.as_slice());
            let latency_ns = baseline.elapsed().as_nanos().saturating_sub(sent_at_ns);

            assert_eq!(received_payload.len(), payload.len());
            delivered_messages += 1;
            delivered_bytes += bytes.len() as u64;
            latencies_ns.push(latency_ns);
        }
    }

    let elapsed = started.elapsed();
    BenchResult {
        offered_messages: config.messages as u64,
        offered_bytes,
        send_failures: 0,
        delivered_messages,
        delivered_bytes,
        send_elapsed: elapsed,
        completion_elapsed: elapsed,
        latencies_ns,
        delivery_samples: None,
        churn: None,
    }
}

fn bench_result(
    config: &BenchConfig,
    offered_bytes: u64,
    aggregate: AggregateMetrics,
    send_elapsed: Duration,
    completion_elapsed: Duration,
) -> BenchResult {
    BenchResult {
        offered_messages: config.messages as u64,
        offered_bytes,
        send_failures: 0,
        delivered_messages: aggregate.delivered_messages,
        delivered_bytes: aggregate.delivered_bytes,
        send_elapsed,
        completion_elapsed,
        latencies_ns: aggregate.latencies_ns,
        delivery_samples: None,
        churn: None,
    }
}
