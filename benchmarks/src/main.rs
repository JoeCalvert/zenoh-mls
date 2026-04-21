use std::{
    sync::Arc,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use clap::{Parser, ValueEnum};
use openmls::prelude::ProcessedMessageContent;
use tokio::{join, task::JoinSet};
use zenoh::{Config, key_expr::OwnedKeyExpr};
use zenoh_mls::{AllowAllAuthService, MlsSession, ZenohMlsConfig};

#[derive(Copy, Clone, Debug, ValueEnum)]
enum Scenario {
    Saturated,
    Sequential,
}

#[derive(Copy, Clone, Debug, ValueEnum)]
enum Transport {
    BaseZenoh,
    ZenohMls,
}

#[derive(Debug, Parser)]
#[command(name = "benchmarks")]
struct Args {
    #[arg(long, value_enum)]
    scenario: Scenario,

    #[arg(long, value_enum)]
    transport: Transport,

    #[arg(long)]
    publishers: usize,

    #[arg(long)]
    subscribers: usize,

    #[arg(long)]
    payload_bytes: usize,

    #[arg(long)]
    messages: usize,
}

#[derive(Debug, Clone)]
struct Topology {
    publishers: usize,
    subscribers: usize,
}

#[derive(Debug, Clone)]
struct BenchConfig {
    scenario: Scenario,
    transport: Transport,
    topology: Topology,
    payload_bytes: usize,
    messages: usize,
}

impl TryFrom<Args> for BenchConfig {
    type Error = String;

    fn try_from(args: Args) -> Result<Self, Self::Error> {
        if args.publishers < 1 {
            return Err("--publishers must be >= 1".into());
        }

        if args.subscribers < 1 {
            return Err("--subscribers must be >= 1".into());
        }

        Ok(Self {
            scenario: args.scenario,
            transport: args.transport,
            topology: Topology {
                publishers: args.publishers,
                subscribers: args.subscribers,
            },
            payload_bytes: args.payload_bytes,
            messages: args.messages,
        })
    }
}

#[tokio::main]
async fn main() {
    let args = Args::parse();
    let config = BenchConfig::try_from(args).expect("invalid benchmark configuration");

    match config.scenario {
        Scenario::Saturated => run_saturated_pubsub_benchmark(&config).await,
        Scenario::Sequential => run_sequential_pubsub_messaging_benchmark(&config).await,
    }
}

async fn run_saturated_pubsub_benchmark(config: &BenchConfig) {
    let payload = vec![0u8; config.payload_bytes];
    let result = match config.transport {
        Transport::BaseZenoh => run_saturated_base_pubsub(config, &payload).await,
        Transport::ZenohMls => run_saturated_mls_pubsub(config, &payload).await,
    };

    print_result(config, &result);
}

async fn run_saturated_base_pubsub(config: &BenchConfig, payload: &[u8]) -> BenchResult {
    let key_expr: OwnedKeyExpr = "bench/pubsub".parse().unwrap();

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
        "opened base zenoh sessions: {} publishers, {} subscribers",
        publisher_sessions.len(),
        subscriber_sessions.len(),
    );

    tokio::time::sleep(Duration::from_millis(50)).await;

    let expected_per_subscriber = config.messages;
    let mut subscriber_tasks = JoinSet::new();
    for subscriber in subscribers {
        let expected_payload_len = payload.len();
        subscriber_tasks.spawn(async move {
            let mut metrics = SubscriberMetrics::default();
            for _ in 0..expected_per_subscriber {
                let sample = subscriber.recv_async().await.unwrap();
                let bytes = sample.payload().to_bytes();
                let (_, _, sent_at_ns, received_payload) = decode_message(bytes.as_ref());
                let latency_ns = now_nanos().saturating_sub(sent_at_ns);

                assert_eq!(received_payload.len(), expected_payload_len);
                metrics.received_messages += 1;
                metrics.received_bytes += bytes.len() as u64;
                metrics.latencies_ns.push(latency_ns);
            }
            metrics
        });
    }

    let started = Instant::now();
    let mut offered_bytes = 0u64;
    for sequence in 0..config.messages as u64 {
        let publisher_idx = (sequence as usize) % publishers.len();
        let encoded = encode_message(publisher_idx as u32, sequence, now_nanos(), payload);
        offered_bytes += encoded.len() as u64;
        publishers[publisher_idx].put(encoded).await.unwrap();
    }
    let elapsed = started.elapsed();

    collect_results(
        subscriber_tasks,
        config.messages as u64,
        offered_bytes,
        elapsed,
    )
    .await
}

async fn run_saturated_mls_pubsub(config: &BenchConfig, payload: &[u8]) -> BenchResult {
    let key_expr: OwnedKeyExpr = "bench/pubsub".parse().unwrap();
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

    tokio::time::sleep(Duration::from_millis(5)).await;

    let mut publishers = Vec::new();
    for (session, id) in publisher_sessions.iter().zip(publisher_ids.iter()) {
        let publisher = session
            .declare_publisher(&key_expr, id.as_bytes().to_vec())
            .await
            .unwrap();
        publishers.push(publisher);
    }

    let mut subscribers = Vec::new();
    for (session, id) in subscriber_sessions.iter().zip(subscriber_ids.iter()) {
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

    tokio::time::sleep(Duration::from_millis(50)).await;

    let expected_per_subscriber = config.messages;
    let mut subscriber_tasks = JoinSet::new();
    for subscriber in subscribers {
        let expected_payload_len = payload.len();
        subscriber_tasks.spawn(async move {
            let mut metrics = SubscriberMetrics::default();
            for _ in 0..expected_per_subscriber {
                let content = subscriber.recv_async().await.unwrap();
                let bytes = match content {
                    ProcessedMessageContent::ApplicationMessage(app_msg) => app_msg.into_bytes(),
                    other => panic!("expected application message, got {other:?}"),
                };
                let (_, _, sent_at_ns, received_payload) = decode_message(bytes.as_slice());
                let latency_ns = now_nanos().saturating_sub(sent_at_ns);

                assert_eq!(received_payload.len(), expected_payload_len);
                metrics.received_messages += 1;
                metrics.received_bytes += bytes.len() as u64;
                metrics.latencies_ns.push(latency_ns);
            }
            metrics
        });
    }

    let started = Instant::now();
    let mut offered_bytes = 0u64;
    for sequence in 0..config.messages as u64 {
        let publisher_idx = (sequence as usize) % publishers.len();
        let encoded = encode_message(publisher_idx as u32, sequence, now_nanos(), payload);
        offered_bytes += encoded.len() as u64;
        publishers[publisher_idx].put(encoded).await.unwrap();
    }
    let elapsed = started.elapsed();

    collect_results(
        subscriber_tasks,
        config.messages as u64,
        offered_bytes,
        elapsed,
    )
    .await
}

async fn collect_results(
    mut subscriber_tasks: JoinSet<SubscriberMetrics>,
    offered_messages: u64,
    offered_bytes: u64,
    elapsed: Duration,
) -> BenchResult {
    let mut delivered_messages = 0u64;
    let mut delivered_bytes = 0u64;
    let mut latencies_ns = Vec::new();

    while let Some(result) = subscriber_tasks.join_next().await {
        let metrics = result.unwrap();
        delivered_messages += metrics.received_messages;
        delivered_bytes += metrics.received_bytes;
        latencies_ns.extend(metrics.latencies_ns);
    }

    BenchResult {
        offered_messages,
        offered_bytes,
        delivered_messages,
        delivered_bytes,
        elapsed,
        latencies_ns,
    }
}

#[derive(Debug, Default)]
struct SubscriberMetrics {
    received_messages: u64,
    received_bytes: u64,
    latencies_ns: Vec<u128>,
}

#[derive(Debug)]
struct BenchResult {
    offered_messages: u64,
    offered_bytes: u64,
    delivered_messages: u64,
    delivered_bytes: u64,
    elapsed: Duration,
    latencies_ns: Vec<u128>,
}

fn print_result(config: &BenchConfig, result: &BenchResult) {
    let mut latencies_ns = result.latencies_ns.clone();
    latencies_ns.sort_unstable();

    println!(
        "transport={:?} pubs={} subs={} payload={}B messages={} elapsed={:.3}s",
        config.transport,
        config.topology.publishers,
        config.topology.subscribers,
        config.payload_bytes,
        config.messages,
        result.elapsed.as_secs_f64(),
    );
    println!(
        "offered: msgs={} msg/s={:.2} bytes={} bytes/s={:.2}",
        result.offered_messages,
        result.offered_messages as f64 / result.elapsed.as_secs_f64(),
        result.offered_bytes,
        result.offered_bytes as f64 / result.elapsed.as_secs_f64(),
    );
    println!(
        "delivered: msgs={} msg/s={:.2} bytes={} bytes/s={:.2}",
        result.delivered_messages,
        result.delivered_messages as f64 / result.elapsed.as_secs_f64(),
        result.delivered_bytes,
        result.delivered_bytes as f64 / result.elapsed.as_secs_f64(),
    );
    println!(
        "latency: p50={:.3}ms p95={:.3}ms p99={:.3}ms max={:.3}ms",
        percentile_ms(&latencies_ns, 0.50),
        percentile_ms(&latencies_ns, 0.95),
        percentile_ms(&latencies_ns, 0.99),
        latencies_ns.last().copied().unwrap_or_default() as f64 / 1_000_000.0,
    );
}

fn percentile_ms(sorted_latencies_ns: &[u128], percentile: f64) -> f64 {
    if sorted_latencies_ns.is_empty() {
        return 0.0;
    }

    let idx = ((sorted_latencies_ns.len() - 1) as f64 * percentile).round() as usize;
    sorted_latencies_ns[idx] as f64 / 1_000_000.0
}

fn now_nanos() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos()
}

fn encode_message(publisher_id: u32, sequence: u64, send_time_ns: u128, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + 8 + 16 + payload.len());
    out.extend_from_slice(&publisher_id.to_le_bytes());
    out.extend_from_slice(&sequence.to_le_bytes());
    out.extend_from_slice(&send_time_ns.to_le_bytes());
    out.extend_from_slice(payload);
    out
}

fn decode_message(bytes: &[u8]) -> (u32, u64, u128, &[u8]) {
    let publisher_id = u32::from_le_bytes(bytes[0..4].try_into().unwrap());
    let sequence = u64::from_le_bytes(bytes[4..12].try_into().unwrap());
    let send_time_ns = u128::from_le_bytes(bytes[12..28].try_into().unwrap());
    let payload = &bytes[28..];
    (publisher_id, sequence, send_time_ns, payload)
}

async fn run_sequential_pubsub_messaging_benchmark(config: &BenchConfig) {
    let payload = vec![0u8; config.payload_bytes];
    let result = match config.transport {
        Transport::BaseZenoh => run_sequential_base_pubsub(config, &payload).await,
        Transport::ZenohMls => run_sequential_mls_pubsub(config, &payload).await,
    };

    print_result(config, &result);
}

async fn run_sequential_base_pubsub(config: &BenchConfig, payload: &[u8]) -> BenchResult {
    let key_expr: OwnedKeyExpr = "bench/pubsub".parse().unwrap();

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
        "opened base zenoh sessions: {} publishers, {} subscribers",
        publisher_sessions.len(),
        subscriber_sessions.len(),
    );

    tokio::time::sleep(Duration::from_millis(50)).await;

    let started = Instant::now();
    let mut offered_bytes = 0u64;
    let mut delivered_messages = 0u64;
    let mut delivered_bytes = 0u64;
    let mut latencies_ns = Vec::new();

    for sequence in 0..config.messages as u64 {
        let publisher_idx = (sequence as usize) % publishers.len();
        let encoded = encode_message(publisher_idx as u32, sequence, now_nanos(), payload);
        offered_bytes += encoded.len() as u64;
        publishers[publisher_idx].put(encoded).await.unwrap();

        match subscribers.as_slice() {
            [subscriber] => {
                let sample = subscriber.recv_async().await.unwrap();
                let bytes = sample.payload().to_bytes();
                let (_, _, sent_at_ns, received_payload) = decode_message(bytes.as_ref());
                let latency_ns = now_nanos().saturating_sub(sent_at_ns);

                assert_eq!(received_payload.len(), payload.len());
                delivered_messages += 1;
                delivered_bytes += bytes.len() as u64;
                latencies_ns.push(latency_ns);
            }
            [subscriber_a, subscriber_b] => {
                let (sample_a, sample_b) =
                    join!(subscriber_a.recv_async(), subscriber_b.recv_async());
                for sample in [sample_a.unwrap(), sample_b.unwrap()] {
                    let bytes = sample.payload().to_bytes();
                    let (_, _, sent_at_ns, received_payload) = decode_message(bytes.as_ref());
                    let latency_ns = now_nanos().saturating_sub(sent_at_ns);

                    assert_eq!(received_payload.len(), payload.len());
                    delivered_messages += 1;
                    delivered_bytes += bytes.len() as u64;
                    latencies_ns.push(latency_ns);
                }
            }
            _ => unimplemented!("sequential mode currently supports 1 or 2 subscribers"),
        }
    }

    BenchResult {
        offered_messages: config.messages as u64,
        offered_bytes,
        delivered_messages,
        delivered_bytes,
        elapsed: started.elapsed(),
        latencies_ns,
    }
}

async fn run_sequential_mls_pubsub(config: &BenchConfig, payload: &[u8]) -> BenchResult {
    let key_expr: OwnedKeyExpr = "bench/pubsub".parse().unwrap();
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

    tokio::time::sleep(Duration::from_millis(5)).await;

    let mut publishers = Vec::new();
    for (session, id) in publisher_sessions.iter().zip(publisher_ids.iter()) {
        let publisher = session
            .declare_publisher(&key_expr, id.as_bytes().to_vec())
            .await
            .unwrap();
        publishers.push(publisher);
    }

    let mut subscribers = Vec::new();
    for (session, id) in subscriber_sessions.iter().zip(subscriber_ids.iter()) {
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

    tokio::time::sleep(Duration::from_millis(50)).await;

    let started = Instant::now();
    let mut offered_bytes = 0u64;
    let mut delivered_messages = 0u64;
    let mut delivered_bytes = 0u64;
    let mut latencies_ns = Vec::new();

    for sequence in 0..config.messages as u64 {
        let publisher_idx = (sequence as usize) % publishers.len();
        let encoded = encode_message(publisher_idx as u32, sequence, now_nanos(), payload);
        offered_bytes += encoded.len() as u64;
        publishers[publisher_idx].put(encoded).await.unwrap();

        match subscribers.as_slice() {
            [subscriber] => {
                let content = subscriber.recv_async().await.unwrap();
                let bytes = match content {
                    ProcessedMessageContent::ApplicationMessage(app_msg) => app_msg.into_bytes(),
                    other => panic!("expected application message, got {other:?}"),
                };
                let (_, _, sent_at_ns, received_payload) = decode_message(bytes.as_slice());
                let latency_ns = now_nanos().saturating_sub(sent_at_ns);

                assert_eq!(received_payload.len(), payload.len());
                delivered_messages += 1;
                delivered_bytes += bytes.len() as u64;
                latencies_ns.push(latency_ns);
            }
            [subscriber_a, subscriber_b] => {
                let (content_a, content_b) =
                    join!(subscriber_a.recv_async(), subscriber_b.recv_async());
                for content in [content_a.unwrap(), content_b.unwrap()] {
                    let bytes = match content {
                        ProcessedMessageContent::ApplicationMessage(app_msg) => {
                            app_msg.into_bytes()
                        }
                        other => panic!("expected application message, got {other:?}"),
                    };
                    let (_, _, sent_at_ns, received_payload) = decode_message(bytes.as_slice());
                    let latency_ns = now_nanos().saturating_sub(sent_at_ns);

                    assert_eq!(received_payload.len(), payload.len());
                    delivered_messages += 1;
                    delivered_bytes += bytes.len() as u64;
                    latencies_ns.push(latency_ns);
                }
            }
            _ => unimplemented!("sequential mode currently supports 1 or 2 subscribers"),
        }
    }

    BenchResult {
        offered_messages: config.messages as u64,
        offered_bytes,
        delivered_messages,
        delivered_bytes,
        elapsed: started.elapsed(),
        latencies_ns,
    }
}

fn node_ids(prefix: &str, count: usize) -> Vec<String> {
    (0..count).map(|i| format!("{prefix}-{i}")).collect()
}
