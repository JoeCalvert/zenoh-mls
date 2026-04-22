use std::{
    collections::{HashMap, HashSet},
    fs,
    path::{Path, PathBuf},
    process::Command as ProcessCommand,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use comfy_table::{ContentArrangement, Table, presets::UTF8_FULL};
use futures::future::join_all;
use openmls::prelude::ProcessedMessageContent;
use serde::{Deserialize, Serialize};
use tokio::{
    sync::{Mutex, mpsc},
    task::{JoinHandle, JoinSet},
};
use zenoh::{Config, key_expr::OwnedKeyExpr};
use zenoh_mls::{AllowAllAuthService, MlsSession, MlsSubscriber, ZenohMlsConfig};

const STEADY_SCENARIOS: &[Scenario] = &[Scenario::Saturated, Scenario::Sequential];
const TRANSPORTS: &[Transport] = &[Transport::Zenoh, Transport::ZenohMls];
const PAYLOAD_BYTES: &[usize] = &[32, 256, 1024];
const PUBLISHERS: &[usize] = &[1, 2, 4, 8];
const SUBSCRIBERS: &[usize] = &[1, 2, 4, 8];
const CHURN_PUBLISHERS: &[usize] = &[1, 2];
const CHURN_SUBSCRIBERS: &[usize] = &[2, 4, 8];
const MESSAGES: usize = 100;
const CHURN_TRAFFIC_INTERVAL: Duration = Duration::from_millis(10);
const CHURN_OP_TIMEOUT: Duration = Duration::from_secs(15);
const CHURN_CONVERGENCE_TIMEOUT: Duration = Duration::from_secs(15);
const CHURN_SETTLE: Duration = Duration::from_millis(250);
const CSV_OUTPUT_DIR: &str = "benchmarks";
const CASE_ENV: &str = "ZENOH_MLS_BENCH_CASE";
const JSON_PREFIX: &str = "__BENCH_JSON__=";

#[derive(Copy, Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
enum Scenario {
    Saturated,
    Sequential,
    Churn,
}

impl Scenario {
    fn as_str(self) -> &'static str {
        match self {
            Self::Saturated => "saturated",
            Self::Sequential => "sequential",
            Self::Churn => "churn",
        }
    }
}

#[derive(Copy, Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
enum Transport {
    Zenoh,
    ZenohMls,
}

impl Transport {
    fn as_str(self) -> &'static str {
        match self {
            Self::Zenoh => "zenoh",
            Self::ZenohMls => "zenoh-mls",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Topology {
    publishers: usize,
    subscribers: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct BenchConfig {
    scenario: Scenario,
    transport: Transport,
    topology: Topology,
    payload_bytes: usize,
    messages: usize,
}

#[derive(Debug)]
struct BenchResult {
    offered_messages: u64,
    offered_bytes: u64,
    delivered_messages: u64,
    delivered_bytes: u64,
    send_elapsed: Duration,
    completion_elapsed: Duration,
    latencies_ns: Vec<u128>,
    churn: Option<ChurnStats>,
}

#[derive(Debug, Serialize, Deserialize)]
struct LatencyStats {
    p50_ms: f64,
    p95_ms: f64,
    p99_ms: f64,
    max_ms: f64,
}

#[derive(Debug, Serialize, Deserialize)]
struct MatrixRow {
    scenario: Scenario,
    transport: Transport,
    publishers: usize,
    subscribers: usize,
    payload_bytes: usize,
    send_elapsed_s: f64,
    completion_elapsed_s: f64,
    offered_msg_s: f64,
    delivered_msg_s: f64,
    offered_bytes_s: f64,
    delivered_bytes_s: f64,
    latency: LatencyStats,
    churn_successes: u64,
    churn_failures: u64,
    churn_timeouts: u64,
    churn_completion_p50_ms: f64,
    churn_completion_p95_ms: f64,
    churn_recovery_p50_ms: f64,
    churn_recovery_p95_ms: f64,
}

impl MatrixRow {
    fn from_result(config: &BenchConfig, result: &BenchResult) -> Self {
        let latency = latency_stats(&result.latencies_ns);
        let churn = result.churn.as_ref();
        let completion_stats = churn.map(|stats| latency_stats(&stats.completion_latencies_ns));
        let recovery_stats = churn.map(|stats| latency_stats(&stats.recovery_latencies_ns));

        Self {
            scenario: config.scenario,
            transport: config.transport,
            publishers: config.topology.publishers,
            subscribers: config.topology.subscribers,
            payload_bytes: config.payload_bytes,
            send_elapsed_s: result.send_elapsed.as_secs_f64(),
            completion_elapsed_s: result.completion_elapsed.as_secs_f64(),
            offered_msg_s: rate(result.offered_messages, result.send_elapsed),
            delivered_msg_s: rate(result.delivered_messages, result.completion_elapsed),
            offered_bytes_s: rate(result.offered_bytes, result.send_elapsed),
            delivered_bytes_s: rate(result.delivered_bytes, result.completion_elapsed),
            latency,
            churn_successes: churn.map_or(0, |stats| stats.successes),
            churn_failures: churn.map_or(0, |stats| stats.failures),
            churn_timeouts: churn.map_or(0, |stats| stats.timeouts),
            churn_completion_p50_ms: completion_stats.as_ref().map_or(0.0, |stats| stats.p50_ms),
            churn_completion_p95_ms: completion_stats.as_ref().map_or(0.0, |stats| stats.p95_ms),
            churn_recovery_p50_ms: recovery_stats.as_ref().map_or(0.0, |stats| stats.p50_ms),
            churn_recovery_p95_ms: recovery_stats.as_ref().map_or(0.0, |stats| stats.p95_ms),
        }
    }
}

#[derive(Debug, Default)]
struct SubscriberMetrics {
    received_messages: u64,
    received_bytes: u64,
    latencies_ns: Vec<u128>,
}

#[derive(Debug)]
struct AggregateMetrics {
    delivered_messages: u64,
    delivered_bytes: u64,
    latencies_ns: Vec<u128>,
}

#[derive(Debug, Default)]
struct ChurnStats {
    successes: u64,
    failures: u64,
    timeouts: u64,
    completion_latencies_ns: Vec<u128>,
    recovery_latencies_ns: Vec<u128>,
}

#[derive(Debug, Default)]
struct ChurnTrafficMetrics {
    delivered_messages: u64,
    delivered_bytes: u64,
    latencies_ns: Vec<u128>,
    last_sequences: HashMap<String, u64>,
}

#[derive(Debug)]
enum SubscriberCommand {
    Stop,
}

struct ChurnSubscriber {
    command_tx: mpsc::UnboundedSender<SubscriberCommand>,
    task: JoinHandle<MlsSubscriber>,
}

#[tokio::main]
async fn main() {
    if let Ok(case_json) = std::env::var(CASE_ENV) {
        let config: BenchConfig =
            serde_json::from_str(&case_json).expect("invalid benchmark case JSON");
        let result = run_benchmark(&config).await;
        let row = MatrixRow::from_result(&config, &result);
        println!("{JSON_PREFIX}{}", serde_json::to_string(&row).unwrap());
        return;
    }

    run_matrix().await;
}

async fn run_matrix() {
    let configs = build_matrix_configs();
    let total = configs.len();
    let mut rows = Vec::with_capacity(total);

    for (index, config) in configs.iter().enumerate() {
        println!(
            "[{}/{}] scenario={} transport={} payload={} pubs={} subs={} messages={}",
            index + 1,
            total,
            config.scenario.as_str(),
            config.transport.as_str(),
            config.payload_bytes,
            config.topology.publishers,
            config.topology.subscribers,
            config.messages,
        );

        rows.push(run_matrix_case(config));
    }

    let csv_path = PathBuf::from(CSV_OUTPUT_DIR).join(format!(
        "benchmark-matrix-{}.csv",
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs()
    ));
    write_matrix_csv(&csv_path, &rows);
    print_matrix_report(&rows);
    println!("CSV written to {}", csv_path.display());
}

fn build_matrix_configs() -> Vec<BenchConfig> {
    let mut configs = Vec::new();
    for &scenario in STEADY_SCENARIOS {
        for &transport in TRANSPORTS {
            for &payload_bytes in PAYLOAD_BYTES {
                for &publishers in PUBLISHERS {
                    for &subscribers in SUBSCRIBERS {
                        configs.push(BenchConfig {
                            scenario,
                            transport,
                            topology: Topology {
                                publishers,
                                subscribers,
                            },
                            payload_bytes,
                            messages: MESSAGES,
                        });
                    }
                }
            }
        }
    }

    for &payload_bytes in PAYLOAD_BYTES {
        for &publishers in CHURN_PUBLISHERS {
            for &subscribers in CHURN_SUBSCRIBERS {
                configs.push(BenchConfig {
                    scenario: Scenario::Churn,
                    transport: Transport::ZenohMls,
                    topology: Topology {
                        publishers,
                        subscribers,
                    },
                    payload_bytes,
                    messages: MESSAGES,
                });
            }
        }
    }

    configs
}

fn run_matrix_case(config: &BenchConfig) -> MatrixRow {
    let exe = std::env::current_exe().expect("failed to resolve current executable path");
    let case_json = serde_json::to_string(config).expect("failed to encode benchmark case");
    let output = ProcessCommand::new(exe)
        .env(CASE_ENV, &case_json)
        .output()
        .expect("failed to execute matrix benchmark case subprocess");

    if !output.status.success() {
        panic!(
            "matrix benchmark case failed\nstdout:\n{}\nstderr:\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr),
        );
    }

    let stdout = String::from_utf8_lossy(&output.stdout);
    let json_line = stdout
        .lines()
        .find_map(|line| line.strip_prefix(JSON_PREFIX))
        .expect("matrix benchmark case did not produce a JSON result line");

    serde_json::from_str(json_line).expect("failed to decode matrix benchmark JSON result")
}

async fn run_benchmark(config: &BenchConfig) -> BenchResult {
    let payload = vec![0u8; config.payload_bytes];

    match (config.scenario, config.transport) {
        (Scenario::Saturated, Transport::Zenoh) => {
            run_saturated_zenoh_pubsub(config, &payload).await
        }
        (Scenario::Saturated, Transport::ZenohMls) => {
            run_saturated_zenoh_mls_pubsub(config, &payload).await
        }
        (Scenario::Sequential, Transport::Zenoh) => {
            run_sequential_zenoh_pubsub(config, &payload).await
        }
        (Scenario::Sequential, Transport::ZenohMls) => {
            run_sequential_zenoh_mls_pubsub(config, &payload).await
        }
        (Scenario::Churn, Transport::ZenohMls) => {
            run_churn_zenoh_mls_pubsub(config, &payload).await
        }
        (Scenario::Churn, Transport::Zenoh) => panic!("churn benchmark requires zenoh-mls"),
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

    BenchResult {
        offered_messages: config.messages as u64,
        offered_bytes,
        delivered_messages: aggregate.delivered_messages,
        delivered_bytes: aggregate.delivered_bytes,
        send_elapsed,
        completion_elapsed,
        latencies_ns: aggregate.latencies_ns,
        churn: None,
    }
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

    BenchResult {
        offered_messages: config.messages as u64,
        offered_bytes,
        delivered_messages: aggregate.delivered_messages,
        delivered_bytes: aggregate.delivered_bytes,
        send_elapsed,
        completion_elapsed,
        latencies_ns: aggregate.latencies_ns,
        churn: None,
    }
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
        delivered_messages,
        delivered_bytes,
        send_elapsed: elapsed,
        completion_elapsed: elapsed,
        latencies_ns,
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
        delivered_messages,
        delivered_bytes,
        send_elapsed: elapsed,
        completion_elapsed: elapsed,
        latencies_ns,
        churn: None,
    }
}

async fn run_churn_zenoh_mls_pubsub(config: &BenchConfig, payload: &[u8]) -> BenchResult {
    let key_expr = benchmark_key_expr(config);
    let publisher_ids = node_ids("publisher", config.topology.publishers);
    let subscriber_ids = node_ids("subscriber", config.topology.subscribers);

    let mut publisher_sessions = Vec::new();
    for id in &publisher_ids {
        publisher_sessions.push(
            MlsSession::open(ZenohMlsConfig {
                mls_identity: id.clone().into_bytes(),
                ..Default::default()
            })
            .await
            .unwrap(),
        );
    }

    let mut subscriber_sessions = Vec::new();
    for id in &subscriber_ids {
        subscriber_sessions.push(
            MlsSession::open(ZenohMlsConfig {
                mls_identity: id.clone().into_bytes(),
                ..Default::default()
            })
            .await
            .unwrap(),
        );
    }

    publisher_sessions[0]
        .enable_mls(&key_expr, Arc::new(AllowAllAuthService))
        .await
        .unwrap();
    tokio::time::sleep(CHURN_SETTLE).await;

    let mut publishers = Vec::new();
    for (session, id) in publisher_sessions.iter().zip(&publisher_ids) {
        publishers.push(
            session
                .declare_publisher(&key_expr, id.as_bytes().to_vec())
                .await
                .unwrap(),
        );
    }

    let baseline = Instant::now();
    let metrics = Arc::new(Mutex::new(ChurnTrafficMetrics::default()));
    let stop = Arc::new(AtomicBool::new(false));
    let sent_sequences = Arc::new(AtomicU64::new(0));

    let mut active_subscribers = HashMap::new();
    let mut active_expected = HashSet::new();
    for (session, id) in subscriber_sessions.iter().zip(&subscriber_ids) {
        let subscriber = session
            .declare_subscriber(&key_expr, id.as_bytes().to_vec())
            .await
            .unwrap();
        active_expected.insert(id.clone());
        active_subscribers.insert(
            id.clone(),
            spawn_churn_subscriber(id.clone(), subscriber, baseline, metrics.clone()),
        );
    }

    println!(
        "opened churn benchmark: {} publishers, {} initial subscribers; membership service on publisher-0",
        publishers.len(),
        active_expected.len(),
    );

    tokio::time::sleep(Duration::from_millis(settle_ms(config))).await;

    let payload_owned = payload.to_vec();
    let send_started = Instant::now();
    let sender_stop = stop.clone();
    let sender_sequences = sent_sequences.clone();
    let sender_task = tokio::spawn(async move {
        let mut offered_messages = 0u64;
        let mut offered_bytes = 0u64;
        let mut publisher_idx = 0usize;

        while !sender_stop.load(Ordering::Relaxed) {
            let sequence = sender_sequences.fetch_add(1, Ordering::Relaxed);
            let encoded = encode_message(
                publisher_idx as u32,
                sequence,
                baseline.elapsed().as_nanos(),
                &payload_owned,
            );
            offered_messages += 1;
            offered_bytes += encoded.len() as u64;
            let _ = publishers[publisher_idx].put(encoded).await;
            publisher_idx = (publisher_idx + 1) % publishers.len();
            tokio::time::sleep(CHURN_TRAFFIC_INTERVAL).await;
        }

        (offered_messages, offered_bytes)
    });

    let mut churn = ChurnStats::default();

    run_churn_operation(
        &mut churn,
        async {
            subscriber_sessions[0]
                .update_own_key_package(&key_expr)
                .await
        },
        &sent_sequences,
        &metrics,
        &active_expected,
    )
    .await;

    let join0_id = "joiner-0".to_string();
    if let Some(handle) = join_churn_subscriber(
        &mut churn,
        &key_expr,
        &join0_id,
        &sent_sequences,
        &metrics,
        &active_expected,
        baseline,
    )
    .await
    {
        active_expected.insert(join0_id.clone());
        active_subscribers.insert(join0_id.clone(), handle);
    }

    run_churn_operation(
        &mut churn,
        async {
            publisher_sessions[0]
                .update_own_key_package(&key_expr)
                .await
        },
        &sent_sequences,
        &metrics,
        &active_expected,
    )
    .await;

    if let Some(subscriber) = active_subscribers.remove(&subscriber_ids[0]) {
        active_expected.remove(&subscriber_ids[0]);
        run_churn_operation(
            &mut churn,
            async move {
                let _ = subscriber.command_tx.send(SubscriberCommand::Stop);
                let subscriber = subscriber.task.await.unwrap();
                subscriber.undeclare().await
            },
            &sent_sequences,
            &metrics,
            &active_expected,
        )
        .await;
    }

    let join1_id = "joiner-1".to_string();
    if let Some(handle) = join_churn_subscriber(
        &mut churn,
        &key_expr,
        &join1_id,
        &sent_sequences,
        &metrics,
        &active_expected,
        baseline,
    )
    .await
    {
        active_expected.insert(join1_id.clone());
        active_subscribers.insert(join1_id.clone(), handle);
    }

    if active_subscribers.contains_key(&join0_id) {
        active_expected.remove(&join0_id);
        run_churn_operation(
            &mut churn,
            async {
                publisher_sessions[0]
                    .remove_member(&key_expr, join0_id.as_bytes())
                    .await
            },
            &sent_sequences,
            &metrics,
            &active_expected,
        )
        .await;
        if let Some(handle) = active_subscribers.remove(&join0_id) {
            let _ = handle.command_tx.send(SubscriberCommand::Stop);
            let _ = handle.task.await;
        }
    }

    tokio::time::sleep(Duration::from_millis(250)).await;
    stop.store(true, Ordering::Relaxed);
    let (offered_messages, offered_bytes) = sender_task.await.unwrap();
    let send_elapsed = send_started.elapsed();

    for (_, subscriber) in active_subscribers {
        let _ = subscriber.command_tx.send(SubscriberCommand::Stop);
        let _ = subscriber.task.await;
    }

    let completion_elapsed = send_started.elapsed();
    let metrics = Arc::try_unwrap(metrics)
        .expect("churn metrics still shared")
        .into_inner();

    BenchResult {
        offered_messages,
        offered_bytes,
        delivered_messages: metrics.delivered_messages,
        delivered_bytes: metrics.delivered_bytes,
        send_elapsed,
        completion_elapsed,
        latencies_ns: metrics.latencies_ns,
        churn: Some(churn),
    }
}

fn spawn_churn_subscriber(
    identity: String,
    subscriber: MlsSubscriber,
    baseline: Instant,
    metrics: Arc<Mutex<ChurnTrafficMetrics>>,
) -> ChurnSubscriber {
    let (command_tx, mut command_rx) = mpsc::unbounded_channel();
    let task_identity = identity.clone();
    let task = tokio::spawn(async move {
        let subscriber = subscriber;
        loop {
            tokio::select! {
                Some(SubscriberCommand::Stop) = command_rx.recv() => break,
                result = subscriber.recv_async() => {
                    match result {
                        Ok(ProcessedMessageContent::ApplicationMessage(app_msg)) => {
                            let bytes = app_msg.into_bytes();
                            let (_, sequence, sent_at_ns, _) = decode_message(bytes.as_slice());
                            let latency_ns = baseline.elapsed().as_nanos().saturating_sub(sent_at_ns);
                            let mut guard = metrics.lock().await;
                            guard.delivered_messages += 1;
                            guard.delivered_bytes += bytes.len() as u64;
                            guard.latencies_ns.push(latency_ns);
                            guard.last_sequences.insert(task_identity.clone(), sequence);
                        }
                        Ok(_) => {}
                        Err(_) => break,
                    }
                }
            }
        }
        subscriber
    });

    ChurnSubscriber { command_tx, task }
}

async fn join_churn_subscriber(
    churn: &mut ChurnStats,
    key_expr: &OwnedKeyExpr,
    identity: &str,
    sent_sequences: &Arc<AtomicU64>,
    metrics: &Arc<Mutex<ChurnTrafficMetrics>>,
    active_expected: &HashSet<String>,
    baseline: Instant,
) -> Option<ChurnSubscriber> {
    let op_started = Instant::now();
    let session = match tokio::time::timeout(
        CHURN_OP_TIMEOUT,
        MlsSession::open(ZenohMlsConfig {
            mls_identity: identity.as_bytes().to_vec(),
            ..Default::default()
        }),
    )
    .await
    {
        Ok(Ok(session)) => session,
        Ok(Err(_)) => {
            churn.failures += 1;
            return None;
        }
        Err(_) => {
            churn.timeouts += 1;
            return None;
        }
    };

    let subscriber = match tokio::time::timeout(
        CHURN_OP_TIMEOUT,
        session.declare_subscriber(key_expr, identity.as_bytes().to_vec()),
    )
    .await
    {
        Ok(Ok(subscriber)) => subscriber,
        Ok(Err(_)) => {
            churn.failures += 1;
            return None;
        }
        Err(_) => {
            churn.timeouts += 1;
            return None;
        }
    };

    let completion_ns = op_started.elapsed().as_nanos();
    churn.completion_latencies_ns.push(completion_ns);

    let handle =
        spawn_churn_subscriber(identity.to_string(), subscriber, baseline, metrics.clone());

    let mut expected = active_expected.clone();
    expected.insert(identity.to_string());
    if let Some(recovery_ns) = wait_for_convergence(sent_sequences, metrics, &expected).await {
        churn.successes += 1;
        churn
            .recovery_latencies_ns
            .push(completion_ns_plus(completion_ns, recovery_ns));
    } else {
        churn.timeouts += 1;
    }

    Some(handle)
}

async fn run_churn_operation<F, E>(
    churn: &mut ChurnStats,
    operation: F,
    sent_sequences: &Arc<AtomicU64>,
    metrics: &Arc<Mutex<ChurnTrafficMetrics>>,
    active_expected: &HashSet<String>,
) where
    F: std::future::Future<Output = Result<(), E>>,
{
    let op_started = Instant::now();
    let result = tokio::time::timeout(CHURN_OP_TIMEOUT, operation).await;
    let completion_ns = op_started.elapsed().as_nanos();

    match result {
        Ok(Ok(())) => {
            churn.completion_latencies_ns.push(completion_ns);
            if let Some(recovery_ns) =
                wait_for_convergence(sent_sequences, metrics, active_expected).await
            {
                churn.successes += 1;
                churn
                    .recovery_latencies_ns
                    .push(completion_ns_plus(completion_ns, recovery_ns));
            } else {
                churn.timeouts += 1;
            }
        }
        Ok(Err(_)) => churn.failures += 1,
        Err(_) => churn.timeouts += 1,
    }
}

async fn wait_for_convergence(
    sent_sequences: &Arc<AtomicU64>,
    metrics: &Arc<Mutex<ChurnTrafficMetrics>>,
    active_expected: &HashSet<String>,
) -> Option<u128> {
    if active_expected.is_empty() {
        return Some(0);
    }

    let wait_started = Instant::now();
    let target_sequence = sent_sequences.load(Ordering::Relaxed).saturating_add(1);
    let deadline = Instant::now() + CHURN_CONVERGENCE_TIMEOUT;

    loop {
        {
            let guard = metrics.lock().await;
            if active_expected.iter().all(|identity| {
                guard
                    .last_sequences
                    .get(identity)
                    .copied()
                    .is_some_and(|sequence| sequence >= target_sequence)
            }) {
                return Some(wait_started.elapsed().as_nanos());
            }
        }

        if Instant::now() >= deadline {
            return None;
        }

        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

async fn collect_results(mut subscriber_tasks: JoinSet<SubscriberMetrics>) -> AggregateMetrics {
    let mut delivered_messages = 0u64;
    let mut delivered_bytes = 0u64;
    let mut latencies_ns = Vec::new();

    while let Some(result) = subscriber_tasks.join_next().await {
        let metrics = result.unwrap();
        delivered_messages += metrics.received_messages;
        delivered_bytes += metrics.received_bytes;
        latencies_ns.extend(metrics.latencies_ns);
    }

    AggregateMetrics {
        delivered_messages,
        delivered_bytes,
        latencies_ns,
    }
}

fn print_matrix_report(rows: &[MatrixRow]) {
    let mut table = Table::new();
    table.load_preset(UTF8_FULL);
    table.set_content_arrangement(ContentArrangement::Dynamic);
    table.set_header(vec![
        "scenario",
        "transport",
        "payload",
        "pubs",
        "subs",
        "send ms",
        "complete ms",
        "offered msg/s",
        "delivered msg/s",
        "offered B/s",
        "delivered B/s",
        "p50 ms",
        "p95 ms",
        "p99 ms",
        "max ms",
        "churn ok",
        "churn fail",
        "churn to",
        "op p50 ms",
        "op p95 ms",
        "rec p50 ms",
        "rec p95 ms",
    ]);

    for row in rows {
        table.add_row(vec![
            row.scenario.as_str().into(),
            row.transport.as_str().into(),
            row.payload_bytes.to_string(),
            row.publishers.to_string(),
            row.subscribers.to_string(),
            format!("{:.3}", row.send_elapsed_s * 1_000.0),
            format!("{:.3}", row.completion_elapsed_s * 1_000.0),
            format!("{:.2}", row.offered_msg_s),
            format!("{:.2}", row.delivered_msg_s),
            format!("{:.2}", row.offered_bytes_s),
            format!("{:.2}", row.delivered_bytes_s),
            format!("{:.3}", row.latency.p50_ms),
            format!("{:.3}", row.latency.p95_ms),
            format!("{:.3}", row.latency.p99_ms),
            format!("{:.3}", row.latency.max_ms),
            row.churn_successes.to_string(),
            row.churn_failures.to_string(),
            row.churn_timeouts.to_string(),
            format!("{:.3}", row.churn_completion_p50_ms),
            format!("{:.3}", row.churn_completion_p95_ms),
            format!("{:.3}", row.churn_recovery_p50_ms),
            format!("{:.3}", row.churn_recovery_p95_ms),
        ]);
    }

    println!();
    println!("=== Benchmark Matrix Report ===");
    println!("{table}");
}

fn write_matrix_csv(path: &Path, rows: &[MatrixRow]) {
    if let Some(parent) = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
    {
        fs::create_dir_all(parent).expect("failed to create benchmark CSV output directory");
    }

    let mut csv = String::from(
        "scenario,transport,payload,pubs,subs,send_s,complete_s,offered_msg_s,delivered_msg_s,offered_B_s,delivered_B_s,p50_ms,p95_ms,p99_ms,max_ms,churn_successes,churn_failures,churn_timeouts,churn_completion_p50_ms,churn_completion_p95_ms,churn_recovery_p50_ms,churn_recovery_p95_ms\n",
    );

    for row in rows {
        csv.push_str(&format!(
            "{},{},{},{},{},{:.6},{:.6},{:.2},{:.2},{:.2},{:.2},{:.3},{:.3},{:.3},{:.3},{},{},{},{:.3},{:.3},{:.3},{:.3}\n",
            csv_escape(row.scenario.as_str()),
            csv_escape(row.transport.as_str()),
            row.payload_bytes,
            row.publishers,
            row.subscribers,
            row.send_elapsed_s,
            row.completion_elapsed_s,
            row.offered_msg_s,
            row.delivered_msg_s,
            row.offered_bytes_s,
            row.delivered_bytes_s,
            row.latency.p50_ms,
            row.latency.p95_ms,
            row.latency.p99_ms,
            row.latency.max_ms,
            row.churn_successes,
            row.churn_failures,
            row.churn_timeouts,
            row.churn_completion_p50_ms,
            row.churn_completion_p95_ms,
            row.churn_recovery_p50_ms,
            row.churn_recovery_p95_ms,
        ));
    }

    fs::write(path, csv).expect("failed to write benchmark CSV output");
}

fn csv_escape(value: &str) -> String {
    if value.chars().any(|ch| matches!(ch, ',' | '"' | '\n')) {
        format!("\"{}\"", value.replace('"', "\"\""))
    } else {
        value.to_owned()
    }
}

fn completion_ns_plus(a: u128, b: u128) -> u128 {
    a.saturating_add(b)
}

fn rate(count: u64, elapsed: Duration) -> f64 {
    let secs = elapsed.as_secs_f64();
    if secs == 0.0 {
        0.0
    } else {
        count as f64 / secs
    }
}

fn latency_stats(latencies_ns: &[u128]) -> LatencyStats {
    let mut sorted = latencies_ns.to_vec();
    sorted.sort_unstable();

    LatencyStats {
        p50_ms: percentile_ms(&sorted, 0.50),
        p95_ms: percentile_ms(&sorted, 0.95),
        p99_ms: percentile_ms(&sorted, 0.99),
        max_ms: sorted.last().copied().unwrap_or_default() as f64 / 1_000_000.0,
    }
}

fn percentile_ms(sorted_latencies_ns: &[u128], percentile: f64) -> f64 {
    if sorted_latencies_ns.is_empty() {
        return 0.0;
    }

    let idx = ((sorted_latencies_ns.len() - 1) as f64 * percentile).round() as usize;
    sorted_latencies_ns[idx] as f64 / 1_000_000.0
}

fn benchmark_key_expr(config: &BenchConfig) -> OwnedKeyExpr {
    format!(
        "bench/{}/{}/p{}/s{}/b{}/m{}",
        config.scenario.as_str(),
        config.transport.as_str(),
        config.topology.publishers,
        config.topology.subscribers,
        config.payload_bytes,
        config.messages,
    )
    .parse()
    .unwrap()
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

fn settle_ms(config: &BenchConfig) -> u64 {
    let sessions = (config.topology.publishers + config.topology.subscribers) as u64;
    300 + 50 * sessions
}

const RECV_TIMEOUT: Duration = Duration::from_secs(30);

fn split_messages(total: usize, partitions: usize) -> Vec<usize> {
    assert!(partitions > 0);
    let base = total / partitions;
    let rem = total % partitions;
    (0..partitions)
        .map(|i| base + if i < rem { 1 } else { 0 })
        .collect()
}

fn base_sequences(per_partition: &[usize]) -> Vec<u64> {
    let mut acc = 0u64;
    let mut out = Vec::with_capacity(per_partition.len());
    for &n in per_partition {
        out.push(acc);
        acc += n as u64;
    }
    out
}

fn node_ids(prefix: &str, count: usize) -> Vec<String> {
    (0..count).map(|i| format!("{prefix}-{i}")).collect()
}
