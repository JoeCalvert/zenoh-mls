use std::{
    fs,
    path::PathBuf,
    process::Command as ProcessCommand,
    sync::Arc,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use clap::{Parser, Subcommand, ValueEnum};
use comfy_table::{ContentArrangement, Table, presets::UTF8_FULL};
use futures::future::join_all;
use openmls::prelude::ProcessedMessageContent;
use serde::{Deserialize, Serialize};
use tokio::task::JoinSet;
use zenoh::{Config, key_expr::OwnedKeyExpr};
use zenoh_mls::{AllowAllAuthService, MlsSession, ZenohMlsConfig};

#[derive(Copy, Clone, Debug, Eq, PartialEq, Serialize, Deserialize, ValueEnum)]
enum Scenario {
    Saturated,
    Sequential,
}

impl Scenario {
    fn as_str(self) -> &'static str {
        match self {
            Self::Saturated => "saturated",
            Self::Sequential => "sequential",
        }
    }
}

#[derive(Copy, Clone, Debug, Eq, PartialEq, Serialize, Deserialize, ValueEnum)]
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

#[derive(Copy, Clone, Debug, Eq, PartialEq, ValueEnum)]
enum PayloadPreset {
    Small,
    Medium,
    Large,
}

impl PayloadPreset {
    fn bytes(self) -> usize {
        match self {
            Self::Small => 32,
            Self::Medium => 256,
            Self::Large => 1024,
        }
    }
}

#[derive(Debug, Parser)]
#[command(name = "benchmarks")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    Run(RunArgs),
    Matrix(MatrixArgs),
}

#[derive(Debug, Parser)]
struct RunArgs {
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

    #[arg(long, default_value_t = false, hide = true)]
    json: bool,
}

#[derive(Debug, Parser)]
struct MatrixArgs {
    #[arg(
        long,
        value_enum,
        value_delimiter = ',',
        default_value = "saturated,sequential"
    )]
    scenarios: Vec<Scenario>,

    #[arg(
        long,
        value_enum,
        value_delimiter = ',',
        default_value = "zenoh,zenoh-mls"
    )]
    transports: Vec<Transport>,

    #[arg(
        long,
        value_enum,
        value_delimiter = ',',
        default_value = "small,medium,large"
    )]
    payloads: Vec<PayloadPreset>,

    #[arg(long, value_delimiter = ',', default_value = "1,2,4,8")]
    publishers: Vec<usize>,

    #[arg(long, value_delimiter = ',', default_value = "1,2,4,8")]
    subscribers: Vec<usize>,

    #[arg(long, default_value_t = 100)]
    messages: usize,

    #[arg(long, default_value = "benchmarks/benchmark-matrix.csv")]
    csv_output: PathBuf,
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

impl TryFrom<RunArgs> for BenchConfig {
    type Error = String;

    fn try_from(args: RunArgs) -> Result<Self, Self::Error> {
        validate_topology(args.publishers, args.subscribers)?;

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
    let cli = Cli::parse();

    match cli.command {
        Command::Run(args) => {
            let json = args.json;
            let config = BenchConfig::try_from(args).expect("invalid benchmark configuration");
            let result = run_benchmark(&config).await;
            if json {
                println!(
                    "__BENCH_JSON__={}",
                    serde_json::to_string(&MatrixRow::from_result(&config, &result)).unwrap()
                );
            } else {
                print_result(&config, &result);
            }
        }
        Command::Matrix(args) => run_matrix(args).await,
    }
}

async fn run_matrix(args: MatrixArgs) {
    validate_matrix_args(&args).expect("invalid matrix benchmark configuration");

    let configs = build_matrix_configs(&args);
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

    write_matrix_csv(&args.csv_output, &rows);
    print_matrix_report(&rows);
    println!("CSV written to {}", args.csv_output.display());
}

fn run_matrix_case(config: &BenchConfig) -> MatrixRow {
    let exe = std::env::current_exe().expect("failed to resolve current executable path");
    let output = ProcessCommand::new(exe)
        .arg("run")
        .arg("--scenario")
        .arg(config.scenario.as_str())
        .arg("--transport")
        .arg(config.transport.as_str())
        .arg("--publishers")
        .arg(config.topology.publishers.to_string())
        .arg("--subscribers")
        .arg(config.topology.subscribers.to_string())
        .arg("--payload-bytes")
        .arg(config.payload_bytes.to_string())
        .arg("--messages")
        .arg(config.messages.to_string())
        .arg("--json")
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
        .find_map(|line| line.strip_prefix("__BENCH_JSON__="))
        .expect("matrix benchmark case did not produce a JSON result line");

    serde_json::from_str(json_line).expect("failed to decode matrix benchmark JSON result")
}

fn validate_topology(publishers: usize, subscribers: usize) -> Result<(), String> {
    if publishers < 1 {
        return Err("--publishers must be >= 1".into());
    }

    if subscribers < 1 {
        return Err("--subscribers must be >= 1".into());
    }

    Ok(())
}

fn validate_matrix_args(args: &MatrixArgs) -> Result<(), String> {
    if args.scenarios.is_empty() {
        return Err("--scenarios must not be empty".into());
    }

    if args.transports.is_empty() {
        return Err("--transports must not be empty".into());
    }

    if args.payloads.is_empty() {
        return Err("--payloads must not be empty".into());
    }

    if args.publishers.is_empty() {
        return Err("--publishers must not be empty".into());
    }

    if args.subscribers.is_empty() {
        return Err("--subscribers must not be empty".into());
    }

    for &publishers in &args.publishers {
        validate_topology(publishers, 1)?;
    }

    for &subscribers in &args.subscribers {
        validate_topology(1, subscribers)?;
    }

    Ok(())
}

fn build_matrix_configs(args: &MatrixArgs) -> Vec<BenchConfig> {
    let mut configs = Vec::new();

    for &scenario in &args.scenarios {
        for &transport in &args.transports {
            for &payload in &args.payloads {
                for &publishers in &args.publishers {
                    for &subscribers in &args.subscribers {
                        configs.push(BenchConfig {
                            scenario,
                            transport,
                            topology: Topology {
                                publishers,
                                subscribers,
                            },
                            payload_bytes: payload.bytes(),
                            messages: args.messages,
                        });
                    }
                }
            }
        }
    }

    configs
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

        let samples = join_all(subscribers.iter().map(|subscriber| subscriber.recv_async())).await;
        for sample in samples {
            let sample = sample.unwrap();
            let bytes = sample.payload().to_bytes();
            let (_, _, sent_at_ns, received_payload) = decode_message(bytes.as_ref());
            let latency_ns = now_nanos().saturating_sub(sent_at_ns);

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

        let contents = join_all(subscribers.iter().map(|subscriber| subscriber.recv_async())).await;
        for content in contents {
            let content = content.unwrap();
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

#[derive(Debug)]
struct BenchResult {
    offered_messages: u64,
    offered_bytes: u64,
    delivered_messages: u64,
    delivered_bytes: u64,
    send_elapsed: Duration,
    completion_elapsed: Duration,
    latencies_ns: Vec<u128>,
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
}

impl MatrixRow {
    fn from_result(config: &BenchConfig, result: &BenchResult) -> Self {
        let latency = latency_stats(&result.latencies_ns);
        Self {
            scenario: config.scenario,
            transport: config.transport,
            publishers: config.topology.publishers,
            subscribers: config.topology.subscribers,
            payload_bytes: config.payload_bytes,
            send_elapsed_s: result.send_elapsed.as_secs_f64(),
            completion_elapsed_s: result.completion_elapsed.as_secs_f64(),
            offered_msg_s: result.offered_messages as f64 / result.send_elapsed.as_secs_f64(),
            delivered_msg_s: result.delivered_messages as f64
                / result.completion_elapsed.as_secs_f64(),
            offered_bytes_s: result.offered_bytes as f64 / result.send_elapsed.as_secs_f64(),
            delivered_bytes_s: result.delivered_bytes as f64
                / result.completion_elapsed.as_secs_f64(),
            latency,
        }
    }
}

fn print_result(config: &BenchConfig, result: &BenchResult) {
    let latency = latency_stats(&result.latencies_ns);

    println!();
    println!("=== Benchmark Result ===");
    println!("scenario          : {}", config.scenario.as_str());
    println!("transport         : {}", config.transport.as_str());
    println!("publishers        : {}", config.topology.publishers);
    println!("subscribers       : {}", config.topology.subscribers);
    println!("payload           : {} B", config.payload_bytes);
    println!("messages          : {}", config.messages);
    println!(
        "send elapsed      : {:.3} s",
        result.send_elapsed.as_secs_f64()
    );
    println!(
        "completion elapsed: {:.3} s",
        result.completion_elapsed.as_secs_f64(),
    );
    println!();
    println!("throughput");
    println!(
        "  offered   {:>12} msgs  {:>12.2} msg/s  {:>12} B  {:>12.2} B/s",
        result.offered_messages,
        result.offered_messages as f64 / result.send_elapsed.as_secs_f64(),
        result.offered_bytes,
        result.offered_bytes as f64 / result.send_elapsed.as_secs_f64(),
    );
    println!(
        "  delivered {:>12} msgs  {:>12.2} msg/s  {:>12} B  {:>12.2} B/s",
        result.delivered_messages,
        result.delivered_messages as f64 / result.completion_elapsed.as_secs_f64(),
        result.delivered_bytes,
        result.delivered_bytes as f64 / result.completion_elapsed.as_secs_f64(),
    );
    println!();
    println!("latency");
    println!(
        "  p50 {:>10.3} ms    p95 {:>10.3} ms    p99 {:>10.3} ms    max {:>10.3} ms",
        latency.p50_ms, latency.p95_ms, latency.p99_ms, latency.max_ms,
    );
}

fn write_matrix_csv(path: &PathBuf, rows: &[MatrixRow]) {
    if let Some(parent) = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
    {
        fs::create_dir_all(parent).expect("failed to create benchmark CSV output directory");
    }

    let mut csv = String::from(
        "scenario,transport,payload,pubs,subs,send_s,complete_s,offered_msg_s,delivered_msg_s,offered_B_s,delivered_B_s,p50_ms,p95_ms,p99_ms,max_ms\n",
    );

    for row in rows {
        csv.push_str(&format!(
            "{},{},{},{},{},{:.3},{:.3},{:.2},{:.2},{:.2},{:.2},{:.3},{:.3},{:.3},{:.3}\n",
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
        "send s",
        "complete s",
        "offered msg/s",
        "delivered msg/s",
        "offered B/s",
        "delivered B/s",
        "p50 ms",
        "p95 ms",
        "p99 ms",
        "max ms",
    ]);

    for row in rows {
        table.add_row(vec![
            row.scenario.as_str().into(),
            row.transport.as_str().into(),
            row.payload_bytes.to_string(),
            row.publishers.to_string(),
            row.subscribers.to_string(),
            format!("{:.3}", row.send_elapsed_s),
            format!("{:.3}", row.completion_elapsed_s),
            format!("{:.2}", row.offered_msg_s),
            format!("{:.2}", row.delivered_msg_s),
            format!("{:.2}", row.offered_bytes_s),
            format!("{:.2}", row.delivered_bytes_s),
            format!("{:.3}", row.latency.p50_ms),
            format!("{:.3}", row.latency.p95_ms),
            format!("{:.3}", row.latency.p99_ms),
            format!("{:.3}", row.latency.max_ms),
        ]);
    }

    println!();
    println!("=== Benchmark Matrix Report ===");
    println!("{table}");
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

fn node_ids(prefix: &str, count: usize) -> Vec<String> {
    (0..count).map(|i| format!("{prefix}-{i}")).collect()
}
