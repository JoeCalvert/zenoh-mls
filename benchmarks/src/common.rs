use std::time::Duration;

use serde::{Deserialize, Serialize};
use tokio::task::JoinSet;
use zenoh::key_expr::OwnedKeyExpr;

#[derive(Copy, Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub(crate) enum Scenario {
    Saturated,
    Sequential,
    Churn,
}

impl Scenario {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Saturated => "saturated",
            Self::Sequential => "sequential",
            Self::Churn => "churn",
        }
    }
}

#[derive(Copy, Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub(crate) enum Transport {
    Zenoh,
    ZenohMls,
}

impl Transport {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Zenoh => "zenoh",
            Self::ZenohMls => "zenoh-mls",
        }
    }
}

pub(crate) const STEADY_SCENARIOS: &[Scenario] = &[Scenario::Saturated, Scenario::Sequential];
pub(crate) const TRANSPORTS: &[Transport] = &[Transport::Zenoh, Transport::ZenohMls];
pub(crate) const PAYLOAD_BYTES: &[usize] = &[32, 256, 1024];
pub(crate) const PUBLISHERS: &[usize] = &[1, 2, 4, 8];
pub(crate) const SUBSCRIBERS: &[usize] = &[1, 2, 4, 8];
pub(crate) const MESSAGES: usize = 100;
pub(crate) const CHURN_PUBLISHERS: usize = 4;
pub(crate) const CHURN_SUBSCRIBERS: usize = 4;
pub(crate) const CHURN_PAYLOAD_BYTES: usize = 256;
pub(crate) const CHURN_MESSAGES: usize = 1000;
pub(crate) const CHURN_TRAFFIC_INTERVAL: Duration = Duration::from_millis(10);
pub(crate) const CHURN_MLS_OP_INTERVAL: Duration = Duration::from_millis(500);
pub(crate) const CHURN_MLS_CONCURRENT_OPS: usize = 4;
pub(crate) const CHURN_RECOVERY_HEADROOM_MESSAGES: u64 = 100;
pub(crate) const CHURN_OP_TIMEOUT: Duration = Duration::from_secs(15);
pub(crate) const CHURN_CONVERGENCE_TIMEOUT: Duration = Duration::from_secs(15);
pub(crate) const CHURN_SETTLE: Duration = Duration::from_millis(250);
pub(crate) const RECV_TIMEOUT: Duration = Duration::from_secs(30);
pub(crate) const CSV_OUTPUT_DIR: &str = "benchmarks";
pub(crate) const CASE_ENV: &str = "ZENOH_MLS_BENCH_CASE";
pub(crate) const JSON_PREFIX: &str = "__BENCH_JSON__=";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct Topology {
    pub(crate) publishers: usize,
    pub(crate) subscribers: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct BenchConfig {
    pub(crate) scenario: Scenario,
    pub(crate) transport: Transport,
    pub(crate) topology: Topology,
    pub(crate) payload_bytes: usize,
    pub(crate) messages: usize,
}

#[derive(Debug)]
pub(crate) struct BenchResult {
    pub(crate) offered_messages: u64,
    pub(crate) offered_bytes: u64,
    pub(crate) delivered_messages: u64,
    pub(crate) delivered_bytes: u64,
    pub(crate) send_elapsed: Duration,
    pub(crate) completion_elapsed: Duration,
    pub(crate) latencies_ns: Vec<u128>,
    pub(crate) churn: Option<ChurnStats>,
}

#[derive(Debug, Serialize, Deserialize)]
pub(crate) struct LatencyStats {
    pub(crate) p50_ms: f64,
    pub(crate) p95_ms: f64,
    pub(crate) p99_ms: f64,
    pub(crate) max_ms: f64,
}

#[derive(Debug, Serialize, Deserialize)]
pub(crate) struct MatrixRow {
    pub(crate) scenario: Scenario,
    pub(crate) transport: Transport,
    pub(crate) publishers: usize,
    pub(crate) subscribers: usize,
    pub(crate) messages: usize,
    pub(crate) payload_bytes: usize,
    pub(crate) send_elapsed_s: f64,
    pub(crate) completion_elapsed_s: f64,
    pub(crate) offered_msg_s: f64,
    pub(crate) delivered_msg_s: f64,
    pub(crate) offered_bytes_s: f64,
    pub(crate) delivered_bytes_s: f64,
    pub(crate) latency: LatencyStats,
    pub(crate) churn_successes: u64,
    pub(crate) churn_failures: u64,
    pub(crate) churn_timeouts: u64,
    pub(crate) churn_completion_p50_ms: f64,
    pub(crate) churn_completion_p95_ms: f64,
    pub(crate) churn_recovery_p50_ms: f64,
    pub(crate) churn_recovery_p95_ms: f64,
}

impl MatrixRow {
    pub(crate) fn from_result(config: &BenchConfig, result: &BenchResult) -> Self {
        let latency = latency_stats(&result.latencies_ns);
        let churn = result.churn.as_ref();
        let completion_stats = churn.map(|stats| latency_stats(&stats.completion_latencies_ns));
        let recovery_stats = churn.map(|stats| latency_stats(&stats.recovery_latencies_ns));

        Self {
            scenario: config.scenario,
            transport: config.transport,
            publishers: config.topology.publishers,
            subscribers: config.topology.subscribers,
            messages: config.messages,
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
pub(crate) struct SubscriberMetrics {
    pub(crate) received_messages: u64,
    pub(crate) received_bytes: u64,
    pub(crate) latencies_ns: Vec<u128>,
}

#[derive(Debug)]
pub(crate) struct AggregateMetrics {
    pub(crate) delivered_messages: u64,
    pub(crate) delivered_bytes: u64,
    pub(crate) latencies_ns: Vec<u128>,
}

#[derive(Debug, Default)]
pub(crate) struct ChurnStats {
    pub(crate) successes: u64,
    pub(crate) failures: u64,
    pub(crate) timeouts: u64,
    pub(crate) completion_latencies_ns: Vec<u128>,
    pub(crate) recovery_latencies_ns: Vec<u128>,
}

pub(crate) async fn collect_results(
    mut subscriber_tasks: JoinSet<SubscriberMetrics>,
) -> AggregateMetrics {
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

pub(crate) fn completion_ns_plus(a: u128, b: u128) -> u128 {
    a.saturating_add(b)
}

pub(crate) fn rate(count: u64, elapsed: Duration) -> f64 {
    let secs = elapsed.as_secs_f64();
    if secs == 0.0 {
        0.0
    } else {
        count as f64 / secs
    }
}

pub(crate) fn latency_stats(latencies_ns: &[u128]) -> LatencyStats {
    let mut sorted = latencies_ns.to_vec();
    sorted.sort_unstable();

    LatencyStats {
        p50_ms: percentile_ms(&sorted, 0.50),
        p95_ms: percentile_ms(&sorted, 0.95),
        p99_ms: percentile_ms(&sorted, 0.99),
        max_ms: sorted.last().copied().unwrap_or_default() as f64 / 1_000_000.0,
    }
}

pub(crate) fn percentile_ms(sorted_latencies_ns: &[u128], percentile: f64) -> f64 {
    if sorted_latencies_ns.is_empty() {
        return 0.0;
    }

    let idx = ((sorted_latencies_ns.len() - 1) as f64 * percentile).round() as usize;
    sorted_latencies_ns[idx] as f64 / 1_000_000.0
}

pub(crate) fn benchmark_key_expr(config: &BenchConfig) -> OwnedKeyExpr {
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

pub(crate) fn encode_message(
    publisher_id: u32,
    sequence: u64,
    send_time_ns: u128,
    payload: &[u8],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + 8 + 16 + payload.len());
    out.extend_from_slice(&publisher_id.to_le_bytes());
    out.extend_from_slice(&sequence.to_le_bytes());
    out.extend_from_slice(&send_time_ns.to_le_bytes());
    out.extend_from_slice(payload);
    out
}

pub(crate) fn decode_message(bytes: &[u8]) -> (u32, u64, u128, &[u8]) {
    let publisher_id = u32::from_le_bytes(bytes[0..4].try_into().unwrap());
    let sequence = u64::from_le_bytes(bytes[4..12].try_into().unwrap());
    let send_time_ns = u128::from_le_bytes(bytes[12..28].try_into().unwrap());
    let payload = &bytes[28..];
    (publisher_id, sequence, send_time_ns, payload)
}

pub(crate) fn settle_ms(config: &BenchConfig) -> u64 {
    let sessions = (config.topology.publishers + config.topology.subscribers) as u64;
    300 + 50 * sessions
}

pub(crate) fn split_messages(total: usize, partitions: usize) -> Vec<usize> {
    assert!(partitions > 0);
    let base = total / partitions;
    let rem = total % partitions;
    (0..partitions)
        .map(|i| base + if i < rem { 1 } else { 0 })
        .collect()
}

pub(crate) fn base_sequences(per_partition: &[usize]) -> Vec<u64> {
    let mut acc = 0u64;
    let mut out = Vec::with_capacity(per_partition.len());
    for &n in per_partition {
        out.push(acc);
        acc += n as u64;
    }
    out
}

pub(crate) fn node_ids(prefix: &str, count: usize) -> Vec<String> {
    (0..count).map(|i| format!("{prefix}-{i}")).collect()
}
