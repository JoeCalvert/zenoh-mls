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
    pub(crate) send_failures: u64,
    pub(crate) delivered_messages: u64,
    pub(crate) delivered_bytes: u64,
    pub(crate) send_elapsed: Duration,
    pub(crate) completion_elapsed: Duration,
    pub(crate) latencies_ns: Vec<u128>,
    pub(crate) delivery_samples: Option<Vec<DeliverySample>>,
    pub(crate) churn: Option<ChurnStats>,
}

#[derive(Debug, Default, Serialize, Deserialize)]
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
    pub(crate) sent_messages: u64,
    pub(crate) send_failures: u64,
    pub(crate) expected_received_messages: u64,
    pub(crate) received_messages: u64,
    pub(crate) lost_messages: u64,
    pub(crate) lost_message_pct: f64,
    pub(crate) send_elapsed_s: f64,
    pub(crate) completion_elapsed_s: f64,
    pub(crate) offered_msg_s: f64,
    pub(crate) delivered_msg_s: f64,
    pub(crate) offered_bytes_s: f64,
    pub(crate) delivered_bytes_s: f64,
    pub(crate) latency: LatencyStats,
    pub(crate) churn_self_update_attempted: u64,
    pub(crate) churn_self_update_applied: u64,
    pub(crate) churn_self_update_failures: u64,
    pub(crate) churn_self_update_timeouts: u64,
    pub(crate) churn_impacted_time_s: f64,
    pub(crate) churn_idle_time_s: f64,
    pub(crate) churn_impacted_msg_s: f64,
    pub(crate) churn_idle_msg_s: f64,
    pub(crate) churn_impacted_latency_p50_ms: f64,
    pub(crate) churn_impacted_latency_p95_ms: f64,
    pub(crate) churn_idle_latency_p50_ms: f64,
    pub(crate) churn_idle_latency_p95_ms: f64,
    pub(crate) churn_throughput_delta_pct: f64,
    pub(crate) churn_latency_p95_delta_pct: f64,
}

impl MatrixRow {
    pub(crate) fn from_result(config: &BenchConfig, result: &BenchResult) -> Self {
        let latency = latency_stats(&result.latencies_ns);
        let sent_messages = result.offered_messages;
        let expected_received_messages =
            sent_messages.saturating_mul(config.topology.subscribers as u64);
        let received_messages = result.delivered_messages;
        let lost_messages = expected_received_messages.saturating_sub(received_messages);
        let churn = result.churn.as_ref();
        let churn_impact = derive_churn_impact(result);

        Self {
            scenario: config.scenario,
            transport: config.transport,
            publishers: config.topology.publishers,
            subscribers: config.topology.subscribers,
            messages: config.messages,
            payload_bytes: config.payload_bytes,
            sent_messages,
            send_failures: result.send_failures,
            expected_received_messages,
            received_messages,
            lost_messages,
            lost_message_pct: percent(lost_messages, expected_received_messages),
            send_elapsed_s: result.send_elapsed.as_secs_f64(),
            completion_elapsed_s: result.completion_elapsed.as_secs_f64(),
            offered_msg_s: rate(result.offered_messages, result.send_elapsed),
            delivered_msg_s: rate(result.delivered_messages, result.completion_elapsed),
            offered_bytes_s: rate(result.offered_bytes, result.send_elapsed),
            delivered_bytes_s: rate(result.delivered_bytes, result.completion_elapsed),
            latency,
            churn_self_update_attempted: churn.map_or(0, |stats| stats.self_updates.attempted),
            churn_self_update_applied: churn.map_or(0, |stats| stats.self_updates.applied),
            churn_self_update_failures: churn.map_or(0, |stats| stats.self_updates.failures),
            churn_self_update_timeouts: churn.map_or(0, |stats| stats.self_updates.timeouts),
            churn_impacted_time_s: churn_impact.impacted_time_s,
            churn_idle_time_s: churn_impact.idle_time_s,
            churn_impacted_msg_s: churn_impact.impacted_msg_s,
            churn_idle_msg_s: churn_impact.idle_msg_s,
            churn_impacted_latency_p50_ms: churn_impact.impacted_latency.p50_ms,
            churn_impacted_latency_p95_ms: churn_impact.impacted_latency.p95_ms,
            churn_idle_latency_p50_ms: churn_impact.idle_latency.p50_ms,
            churn_idle_latency_p95_ms: churn_impact.idle_latency.p95_ms,
            churn_throughput_delta_pct: churn_impact.throughput_delta_pct,
            churn_latency_p95_delta_pct: churn_impact.latency_p95_delta_pct,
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

#[derive(Debug, Clone)]
pub(crate) struct DeliverySample {
    pub(crate) received_at_ns: u128,
    pub(crate) latency_ns: u128,
}

#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct TimeWindowNs {
    pub(crate) start_ns: u128,
    pub(crate) end_ns: u128,
}

#[derive(Debug, Default)]
pub(crate) struct ChurnOpStats {
    pub(crate) attempted: u64,
    pub(crate) applied: u64,
    pub(crate) failures: u64,
    pub(crate) timeouts: u64,
}

#[derive(Debug, Default)]
pub(crate) struct ChurnStats {
    pub(crate) self_updates: ChurnOpStats,
    pub(crate) impact_windows_ns: Vec<TimeWindowNs>,
}

#[derive(Debug, Default)]
struct ChurnImpactStats {
    impacted_time_s: f64,
    idle_time_s: f64,
    impacted_msg_s: f64,
    idle_msg_s: f64,
    impacted_latency: LatencyStats,
    idle_latency: LatencyStats,
    throughput_delta_pct: f64,
    latency_p95_delta_pct: f64,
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

fn derive_churn_impact(result: &BenchResult) -> ChurnImpactStats {
    let (Some(churn), Some(samples)) = (result.churn.as_ref(), result.delivery_samples.as_ref())
    else {
        return ChurnImpactStats::default();
    };

    let completion_ns = result.completion_elapsed.as_nanos();
    let windows = merge_time_windows(
        churn
            .impact_windows_ns
            .iter()
            .filter_map(|window| {
                let start_ns = window.start_ns.min(completion_ns);
                let end_ns = window.end_ns.min(completion_ns);
                (end_ns > start_ns).then_some(TimeWindowNs { start_ns, end_ns })
            })
            .collect(),
    );
    let impacted_duration_ns: u128 = windows
        .iter()
        .map(|window| window.end_ns.saturating_sub(window.start_ns))
        .sum();
    let idle_duration_ns = completion_ns.saturating_sub(impacted_duration_ns);

    let mut impacted_received_messages = 0u64;
    let mut idle_received_messages = 0u64;
    let mut impacted_latencies_ns = Vec::new();
    let mut idle_latencies_ns = Vec::new();

    for sample in samples {
        if contains_time(&windows, sample.received_at_ns) {
            impacted_received_messages += 1;
            impacted_latencies_ns.push(sample.latency_ns);
        } else {
            idle_received_messages += 1;
            idle_latencies_ns.push(sample.latency_ns);
        }
    }

    let impacted_latency = latency_stats(&impacted_latencies_ns);
    let idle_latency = latency_stats(&idle_latencies_ns);
    let impacted_msg_s = rate_ns(impacted_received_messages, impacted_duration_ns);
    let idle_msg_s = rate_ns(idle_received_messages, idle_duration_ns);
    let throughput_delta_pct = pct_change(impacted_msg_s, idle_msg_s);
    let latency_p95_delta_pct = pct_change(impacted_latency.p95_ms, idle_latency.p95_ms);

    ChurnImpactStats {
        impacted_time_s: ns_to_s(impacted_duration_ns),
        idle_time_s: ns_to_s(idle_duration_ns),
        impacted_msg_s,
        idle_msg_s,
        impacted_latency,
        idle_latency,
        throughput_delta_pct,
        latency_p95_delta_pct,
    }
}

fn merge_time_windows(mut windows: Vec<TimeWindowNs>) -> Vec<TimeWindowNs> {
    if windows.is_empty() {
        return windows;
    }

    windows.sort_unstable_by_key(|window| window.start_ns);

    let mut merged = Vec::with_capacity(windows.len());
    let mut current = windows[0];
    for window in windows.into_iter().skip(1) {
        if window.start_ns <= current.end_ns {
            current.end_ns = current.end_ns.max(window.end_ns);
        } else {
            merged.push(current);
            current = window;
        }
    }
    merged.push(current);
    merged
}

fn contains_time(windows: &[TimeWindowNs], instant_ns: u128) -> bool {
    windows
        .iter()
        .any(|window| instant_ns >= window.start_ns && instant_ns < window.end_ns)
}

fn percent(part: u64, total: u64) -> f64 {
    if total == 0 {
        0.0
    } else {
        part as f64 * 100.0 / total as f64
    }
}

fn pct_change(value: f64, baseline: f64) -> f64 {
    if baseline == 0.0 {
        0.0
    } else {
        (value - baseline) * 100.0 / baseline
    }
}

fn rate_ns(count: u64, elapsed_ns: u128) -> f64 {
    let secs = ns_to_s(elapsed_ns);
    if secs == 0.0 {
        0.0
    } else {
        count as f64 / secs
    }
}

fn ns_to_s(ns: u128) -> f64 {
    ns as f64 / 1_000_000_000.0
}
