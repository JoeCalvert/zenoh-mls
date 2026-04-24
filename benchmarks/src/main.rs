mod churn;
mod common;
mod overhead;
mod steady;

use std::{
    fs,
    path::{Path, PathBuf},
    process::{Child, Command as ProcessCommand, Stdio},
    thread,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use comfy_table::{ContentArrangement, Table, presets::UTF8_FULL};
use common::{
    BenchConfig, BenchResult, CASE_ENV, CHURN_MESSAGES, CHURN_PAYLOAD_BYTES, CHURN_PUBLISHERS,
    CHURN_SUBSCRIBERS, CSV_OUTPUT_DIR, JSON_PREFIX, MESSAGES, MatrixRow, PAYLOAD_BYTES, PUBLISHERS,
    STEADY_SCENARIOS, SUBSCRIBERS, Scenario, TRANSPORTS, Topology, Transport,
};
use tracing_subscriber::EnvFilter;

const MATRIX_CASE_TIMEOUT: Duration = Duration::from_secs(120);
const MATRIX_CASE_POLL_INTERVAL: Duration = Duration::from_millis(100);

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
enum MatrixSuite {
    Steady,
    Churn,
    Overhead,
}

impl MatrixSuite {
    fn parse() -> Self {
        let args: Vec<String> = std::env::args().skip(1).collect();

        match args.as_slice() {
            [suite] if suite == "steady" => Self::Steady,
            [suite] if suite == "churn" => Self::Churn,
            [suite] if suite == "overhead" => Self::Overhead,
            [flag] if flag == "--steady" => Self::Steady,
            [flag] if flag == "--churn" => Self::Churn,
            [flag] if flag == "--overhead" => Self::Overhead,
            [flag, suite] if flag == "--suite" && suite == "steady" => Self::Steady,
            [flag, suite] if flag == "--suite" && suite == "churn" => Self::Churn,
            [flag, suite] if flag == "--suite" && suite == "overhead" => Self::Overhead,
            [flag] if flag == "-h" || flag == "--help" => print_usage_and_exit(0),
            _ => print_usage_and_exit(2),
        }
    }

    fn report_title(self) -> &'static str {
        match self {
            Self::Steady => "Steady Benchmark Matrix Report",
            Self::Churn => "Churn Benchmark Report",
            Self::Overhead => "Message Overhead Report",
        }
    }
}

fn print_usage_and_exit(code: i32) -> ! {
    let usage = "Usage: benchmarks <steady|churn|overhead>\n       benchmarks --suite <steady|churn|overhead>\n       benchmarks <--steady|--churn|--overhead>";

    if code == 0 {
        println!("{usage}");
    } else {
        eprintln!("{usage}");
    }

    std::process::exit(code);
}

#[tokio::main]
async fn main() {
    if let Ok(case_json) = std::env::var(CASE_ENV) {
        let config: BenchConfig =
            serde_json::from_str(&case_json).expect("invalid benchmark case JSON");
        init_case_logging(config.scenario);
        let result = run_benchmark(&config).await;
        let row = MatrixRow::from_result(&config, &result);
        println!("{JSON_PREFIX}{}", serde_json::to_string(&row).unwrap());
        return;
    }

    run_matrix(MatrixSuite::parse()).await;
}

fn init_case_logging(scenario: Scenario) {
    if scenario != Scenario::Churn {
        return;
    }

    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("error"));
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(false)
        .try_init();
}

async fn run_matrix(suite: MatrixSuite) {
    if suite == MatrixSuite::Overhead {
        run_overhead_suite().await;
        return;
    }

    let configs = build_matrix_configs(suite);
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

    let timestamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let csv_path = PathBuf::from(CSV_OUTPUT_DIR).join(match suite {
        MatrixSuite::Steady => format!("steady-benchmark-matrix-{timestamp}.csv"),
        MatrixSuite::Churn => format!("churn-benchmark-{timestamp}.csv"),
        MatrixSuite::Overhead => unreachable!(),
    });
    write_matrix_csv(suite, &csv_path, &rows);
    print_matrix_report(suite, &rows);
    println!("CSV written to {}", csv_path.display());
}

async fn run_overhead_suite() {
    let rows = overhead::run().await;
    let timestamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let csv_path = PathBuf::from(CSV_OUTPUT_DIR).join(format!("message-overhead-{timestamp}.csv"));

    ensure_csv_output_dir(&csv_path);
    fs::write(&csv_path, overhead_csv(&rows)).expect("failed to write overhead CSV output");
    print_overhead_report(MatrixSuite::Overhead, &rows);
    println!("CSV written to {}", csv_path.display());
}

fn build_matrix_configs(suite: MatrixSuite) -> Vec<BenchConfig> {
    match suite {
        MatrixSuite::Steady => build_steady_matrix_configs(),
        MatrixSuite::Churn => build_churn_matrix_configs(),
        MatrixSuite::Overhead => unreachable!(),
    }
}

fn build_steady_matrix_configs() -> Vec<BenchConfig> {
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

    configs
}

fn build_churn_matrix_configs() -> Vec<BenchConfig> {
    vec![BenchConfig {
        scenario: Scenario::Churn,
        transport: Transport::ZenohMls,
        topology: Topology {
            publishers: CHURN_PUBLISHERS,
            subscribers: CHURN_SUBSCRIBERS,
        },
        payload_bytes: CHURN_PAYLOAD_BYTES,
        messages: CHURN_MESSAGES,
    }]
}

fn run_matrix_case(config: &BenchConfig) -> MatrixRow {
    let exe = std::env::current_exe().expect("failed to resolve current executable path");
    let case_json = serde_json::to_string(config).expect("failed to encode benchmark case");
    let child = ProcessCommand::new(exe)
        .env(CASE_ENV, &case_json)
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .expect("failed to execute matrix benchmark case subprocess");
    let output = wait_for_matrix_case(config, child);

    if !output.status.success() {
        panic!(
            "matrix benchmark case failed\nconfig: {}\nstdout:\n{}\nstderr:\n<streamed to parent stderr>",
            case_json,
            String::from_utf8_lossy(&output.stdout),
        );
    }

    let stdout = String::from_utf8_lossy(&output.stdout);
    let json_line = stdout
        .lines()
        .find_map(|line| line.strip_prefix(JSON_PREFIX))
        .expect("matrix benchmark case did not produce a JSON result line");

    serde_json::from_str(json_line).expect("failed to decode matrix benchmark JSON result")
}

fn wait_for_matrix_case(config: &BenchConfig, mut child: Child) -> std::process::Output {
    let started = std::time::Instant::now();

    loop {
        match child.try_wait() {
            Ok(Some(_)) => {
                return child
                    .wait_with_output()
                    .expect("failed to wait for matrix benchmark case subprocess");
            }
            Ok(None) => {
                if started.elapsed() >= MATRIX_CASE_TIMEOUT {
                    let _ = child.kill();
                    let output = child
                        .wait_with_output()
                        .expect("failed to collect timed out matrix benchmark case output");
                    panic!(
                        "matrix benchmark case timed out after {}s\nconfig: {}\nstdout:\n{}\nstderr:\n<streamed to parent stderr>",
                        MATRIX_CASE_TIMEOUT.as_secs(),
                        serde_json::to_string(config)
                            .expect("failed to encode timed out benchmark case"),
                        String::from_utf8_lossy(&output.stdout),
                    );
                }
                thread::sleep(MATRIX_CASE_POLL_INTERVAL);
            }
            Err(err) => panic!("failed to poll matrix benchmark case subprocess: {err}"),
        }
    }
}

async fn run_benchmark(config: &BenchConfig) -> BenchResult {
    let payload = vec![0u8; config.payload_bytes];

    match config.scenario {
        Scenario::Churn => churn::run(config, &payload).await,
        Scenario::Saturated | Scenario::Sequential => steady::run(config, &payload).await,
    }
}

fn print_matrix_report(suite: MatrixSuite, rows: &[MatrixRow]) {
    match suite {
        MatrixSuite::Steady => print_steady_matrix_report(suite, rows),
        MatrixSuite::Churn => print_churn_matrix_report(suite, rows),
        MatrixSuite::Overhead => unreachable!(),
    }
}

fn print_steady_matrix_report(suite: MatrixSuite, rows: &[MatrixRow]) {
    let mut table = new_report_table();
    table.set_header(vec![
        "scenario",
        "transport",
        "payload",
        "pubs",
        "subs",
        "msgs",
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
    ]);

    for row in rows {
        table.add_row(vec![
            row.scenario.as_str().into(),
            row.transport.as_str().into(),
            row.payload_bytes.to_string(),
            row.publishers.to_string(),
            row.subscribers.to_string(),
            row.messages.to_string(),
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
        ]);
    }

    println!();
    println!("=== {} ===", suite.report_title());
    println!("{table}");
}

fn print_churn_matrix_report(suite: MatrixSuite, rows: &[MatrixRow]) {
    let mut table = new_report_table();
    table.set_header(vec![
        "scenario",
        "transport",
        "payload",
        "pubs",
        "subs",
        "sent",
        "recv",
        "exp recv",
        "lost",
        "lost %",
        "send fail",
        "send ms",
        "complete ms",
        "upd att",
        "upd ok",
        "upd fail",
        "upd to",
        "ops s",
        "idle s",
        "ops msg/s",
        "idle msg/s",
        "thr Δ%",
        "ops p50",
        "ops p95",
        "idle p50",
        "idle p95",
        "lat Δ%",
    ]);

    for row in rows {
        table.add_row(vec![
            row.scenario.as_str().into(),
            row.transport.as_str().into(),
            row.payload_bytes.to_string(),
            row.publishers.to_string(),
            row.subscribers.to_string(),
            row.sent_messages.to_string(),
            row.received_messages.to_string(),
            row.expected_received_messages.to_string(),
            row.lost_messages.to_string(),
            format!("{:.2}", row.lost_message_pct),
            row.send_failures.to_string(),
            format!("{:.3}", row.send_elapsed_s * 1_000.0),
            format!("{:.3}", row.completion_elapsed_s * 1_000.0),
            row.churn_self_update_attempted.to_string(),
            row.churn_self_update_applied.to_string(),
            row.churn_self_update_failures.to_string(),
            row.churn_self_update_timeouts.to_string(),
            format!("{:.3}", row.churn_impacted_time_s),
            format!("{:.3}", row.churn_idle_time_s),
            format!("{:.2}", row.churn_impacted_msg_s),
            format!("{:.2}", row.churn_idle_msg_s),
            format!("{:.2}", row.churn_throughput_delta_pct),
            format!("{:.3}", row.churn_impacted_latency_p50_ms),
            format!("{:.3}", row.churn_impacted_latency_p95_ms),
            format!("{:.3}", row.churn_idle_latency_p50_ms),
            format!("{:.3}", row.churn_idle_latency_p95_ms),
            format!("{:.2}", row.churn_latency_p95_delta_pct),
        ]);
    }

    println!();
    println!("=== {} ===", suite.report_title());
    println!("{table}");
}

fn print_overhead_report(suite: MatrixSuite, rows: &[overhead::OverheadRow]) {
    let mut table = new_report_table();
    table.set_header(vec![
        "payload",
        "plain zenoh B",
        "MLS avg B",
        "MLS min B",
        "MLS max B",
        "overhead B",
        "overhead %",
        "samples",
    ]);

    for row in rows {
        table.add_row(vec![
            row.payload_bytes.to_string(),
            row.plain_zenoh_bytes.to_string(),
            format!("{:.2}", row.mls_ciphertext_avg_bytes),
            row.mls_ciphertext_min_bytes.to_string(),
            row.mls_ciphertext_max_bytes.to_string(),
            format!("{:.2}", row.overhead_avg_bytes),
            format!("{:.2}", row.overhead_pct),
            row.samples.to_string(),
        ]);
    }

    println!();
    println!("=== {} ===", suite.report_title());
    println!("{table}");
}

fn new_report_table() -> Table {
    let mut table = Table::new();
    table.load_preset(UTF8_FULL);
    table.set_content_arrangement(ContentArrangement::Dynamic);
    table
}

fn write_matrix_csv(suite: MatrixSuite, path: &Path, rows: &[MatrixRow]) {
    ensure_csv_output_dir(path);

    let csv = match suite {
        MatrixSuite::Steady => steady_matrix_csv(rows),
        MatrixSuite::Churn => churn_matrix_csv(rows),
        MatrixSuite::Overhead => unreachable!(),
    };

    fs::write(path, csv).expect("failed to write benchmark CSV output");
}

fn ensure_csv_output_dir(path: &Path) {
    if let Some(parent) = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
    {
        fs::create_dir_all(parent).expect("failed to create benchmark CSV output directory");
    }
}

fn steady_matrix_csv(rows: &[MatrixRow]) -> String {
    let mut csv = String::from(
        "scenario,transport,payload,pubs,subs,messages,send_s,complete_s,offered_msg_s,delivered_msg_s,offered_B_s,delivered_B_s,p50_ms,p95_ms,p99_ms,max_ms\n",
    );

    for row in rows {
        csv.push_str(&format!(
            "{},{},{},{},{},{},{:.6},{:.6},{:.2},{:.2},{:.2},{:.2},{:.3},{:.3},{:.3},{:.3}\n",
            csv_escape(row.scenario.as_str()),
            csv_escape(row.transport.as_str()),
            row.payload_bytes,
            row.publishers,
            row.subscribers,
            row.messages,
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

    csv
}

fn overhead_csv(rows: &[overhead::OverheadRow]) -> String {
    let mut csv = String::from(
        "payload,plain_zenoh_B,mls_ciphertext_avg_B,mls_ciphertext_min_B,mls_ciphertext_max_B,overhead_avg_B,overhead_pct,samples\n",
    );

    for row in rows {
        csv.push_str(&format!(
            "{},{},{:.2},{},{},{:.2},{:.2},{}\n",
            row.payload_bytes,
            row.plain_zenoh_bytes,
            row.mls_ciphertext_avg_bytes,
            row.mls_ciphertext_min_bytes,
            row.mls_ciphertext_max_bytes,
            row.overhead_avg_bytes,
            row.overhead_pct,
            row.samples,
        ));
    }

    csv
}

fn churn_matrix_csv(rows: &[MatrixRow]) -> String {
    let mut csv = String::from(
        "scenario,transport,payload,pubs,subs,configured_messages,sent_messages,send_failures,expected_received_messages,received_messages,lost_messages,lost_message_pct,send_s,complete_s,sent_msg_s,received_msg_s,self_update_attempted,self_update_applied,self_update_failures,self_update_timeouts,ops_time_s,idle_time_s,ops_msg_s,idle_msg_s,throughput_delta_pct,ops_latency_p50_ms,ops_latency_p95_ms,idle_latency_p50_ms,idle_latency_p95_ms,latency_p95_delta_pct\n",
    );

    for row in rows {
        csv.push_str(&format!(
            "{},{},{},{},{},{},{},{},{},{},{},{:.2},{:.6},{:.6},{:.2},{:.2},{},{},{},{},{:.6},{:.6},{:.2},{:.2},{:.2},{:.3},{:.3},{:.3},{:.3},{:.2}\n",
            csv_escape(row.scenario.as_str()),
            csv_escape(row.transport.as_str()),
            row.payload_bytes,
            row.publishers,
            row.subscribers,
            row.messages,
            row.sent_messages,
            row.send_failures,
            row.expected_received_messages,
            row.received_messages,
            row.lost_messages,
            row.lost_message_pct,
            row.send_elapsed_s,
            row.completion_elapsed_s,
            row.offered_msg_s,
            row.delivered_msg_s,
            row.churn_self_update_attempted,
            row.churn_self_update_applied,
            row.churn_self_update_failures,
            row.churn_self_update_timeouts,
            row.churn_impacted_time_s,
            row.churn_idle_time_s,
            row.churn_impacted_msg_s,
            row.churn_idle_msg_s,
            row.churn_throughput_delta_pct,
            row.churn_impacted_latency_p50_ms,
            row.churn_impacted_latency_p95_ms,
            row.churn_idle_latency_p50_ms,
            row.churn_idle_latency_p95_ms,
            row.churn_latency_p95_delta_pct,
        ));
    }

    csv
}

fn csv_escape(value: &str) -> String {
    if value.chars().any(|ch| matches!(ch, ',' | '"' | '\n')) {
        format!("\"{}\"", value.replace('"', "\"\""))
    } else {
        value.to_owned()
    }
}
