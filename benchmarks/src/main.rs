mod churn;
mod common;
mod steady;

use std::{
    fs,
    path::{Path, PathBuf},
    process::{Command as ProcessCommand, Stdio},
    time::{SystemTime, UNIX_EPOCH},
};

use comfy_table::{ContentArrangement, Table, presets::UTF8_FULL};
use common::{
    BenchConfig, BenchResult, CASE_ENV, CHURN_PUBLISHERS, CHURN_SUBSCRIBERS, CSV_OUTPUT_DIR,
    JSON_PREFIX, MESSAGES, MatrixRow, PAYLOAD_BYTES, PUBLISHERS, STEADY_SCENARIOS, SUBSCRIBERS,
    Scenario, TRANSPORTS, Topology, Transport,
};
use tracing_subscriber::EnvFilter;

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
enum MatrixSuite {
    Steady,
    Churn,
}

impl MatrixSuite {
    fn parse() -> Self {
        let args: Vec<String> = std::env::args().skip(1).collect();

        match args.as_slice() {
            [suite] if suite == "steady" => Self::Steady,
            [suite] if suite == "churn" => Self::Churn,
            [flag] if flag == "--steady" => Self::Steady,
            [flag] if flag == "--churn" => Self::Churn,
            [flag, suite] if flag == "--suite" && suite == "steady" => Self::Steady,
            [flag, suite] if flag == "--suite" && suite == "churn" => Self::Churn,
            [flag] if flag == "-h" || flag == "--help" => print_usage_and_exit(0),
            _ => print_usage_and_exit(2),
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::Steady => "steady",
            Self::Churn => "churn",
        }
    }

    fn report_title(self) -> &'static str {
        match self {
            Self::Steady => "Steady Benchmark Matrix Report",
            Self::Churn => "Churn Benchmark Matrix Report",
        }
    }
}

fn print_usage_and_exit(code: i32) -> ! {
    let usage = "Usage: benchmarks <steady|churn>\n       benchmarks --suite <steady|churn>\n       benchmarks <--steady|--churn>";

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

    let csv_path = PathBuf::from(CSV_OUTPUT_DIR).join(format!(
        "{}-benchmark-matrix-{}.csv",
        suite.as_str(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs()
    ));
    write_matrix_csv(suite, &csv_path, &rows);
    print_matrix_report(suite, &rows);
    println!("CSV written to {}", csv_path.display());
}

fn build_matrix_configs(suite: MatrixSuite) -> Vec<BenchConfig> {
    match suite {
        MatrixSuite::Steady => build_steady_matrix_configs(),
        MatrixSuite::Churn => build_churn_matrix_configs(),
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
    let mut configs = Vec::new();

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
    let output = if config.scenario == Scenario::Churn {
        ProcessCommand::new(exe)
            .env(CASE_ENV, &case_json)
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .expect("failed to execute matrix benchmark case subprocess")
            .wait_with_output()
            .expect("failed to wait for matrix benchmark case subprocess")
    } else {
        ProcessCommand::new(exe)
            .env(CASE_ENV, &case_json)
            .output()
            .expect("failed to execute matrix benchmark case subprocess")
    };

    if !output.status.success() {
        if config.scenario == Scenario::Churn {
            panic!(
                "matrix benchmark case failed\nstdout:\n{}\nstderr:\n<streamed to parent stderr>",
                String::from_utf8_lossy(&output.stdout),
            );
        }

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

    match config.scenario {
        Scenario::Churn => churn::run(config, &payload).await,
        Scenario::Saturated | Scenario::Sequential => steady::run(config, &payload).await,
    }
}

fn print_matrix_report(suite: MatrixSuite, rows: &[MatrixRow]) {
    match suite {
        MatrixSuite::Steady => print_steady_matrix_report(suite, rows),
        MatrixSuite::Churn => print_churn_matrix_report(suite, rows),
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
        "scenario,transport,payload,pubs,subs,send_s,complete_s,offered_msg_s,delivered_msg_s,offered_B_s,delivered_B_s,p50_ms,p95_ms,p99_ms,max_ms\n",
    );

    for row in rows {
        csv.push_str(&format!(
            "{},{},{},{},{},{:.6},{:.6},{:.2},{:.2},{:.2},{:.2},{:.3},{:.3},{:.3},{:.3}\n",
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

    csv
}

fn churn_matrix_csv(rows: &[MatrixRow]) -> String {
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

    csv
}

fn csv_escape(value: &str) -> String {
    if value.chars().any(|ch| matches!(ch, ',' | '"' | '\n')) {
        format!("\"{}\"", value.replace('"', "\"\""))
    } else {
        value.to_owned()
    }
}
