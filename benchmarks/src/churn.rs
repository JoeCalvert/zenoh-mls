use std::{
    collections::{HashMap, HashSet},
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

use futures::future::join_all;
use openmls::prelude::ProcessedMessageContent;
use tokio::{
    sync::{Mutex, mpsc},
    task::JoinHandle,
};
use zenoh::key_expr::OwnedKeyExpr;
use zenoh_mls::{
    AllowAllAuthService, Error as ZenohMlsError, MlsSession, MlsSubscriber, ZenohMlsConfig,
};

use crate::common::{
    BenchConfig, BenchResult, CHURN_CONVERGENCE_TIMEOUT, CHURN_MLS_CONCURRENT_OPS,
    CHURN_MLS_OP_INTERVAL, CHURN_OP_TIMEOUT, CHURN_RECOVERY_HEADROOM_MESSAGES, CHURN_SETTLE,
    CHURN_TRAFFIC_INTERVAL, ChurnStats, Scenario, Transport, benchmark_key_expr,
    completion_ns_plus, decode_message, encode_message, node_ids, settle_ms,
};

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

#[derive(Clone)]
struct ScheduledMember {
    label: String,
    session: MlsSession,
}

pub(crate) async fn run(config: &BenchConfig, payload: &[u8]) -> BenchResult {
    match (config.scenario, config.transport) {
        (Scenario::Churn, Transport::ZenohMls) => run_zenoh_mls_pubsub(config, payload).await,
        (Scenario::Churn, Transport::Zenoh) => panic!("churn benchmark requires zenoh-mls"),
        _ => panic!("churn benchmark runner only handles churn scenarios"),
    }
}

async fn run_zenoh_mls_pubsub(config: &BenchConfig, payload: &[u8]) -> BenchResult {
    let key_expr = benchmark_key_expr(config);
    let publisher_ids = node_ids("publisher", config.topology.publishers);
    let subscriber_ids = node_ids("subscriber", config.topology.subscribers);
    let membership_service_id = "membership-service";

    let membership_service_session = MlsSession::open(ZenohMlsConfig {
        mls_identity: membership_service_id.as_bytes().to_vec(),
        ..Default::default()
    })
    .await
    .unwrap();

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

    membership_service_session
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
    let active_expected: HashSet<String> = subscriber_ids.iter().cloned().collect();
    let mut subscribers = Vec::new();
    for (session, id) in subscriber_sessions.iter().zip(&subscriber_ids) {
        let subscriber = session
            .declare_subscriber(&key_expr, id.as_bytes().to_vec())
            .await
            .unwrap();
        subscribers.push(spawn_churn_subscriber(
            id.clone(),
            subscriber,
            baseline,
            metrics.clone(),
        ));
    }

    let mut scheduled_members =
        Vec::with_capacity(publisher_sessions.len() + subscriber_sessions.len());
    let max_members = publisher_sessions.len().max(subscriber_sessions.len());
    for index in 0..max_members {
        if let (Some(session), Some(id)) = (publisher_sessions.get(index), publisher_ids.get(index))
        {
            scheduled_members.push(ScheduledMember {
                label: id.clone(),
                session: session.clone(),
            });
        }
        if let (Some(session), Some(id)) =
            (subscriber_sessions.get(index), subscriber_ids.get(index))
        {
            scheduled_members.push(ScheduledMember {
                label: id.clone(),
                session: session.clone(),
            });
        }
    }

    println!(
        "opened churn benchmark: {} publishers, {} subscribers; membership service on dedicated node {}; periodic concurrent self-updates enabled",
        publishers.len(),
        active_expected.len(),
        membership_service_id,
    );

    tokio::time::sleep(Duration::from_millis(settle_ms(config))).await;

    let payload_owned = payload.to_vec();
    let total_messages = config.messages as u64;
    let sent_messages = Arc::new(AtomicU64::new(0));

    let send_started = Instant::now();
    let sender_sent_messages = sent_messages.clone();
    let sender_task = tokio::spawn(async move {
        let mut offered_bytes = 0u64;

        for sequence in 0..total_messages {
            let publisher_idx = (sequence as usize) % publishers.len();
            let encoded = encode_message(
                publisher_idx as u32,
                sequence,
                baseline.elapsed().as_nanos(),
                &payload_owned,
            );
            offered_bytes += encoded.len() as u64;
            if let Err(err) = publishers[publisher_idx].put(encoded).await {
                eprintln!(
                    "[churn publisher={} sequence={}] publish failed: {}",
                    publisher_idx, sequence, err
                );
            }
            sender_sent_messages.store(sequence + 1, Ordering::Relaxed);
            if sequence + 1 < total_messages {
                tokio::time::sleep(CHURN_TRAFFIC_INTERVAL).await;
            }
        }

        offered_bytes
    });

    let ops_key_expr = key_expr.clone();
    let ops_expected = active_expected.clone();
    let ops_metrics = metrics.clone();
    let ops_sent_messages = sent_messages.clone();
    let ops_task = tokio::spawn(async move {
        let mut churn = ChurnStats::default();
        if scheduled_members.is_empty() {
            return churn;
        }

        let batch_size = CHURN_MLS_CONCURRENT_OPS.min(scheduled_members.len()).max(1);
        let stop_at = total_messages.saturating_sub(CHURN_RECOVERY_HEADROOM_MESSAGES);
        let mut cursor = 0usize;

        tokio::time::sleep(CHURN_MLS_OP_INTERVAL).await;

        while ops_sent_messages.load(Ordering::Relaxed) < stop_at {
            let members = select_member_batch(&scheduled_members, cursor, batch_size);
            cursor = (cursor + batch_size) % scheduled_members.len();
            run_churn_update_batch(
                &mut churn,
                &ops_key_expr,
                members,
                &ops_sent_messages,
                &ops_metrics,
                &ops_expected,
            )
            .await;

            if ops_sent_messages.load(Ordering::Relaxed) >= stop_at {
                break;
            }

            tokio::time::sleep(CHURN_MLS_OP_INTERVAL).await;
        }

        churn
    });

    let offered_bytes = sender_task.await.unwrap();
    let send_elapsed = send_started.elapsed();
    let churn = ops_task.await.unwrap();

    if let Some(final_sequence) = total_messages.checked_sub(1) {
        if wait_for_convergence(final_sequence, &metrics, &active_expected)
            .await
            .is_none()
        {
            eprintln!(
                "[churn] final traffic convergence timed out: {}",
                convergence_diagnostics(final_sequence, &metrics, &active_expected).await
            );
        }
    }

    let completion_elapsed = send_started.elapsed();

    for subscriber in subscribers {
        let _ = subscriber.command_tx.send(SubscriberCommand::Stop);
        let _ = subscriber.task.await;
    }

    let metrics = Arc::try_unwrap(metrics)
        .expect("churn metrics still shared")
        .into_inner();

    BenchResult {
        offered_messages: total_messages,
        offered_bytes,
        delivered_messages: metrics.delivered_messages,
        delivered_bytes: metrics.delivered_bytes,
        send_elapsed,
        completion_elapsed,
        latencies_ns: metrics.latencies_ns,
        churn: Some(churn),
    }
}

fn select_member_batch(
    scheduled_members: &[ScheduledMember],
    start: usize,
    batch_size: usize,
) -> Vec<ScheduledMember> {
    (0..batch_size)
        .map(|offset| scheduled_members[(start + offset) % scheduled_members.len()].clone())
        .collect()
}

async fn run_churn_update_batch(
    churn: &mut ChurnStats,
    key_expr: &OwnedKeyExpr,
    members: Vec<ScheduledMember>,
    sent_messages: &Arc<AtomicU64>,
    metrics: &Arc<Mutex<ChurnTrafficMetrics>>,
    active_expected: &HashSet<String>,
) {
    let label = format!(
        "concurrent self-update [{}]",
        members
            .iter()
            .map(|member| member.label.as_str())
            .collect::<Vec<_>>()
            .join(", ")
    );
    let key_expr = key_expr.clone();

    run_churn_operation(
        churn,
        &label,
        async move {
            let results = join_all(members.into_iter().map(|member| {
                let key_expr = key_expr.clone();
                async move { member.session.update_own_key_package(&key_expr).await }
            }))
            .await;

            for result in results {
                result?;
            }

            Ok(())
        },
        sent_messages,
        metrics,
        active_expected,
    )
    .await;
}

fn spawn_churn_subscriber(
    identity: String,
    subscriber: MlsSubscriber,
    baseline: Instant,
    metrics: Arc<Mutex<ChurnTrafficMetrics>>,
) -> ChurnSubscriber {
    let (command_tx, mut command_rx) = mpsc::unbounded_channel();
    let task_identity = identity;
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
                            guard
                                .last_sequences
                                .entry(task_identity.clone())
                                .and_modify(|last_sequence| {
                                    *last_sequence = (*last_sequence).max(sequence);
                                })
                                .or_insert(sequence);
                        }
                        Ok(_) => {}
                        Err(err) if is_message_failure(&err) => {
                            eprintln!(
                                "[churn subscriber={}] failed to process message: {}",
                                task_identity, err
                            );
                        }
                        Err(err) => {
                            eprintln!(
                                "[churn subscriber={}] stopping after subscriber error: {}",
                                task_identity, err
                            );
                            break;
                        }
                    }
                }
            }
        }
        subscriber
    });

    ChurnSubscriber { command_tx, task }
}

async fn run_churn_operation<F>(
    churn: &mut ChurnStats,
    label: &str,
    operation: F,
    sent_messages: &Arc<AtomicU64>,
    metrics: &Arc<Mutex<ChurnTrafficMetrics>>,
    active_expected: &HashSet<String>,
) where
    F: std::future::Future<Output = zenoh_mls::Result<()>>,
{
    let op_started = Instant::now();
    let result = tokio::time::timeout(CHURN_OP_TIMEOUT, operation).await;
    let completion_ns = op_started.elapsed().as_nanos();

    match result {
        Ok(Ok(())) => {
            churn.completion_latencies_ns.push(completion_ns);
            let target_sequence = sent_messages.load(Ordering::Relaxed).saturating_sub(1);
            if let Some(recovery_ns) =
                wait_for_convergence(target_sequence, metrics, active_expected).await
            {
                churn.successes += 1;
                churn
                    .recovery_latencies_ns
                    .push(completion_ns_plus(completion_ns, recovery_ns));
            } else {
                eprintln!(
                    "[churn] {label} completed but convergence timed out: {}",
                    convergence_diagnostics(target_sequence, metrics, active_expected).await
                );
                churn.timeouts += 1;
            }
        }
        Ok(Err(err)) => {
            eprintln!("[churn] {label} failed: {err}");
            churn.failures += 1;
        }
        Err(_) => {
            eprintln!(
                "[churn] {label} timed out after {} ms",
                CHURN_OP_TIMEOUT.as_millis()
            );
            churn.timeouts += 1;
        }
    }
}

async fn wait_for_convergence(
    target_sequence: u64,
    metrics: &Arc<Mutex<ChurnTrafficMetrics>>,
    active_expected: &HashSet<String>,
) -> Option<u128> {
    if active_expected.is_empty() {
        return Some(0);
    }

    let wait_started = Instant::now();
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

async fn convergence_diagnostics(
    target_sequence: u64,
    metrics: &Arc<Mutex<ChurnTrafficMetrics>>,
    active_expected: &HashSet<String>,
) -> String {
    if active_expected.is_empty() {
        return "no active subscribers".to_string();
    }

    let guard = metrics.lock().await;
    let mut states: Vec<_> = active_expected
        .iter()
        .map(
            |identity| match guard.last_sequences.get(identity).copied() {
                Some(sequence) => format!("{identity}={sequence}"),
                None => format!("{identity}=none"),
            },
        )
        .collect();
    states.sort();

    format!(
        "target_sequence={target_sequence}, last_sequences=[{}]",
        states.join(", ")
    )
}

fn is_message_failure(err: &ZenohMlsError) -> bool {
    matches!(
        err,
        ZenohMlsError::ProcessMessage(_)
            | ZenohMlsError::ProtocolMessage(_)
            | ZenohMlsError::TlsDeserialization(_)
            | ZenohMlsError::UnexpectedMessageType(_)
    )
}
