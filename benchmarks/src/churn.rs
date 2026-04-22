use std::{
    collections::{HashMap, HashSet},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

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
    BenchConfig, BenchResult, CHURN_CONVERGENCE_TIMEOUT, CHURN_OP_TIMEOUT, CHURN_SETTLE,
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
            if let Err(err) = publishers[publisher_idx].put(encoded).await {
                eprintln!(
                    "[churn publisher={} sequence={}] publish failed: {}",
                    publisher_idx, sequence, err
                );
            }
            publisher_idx = (publisher_idx + 1) % publishers.len();
            tokio::time::sleep(CHURN_TRAFFIC_INTERVAL).await;
        }

        (offered_messages, offered_bytes)
    });

    let mut churn = ChurnStats::default();

    run_churn_operation(
        &mut churn,
        "subscriber-0 update_own_key_package",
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
        "publisher-0 update_own_key_package",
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
            "subscriber-0 stop and undeclare",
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
        let remove_label = format!("remove {join0_id}");
        run_churn_operation(
            &mut churn,
            &remove_label,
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
                            guard.last_sequences.insert(task_identity.clone(), sequence);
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
        Ok(Err(err)) => {
            eprintln!("[churn subscriber={identity}] open failed: {err}");
            churn.failures += 1;
            return None;
        }
        Err(_) => {
            eprintln!(
                "[churn subscriber={identity}] open timed out after {} ms",
                CHURN_OP_TIMEOUT.as_millis()
            );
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
        Ok(Err(err)) => {
            eprintln!("[churn subscriber={identity}] declare_subscriber failed: {err}");
            churn.failures += 1;
            return None;
        }
        Err(_) => {
            eprintln!(
                "[churn subscriber={identity}] declare_subscriber timed out after {} ms",
                CHURN_OP_TIMEOUT.as_millis()
            );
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
    let target_sequence = sent_sequences.load(Ordering::Relaxed).saturating_add(1);
    if let Some(recovery_ns) = wait_for_convergence(target_sequence, metrics, &expected).await {
        churn.successes += 1;
        churn
            .recovery_latencies_ns
            .push(completion_ns_plus(completion_ns, recovery_ns));
    } else {
        eprintln!(
            "[churn subscriber={identity}] join completed but convergence timed out: {}",
            convergence_diagnostics(target_sequence, metrics, &expected).await
        );
        churn.timeouts += 1;
    }

    Some(handle)
}

async fn run_churn_operation<F>(
    churn: &mut ChurnStats,
    label: &str,
    operation: F,
    sent_sequences: &Arc<AtomicU64>,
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
            let target_sequence = sent_sequences.load(Ordering::Relaxed).saturating_add(1);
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
