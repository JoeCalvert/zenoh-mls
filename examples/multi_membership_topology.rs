//! Simplified single-membership-service topology example.
//!
//! This example hardcodes the following Zenoh topology through config files:
//! `sub1 -- pub1(membership service) -- sub3 -- pub2 -- sub2`
//!
//! It starts all five nodes inside one process and exposes a small command set:
//! - `/join`: concurrently join `sub1` and `sub2`
//! - `/leave`: concurrently leave `sub1` and `sub2`
//! - `/update`: concurrently update `sub1` and `sub2`
//! - `/remove`: concurrently remove `sub1` from `sub3` and `sub2` from `pub2`
//! - `/pubs`: concurrently publish `testmsg1` from `pub1` and `testmsg2` from `pub2`
//! - `/quit`: exit

mod util;

use std::{sync::Arc, time::Duration};

use openmls::prelude::ProcessedMessageContent;
use tokio::join;
use util::{init_tracing, prompt_user};
use zenoh_mls::{AllowAllAuthService, AuthService, MlsPublisher, MlsSession, MlsSubscriber};

const KEY_EXPR: &str = "test/multi-membership";
const PUB1_CONFIG: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../examples/topology/pub1.json5"
);
const PUB2_CONFIG: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../examples/topology/pub2.json5"
);
const SUB1_CONFIG: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../examples/topology/sub1.json5"
);
const SUB2_CONFIG: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../examples/topology/sub2.json5"
);
const SUB3_CONFIG: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../examples/topology/sub3.json5"
);
const JOIN_RETRY_DELAY: Duration = Duration::from_millis(250);

struct Node {
    name: &'static str,
    session: &'static MlsSession,
}

struct Harness {
    _pub1: &'static Node,
    pub2: &'static Node,
    sub1: &'static Node,
    sub2: &'static Node,
    sub3: &'static Node,
    pub1_handle: MlsPublisher<'static>,
    pub2_handle: MlsPublisher<'static>,
    sub1_handle: Option<MlsSubscriber>,
    sub2_handle: Option<MlsSubscriber>,
    sub1_removed_handle: Option<MlsSubscriber>,
    sub2_removed_handle: Option<MlsSubscriber>,
    sub3_handle: Option<MlsSubscriber>,
    key_expr: &'static zenoh::key_expr::OwnedKeyExpr,
}

fn build_auth_service(_key_expr: &zenoh::key_expr::OwnedKeyExpr) -> Arc<dyn AuthService> {
    Arc::new(AllowAllAuthService)
}

async fn open_node(name: &'static str, config_path: &str) -> Node {
    let (session, _) = util::open_session_with_config(name.to_string(), Some(config_path)).await;
    let session = Box::leak(Box::new(session));
    Node { name, session }
}

async fn build_harness() -> Harness {
    let key_expr = Box::leak(Box::new(
        KEY_EXPR
            .parse()
            .expect("hardcoded key expression must be valid"),
    ));
    let auth_service = build_auth_service(key_expr);

    // Bootstrap order matters:
    // pub1 creates the group, sub3 joins to bridge pub1<->pub2, then pub2 joins.
    let sub1 = Box::leak(Box::new(open_node("sub1", SUB1_CONFIG).await));
    let pub1 = Box::leak(Box::new(open_node("pub1", PUB1_CONFIG).await));
    let sub3 = Box::leak(Box::new(open_node("sub3", SUB3_CONFIG).await));
    let pub2 = Box::leak(Box::new(open_node("pub2", PUB2_CONFIG).await));
    let sub2 = Box::leak(Box::new(open_node("sub2", SUB2_CONFIG).await));

    pub1.session
        .enable_mls(key_expr, auth_service)
        .await
        .expect("pub1 failed to create group");

    let pub1_handle = join_publisher(pub1, key_expr).await;
    let sub3_handle = Some(join_subscriber(sub3, key_expr).await);
    let pub2_handle = join_publisher(pub2, key_expr).await;

    println!("Topology ready on `{KEY_EXPR}`");
    println!("Bootstrap complete: pub1 created the group, sub3 joined, pub2 joined");
    println!("Available commands: /join /leave /update /remove /pubs /quit");

    Harness {
        _pub1: pub1,
        pub2,
        sub1,
        sub2,
        sub3,
        pub1_handle,
        pub2_handle,
        sub1_handle: None,
        sub2_handle: None,
        sub1_removed_handle: None,
        sub2_removed_handle: None,
        sub3_handle,
        key_expr,
    }
}

async fn join_subscriber(node: &Node, key_expr: &zenoh::key_expr::OwnedKeyExpr) -> MlsSubscriber {
    loop {
        match node
            .session
            .declare_subscriber(key_expr, node.name.as_bytes().to_vec())
            .await
        {
            Ok(subscriber) => return subscriber,
            Err(err) => {
                eprintln!("[{}] join retry after error: {}", node.name, err);
                tokio::time::sleep(JOIN_RETRY_DELAY).await;
            }
        }
    }
}

async fn join_publisher(
    node: &'static Node,
    key_expr: &'static zenoh::key_expr::OwnedKeyExpr,
) -> MlsPublisher<'static> {
    loop {
        match node
            .session
            .declare_publisher(key_expr, node.name.as_bytes().to_vec())
            .await
        {
            Ok(publisher) => return publisher,
            Err(err) => {
                eprintln!("[{}] join retry after error: {}", node.name, err);
                tokio::time::sleep(JOIN_RETRY_DELAY).await;
            }
        }
    }
}

async fn recv_once(name: &str, subscriber: &MlsSubscriber) {
    match subscriber.recv_async().await {
        Ok(ProcessedMessageContent::ApplicationMessage(app_msg)) => {
            let bytes = app_msg.into_bytes();
            println!("[{name}] received {}", String::from_utf8_lossy(&bytes));
        }
        Ok(other) => {
            println!("[{name}] received non-application message: {other:?}");
        }
        Err(err) => {
            eprintln!("[{name}] receive error: {err}");
        }
    }
}

impl Harness {
    async fn join_all_subs(&mut self) {
        let need_sub1 = self.sub1_handle.is_none();
        let need_sub2 = self.sub2_handle.is_none();

        let (sub1_result, sub2_result) = join!(
            async {
                if need_sub1 {
                    Some(join_subscriber(self.sub1, self.key_expr).await)
                } else {
                    None
                }
            },
            async {
                if need_sub2 {
                    Some(join_subscriber(self.sub2, self.key_expr).await)
                } else {
                    None
                }
            }
        );

        if let Some(handle) = sub1_result {
            self.sub1_handle = Some(handle);
            self.sub1_removed_handle = None;
        }
        if let Some(handle) = sub2_result {
            self.sub2_handle = Some(handle);
            self.sub2_removed_handle = None;
        }

        println!("Concurrent join finished for sub1 and sub2");
    }

    async fn leave_end_subs(&mut self) {
        let sub1 = self.sub1_handle.take();
        let sub2 = self.sub2_handle.take();
        self.sub1_removed_handle = None;
        self.sub2_removed_handle = None;

        let (sub1_result, sub2_result) = join!(
            async move {
                if let Some(subscriber) = sub1 {
                    subscriber.undeclare().await.map(|()| true)
                } else {
                    Ok(false)
                }
            },
            async move {
                if let Some(subscriber) = sub2 {
                    subscriber.undeclare().await.map(|()| true)
                } else {
                    Ok(false)
                }
            }
        );

        match sub1_result {
            Ok(true) => println!("[sub1] left"),
            Ok(false) => println!("[sub1] already absent"),
            Err(err) => eprintln!("[sub1] leave failed: {err}"),
        }
        match sub2_result {
            Ok(true) => println!("[sub2] left"),
            Ok(false) => println!("[sub2] already absent"),
            Err(err) => eprintln!("[sub2] leave failed: {err}"),
        }
    }

    async fn update_end_subs(&self) {
        let (sub1_result, sub2_result) = join!(
            self.sub1.session.update_own_key_package(self.key_expr),
            self.sub2.session.update_own_key_package(self.key_expr)
        );

        match sub1_result {
            Ok(()) => println!("[sub1] updated"),
            Err(err) => eprintln!("[sub1] update failed: {err}"),
        }
        match sub2_result {
            Ok(()) => println!("[sub2] updated"),
            Err(err) => eprintln!("[sub2] update failed: {err}"),
        }
    }

    async fn remove_end_subs(&mut self) {
        let remove_sub1 = self.sub1_handle.is_some();
        let remove_sub2 = self.sub2_handle.is_some();

        let (sub1_result, sub2_result) = join!(
            async {
                if remove_sub1 {
                    Some(
                        self.sub3
                            .session
                            .remove_member(self.key_expr, self.sub1.name.as_bytes())
                            .await,
                    )
                } else {
                    None
                }
            },
            async {
                if remove_sub2 {
                    Some(
                        self.pub2
                            .session
                            .remove_member(self.key_expr, self.sub2.name.as_bytes())
                            .await,
                    )
                } else {
                    None
                }
            }
        );

        match sub1_result {
            Some(Ok(())) => {
                self.sub1_removed_handle = self.sub1_handle.take();
                println!("[sub3] removed sub1");
            }
            Some(Err(err)) => eprintln!("[sub3] remove sub1 failed: {err}"),
            None => println!("[sub1] already absent"),
        }

        match sub2_result {
            Some(Ok(())) => {
                self.sub2_removed_handle = self.sub2_handle.take();
                println!("[pub2] removed sub2");
            }
            Some(Err(err)) => eprintln!("[pub2] remove sub2 failed: {err}"),
            None => println!("[sub2] already absent"),
        }
    }

    async fn concurrent_publish(&self) {
        let (pub1_result, pub2_result) = join!(
            self.pub1_handle.put("testmsg1"),
            self.pub2_handle.put("testmsg2")
        );

        match pub1_result {
            Ok(()) => println!("[pub1] published testmsg1"),
            Err(err) => eprintln!("[pub1] publish failed: {err}"),
        }
        match pub2_result {
            Ok(()) => println!("[pub2] published testmsg2"),
            Err(err) => eprintln!("[pub2] publish failed: {err}"),
        }

        let mut receivers = Vec::new();
        if let Some(subscriber) = self.sub1_handle.as_ref() {
            receivers.push(("sub1", subscriber));
        }
        if let Some(subscriber) = self.sub1_removed_handle.as_ref() {
            receivers.push(("sub1 removed", subscriber));
        }
        if let Some(subscriber) = self.sub2_handle.as_ref() {
            receivers.push(("sub2", subscriber));
        }
        if let Some(subscriber) = self.sub2_removed_handle.as_ref() {
            receivers.push(("sub2 removed", subscriber));
        }
        if let Some(subscriber) = self.sub3_handle.as_ref() {
            receivers.push(("sub3", subscriber));
        }

        for (name, subscriber) in receivers {
            recv_once(name, subscriber).await;
            recv_once(name, subscriber).await;
        }
    }
}

#[tokio::main]
async fn main() {
    init_tracing();
    let mut harness = build_harness().await;

    loop {
        let command = prompt_user("> ");
        match command.as_str() {
            "/join" => harness.join_all_subs().await,
            "/leave" => harness.leave_end_subs().await,
            "/update" => harness.update_end_subs().await,
            "/remove" => harness.remove_end_subs().await,
            "/pubs" => harness.concurrent_publish().await,
            "/quit" => break,
            "" => {}
            other => println!("Unknown command: {other}"),
        }
    }
}
