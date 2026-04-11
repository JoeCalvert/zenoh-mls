//! Concurrent pub/sub and group operation example.
//!
//! This example starts five Zenoh nodes in one process using config files:
//! `sub1 -- pub1(membership service) -- sub3 -- pub2 -- sub2`
//!
//! It exposes a small command set:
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

const KEY_EXPR: &str = "test/concurrent-pubsub";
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

struct Example {
    pub2: &'static Node,
    sub1: &'static Node,
    sub2: &'static Node,
    sub3: &'static Node,
    pub1_publisher: MlsPublisher<'static>,
    pub2_publisher: MlsPublisher<'static>,
    sub1_subscriber: Option<MlsSubscriber>,
    sub2_subscriber: Option<MlsSubscriber>,
    removed_sub1_subscriber: Option<MlsSubscriber>,
    removed_sub2_subscriber: Option<MlsSubscriber>,
    sub3_subscriber: Option<MlsSubscriber>,
    key_expr: &'static zenoh::key_expr::OwnedKeyExpr,
}

async fn open_node(name: &'static str, config_path: &str) -> Node {
    let (session, _) = util::open_session_with_config(name.to_string(), Some(config_path)).await;
    let session = Box::leak(Box::new(session));
    Node { name, session }
}

async fn build_example() -> Example {
    let key_expr = Box::leak(Box::new(
        KEY_EXPR
            .parse()
            .expect("hardcoded key expression must be valid"),
    ));
    let auth_service: Arc<dyn AuthService> = Arc::new(AllowAllAuthService);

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

    let pub1_publisher = join_publisher(pub1, key_expr).await;
    let sub3_subscriber = Some(join_subscriber(sub3, key_expr).await);
    let pub2_publisher = join_publisher(pub2, key_expr).await;

    println!("Concurrent pub/sub ready on `{KEY_EXPR}`");
    println!("Bootstrap complete: pub1 created the group, sub3 joined, pub2 joined");
    println!("Available commands: /join /leave /update /remove /pubs /quit");

    Example {
        pub2,
        sub1,
        sub2,
        sub3,
        pub1_publisher,
        pub2_publisher,
        sub1_subscriber: None,
        sub2_subscriber: None,
        removed_sub1_subscriber: None,
        removed_sub2_subscriber: None,
        sub3_subscriber,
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

impl Example {
    async fn join_end_subscribers(&mut self) {
        let need_sub1 = self.sub1_subscriber.is_none();
        let need_sub2 = self.sub2_subscriber.is_none();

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
            self.sub1_subscriber = Some(handle);
            self.removed_sub1_subscriber = None;
        }
        if let Some(handle) = sub2_result {
            self.sub2_subscriber = Some(handle);
            self.removed_sub2_subscriber = None;
        }

        println!("Concurrent join finished for sub1 and sub2");
    }

    async fn leave_end_subscribers(&mut self) {
        let sub1 = self.sub1_subscriber.take();
        let sub2 = self.sub2_subscriber.take();
        self.removed_sub1_subscriber = None;
        self.removed_sub2_subscriber = None;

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

        for (name, result) in [("sub1", sub1_result), ("sub2", sub2_result)] {
            match result {
                Ok(true) => println!("[{name}] left"),
                Ok(false) => println!("[{name}] already absent"),
                Err(err) => eprintln!("[{name}] leave failed: {err}"),
            }
        }
    }

    async fn update_end_subscribers(&self) {
        let (sub1_result, sub2_result) = join!(
            self.sub1.session.update_own_key_package(self.key_expr),
            self.sub2.session.update_own_key_package(self.key_expr)
        );

        for (name, result) in [("sub1", sub1_result), ("sub2", sub2_result)] {
            match result {
                Ok(()) => println!("[{name}] updated"),
                Err(err) => eprintln!("[{name}] update failed: {err}"),
            }
        }
    }

    async fn remove_end_subscribers(&mut self) {
        let remove_sub1 = self.sub1_subscriber.is_some();
        let remove_sub2 = self.sub2_subscriber.is_some();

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
                self.removed_sub1_subscriber = self.sub1_subscriber.take();
                println!("[sub3] removed sub1");
            }
            Some(Err(err)) => eprintln!("[sub3] remove sub1 failed: {err}"),
            None => println!("[sub1] already absent"),
        }

        match sub2_result {
            Some(Ok(())) => {
                self.removed_sub2_subscriber = self.sub2_subscriber.take();
                println!("[pub2] removed sub2");
            }
            Some(Err(err)) => eprintln!("[pub2] remove sub2 failed: {err}"),
            None => println!("[sub2] already absent"),
        }
    }

    async fn concurrent_publish(&self) {
        let (pub1_result, pub2_result) = join!(
            self.pub1_publisher.put("testmsg1"),
            self.pub2_publisher.put("testmsg2")
        );

        for (name, message, result) in [
            ("pub1", "testmsg1", pub1_result),
            ("pub2", "testmsg2", pub2_result),
        ] {
            match result {
                Ok(()) => println!("[{name}] published {message}"),
                Err(err) => eprintln!("[{name}] publish failed: {err}"),
            }
        }

        for (name, subscriber) in [
            ("sub1", self.sub1_subscriber.as_ref()),
            ("sub1 removed", self.removed_sub1_subscriber.as_ref()),
            ("sub2", self.sub2_subscriber.as_ref()),
            ("sub2 removed", self.removed_sub2_subscriber.as_ref()),
            ("sub3", self.sub3_subscriber.as_ref()),
        ] {
            if let Some(subscriber) = subscriber {
                recv_once(name, subscriber).await;
                recv_once(name, subscriber).await;
            }
        }
    }
}

#[tokio::main]
async fn main() {
    init_tracing();
    let mut example = build_example().await;

    loop {
        let command = prompt_user("> ");
        match command.as_str() {
            "/join" => example.join_end_subscribers().await,
            "/leave" => example.leave_end_subscribers().await,
            "/update" => example.update_end_subscribers().await,
            "/remove" => example.remove_end_subscribers().await,
            "/pubs" => example.concurrent_publish().await,
            "/quit" => break,
            "" => {}
            other => println!("Unknown command: {other}"),
        }
    }
}
