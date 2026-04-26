//! Router-eavesdrop example.
//!
//! Demonstrates that a Zenoh router sitting between an MLS publisher and an
//! MLS subscriber cannot see the unencrypted payload.
//!
//! Topology (all in one process, three Zenoh sessions + a router):
//!
//!   pub (MlsSession, client mode) ──┐
//!                                   ├──►  router (router mode, listens on TCP)
//!   sub (MlsSession, client mode) ──┘            │
//!                                                ▼
//!                                   wiretap (plain Session, client mode,
//!                                            subscribed to `**`)
//!
//! The wiretap is a plain Zenoh client connected to the same router. It sees
//! exactly what the router relays — i.e. the same view a compromised router
//! operator would have. The router itself runs the standard `zenohd` code
//! path (it is just a router-mode peer in-process).
//!
//! Run with:
//! ```bash
//! cargo run --example router_eavesdrop
//! ```

mod util;

use std::{net::TcpListener, sync::Arc, time::Duration};

use openmls::prelude::ProcessedMessageContent;
use util::init_tracing;
use zenoh::{Config, key_expr::OwnedKeyExpr};
use zenoh_mls::{AllowAllAuthService, MlsSession, ZenohMlsConfig};

const KEY_EXPR: &str = "test/router-eavesdrop";
const PUB_IDENTITY: &[u8] = b"alice";
const SUB_IDENTITY: &[u8] = b"bob";
const MESSAGES: &[&str] = &["hello world", "this is a secret", "the eagle has landed"];

fn allocate_tcp_endpoint() -> String {
    let listener = TcpListener::bind(("127.0.0.1", 0)).expect("bind 127.0.0.1:0");
    format!("tcp/{}", listener.local_addr().unwrap())
}

fn router_config(endpoint: &str) -> Config {
    Config::from_json5(&format!(
        r#"{{
            mode: "router",
            listen: {{ endpoints: ["{endpoint}"] }},
            connect: {{ endpoints: [] }},
            scouting: {{
                multicast: {{ enabled: false }},
                gossip: {{ enabled: false }},
            }},
        }}"#
    ))
    .expect("router config")
}

fn client_config(endpoint: &str) -> Config {
    Config::from_json5(&format!(
        r#"{{
            mode: "client",
            listen: {{ endpoints: [] }},
            connect: {{ endpoints: ["{endpoint}"] }},
            scouting: {{
                multicast: {{ enabled: false }},
                gossip: {{ enabled: false }},
            }},
        }}"#
    ))
    .expect("client config")
}

async fn open_mls(endpoint: &str, identity: &[u8]) -> MlsSession {
    MlsSession::open(ZenohMlsConfig {
        zenoh_config: client_config(endpoint),
        mls_identity: identity.to_vec(),
        ..Default::default()
    })
    .await
    .expect("open MlsSession")
}

#[tokio::main]
async fn main() {
    init_tracing();
    println!("Zenoh-MLS Router Eavesdrop Example");
    println!("==================================\n");

    let key_expr: OwnedKeyExpr = KEY_EXPR.parse().expect("valid key expr");
    let endpoint = allocate_tcp_endpoint();
    println!("Router listening on {endpoint}\n");

    // 1. Router (in-process, same code as `zenohd`).
    let _router = zenoh::open(router_config(&endpoint))
        .await
        .expect("open router");

    // 2. Wiretap: plain Zenoh client on the router, subscribes to `**`.
    let wiretap_session = zenoh::open(client_config(&endpoint))
        .await
        .expect("open wiretap");
    let wiretap_sub = wiretap_session
        .declare_subscriber("**")
        .await
        .expect("declare wiretap subscriber");

    let wiretap_handle = tokio::spawn(async move {
        let mut count: usize = 0;
        while let Ok(sample) = wiretap_sub.recv_async().await {
            let bytes = sample.payload().to_bytes();
            count += 1;
            let leaked = MESSAGES
                .iter()
                .any(|m| bytes.windows(m.len()).any(|w| w == m.as_bytes()));
            println!(
                "[wiretap {count}] key={} len={} leaked_plaintext={} hex={}",
                sample.key_expr(),
                bytes.len(),
                leaked,
                hex::encode(&bytes)
            );
            if leaked {
                panic!("PLAINTEXT LEAK at router");
            }
        }
    });

    // 3. Pub: MLS session in client mode, creates group, declares publisher.
    let pub_session = open_mls(&endpoint, PUB_IDENTITY).await;
    pub_session
        .enable_mls(&key_expr, Arc::new(AllowAllAuthService))
        .await
        .expect("enable_mls");
    let publisher = pub_session
        .declare_publisher(&key_expr, PUB_IDENTITY.to_vec())
        .await
        .expect("declare_publisher");

    // 4. Sub: MLS session in client mode, joins group via declare_subscriber.
    let sub_session = open_mls(&endpoint, SUB_IDENTITY).await;
    let subscriber = sub_session
        .declare_subscriber(&key_expr, SUB_IDENTITY.to_vec())
        .await
        .expect("declare_subscriber");

    // Give the wiretap and group setup a moment to settle.
    tokio::time::sleep(Duration::from_millis(200)).await;

    // Publish messages; subscriber decrypts them.
    for msg in MESSAGES {
        publisher.put(*msg).await.expect("publish");
        match subscriber.recv_async().await.expect("sub recv") {
            ProcessedMessageContent::ApplicationMessage(app) => {
                let bytes = app.into_bytes();
                println!("[sub] decrypted: {:?}", String::from_utf8_lossy(&bytes));
            }
            other => println!("[sub] non-application: {other:?}"),
        }
    }

    // Drain any in-flight wiretap output before exit.
    tokio::time::sleep(Duration::from_millis(300)).await;
    wiretap_handle.abort();

    println!(
        "\nDone. Router relayed {} plaintext message(s); none visible to wiretap.",
        MESSAGES.len()
    );
}
