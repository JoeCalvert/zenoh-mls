use std::{collections::HashMap, net::TcpListener, sync::Arc};

use zenoh::{Config, key_expr::OwnedKeyExpr};
use zenoh_mls::{AllowListAuthService, AuthOperation, MlsSession, MlsSubscriber, ZenohMlsConfig};

struct TestZenoh {
    _router: zenoh::Session,
    router_endpoint: String,
}

impl TestZenoh {
    async fn start() -> Self {
        let router_endpoint = allocate_tcp_endpoint();
        let router = zenoh::open(router_config(&router_endpoint)).await.unwrap();

        Self {
            _router: router,
            router_endpoint,
        }
    }
}

fn allocate_tcp_endpoint() -> String {
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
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
    .unwrap()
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
    .unwrap()
}

async fn open_session(zenoh: &TestZenoh, identity: &[u8]) -> MlsSession {
    MlsSession::open(ZenohMlsConfig {
        zenoh_config: client_config(&zenoh.router_endpoint),
        mls_identity: identity.to_vec(),
        ..Default::default()
    })
    .await
    .unwrap()
}

async fn recv_application_message(subscriber: &MlsSubscriber) -> Vec<u8> {
    match subscriber.recv_async().await.unwrap() {
        openmls::prelude::ProcessedMessageContent::ApplicationMessage(msg) => msg.into_bytes(),
        _ => panic!("Expected application message"),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn test_membership_service_host_can_self_update() {
    let zenoh = TestZenoh::start().await;
    let key_expr: OwnedKeyExpr = "test/self-update-host/data".parse().unwrap();
    let publisher_identity = b"publisher-host-update";
    let subscriber_identity = b"subscriber-host-update";
    let auth_service = Arc::new(AllowListAuthService::new(HashMap::from([(
        key_expr.clone(),
        vec![
            (publisher_identity.to_vec(), AuthOperation::Join),
            (subscriber_identity.to_vec(), AuthOperation::Join),
        ],
    )])));

    let publisher_session = open_session(&zenoh, publisher_identity).await;

    publisher_session
        .enable_mls(&key_expr, auth_service.clone())
        .await
        .unwrap();

    let publisher = publisher_session
        .declare_publisher(&key_expr, publisher_identity.to_vec())
        .await
        .unwrap();

    let subscriber_session = open_session(&zenoh, subscriber_identity).await;

    let subscriber = subscriber_session
        .declare_subscriber(&key_expr, subscriber_identity.to_vec())
        .await
        .unwrap();

    tokio::time::sleep(std::time::Duration::from_millis(5)).await;

    publisher_session
        .update_own_key_package(&key_expr)
        .await
        .unwrap();

    tokio::time::sleep(std::time::Duration::from_millis(5)).await;

    publisher.put(b"message-after-host-update").await.unwrap();

    let content = subscriber.recv_async().await.unwrap();
    let plaintext = match content {
        openmls::prelude::ProcessedMessageContent::ApplicationMessage(msg) => msg.into_bytes(),
        _ => panic!("Expected application message"),
    };
    assert_eq!(&plaintext[..], b"message-after-host-update");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn test_basic_pubsub_with_joining_subscribers() {
    let zenoh = TestZenoh::start().await;
    let key_expr: OwnedKeyExpr = "test/pubsub/data".parse().unwrap();
    let publisher_identity = b"publisher";
    let subscriber1_identity = b"subscriber1";
    let subscriber2_identity = b"subscriber2";
    let auth_service = Arc::new(AllowListAuthService::new(HashMap::from([(
        key_expr.clone(),
        vec![
            (publisher_identity.to_vec(), AuthOperation::Join),
            (subscriber1_identity.to_vec(), AuthOperation::Join),
            (subscriber2_identity.to_vec(), AuthOperation::Join),
        ],
    )])));

    let publisher_session = open_session(&zenoh, publisher_identity).await;

    publisher_session
        .enable_mls(&key_expr, auth_service.clone())
        .await
        .unwrap();

    let publisher = publisher_session
        .declare_publisher(&key_expr, publisher_identity.to_vec())
        .await
        .unwrap();

    let subscriber1_session = open_session(&zenoh, subscriber1_identity).await;

    let subscriber1 = subscriber1_session
        .declare_subscriber(&key_expr, subscriber1_identity.to_vec())
        .await
        .unwrap();

    publisher.put(b"message1").await.unwrap();

    let content1 = subscriber1.recv_async().await.unwrap();
    let plaintext1 = match content1 {
        openmls::prelude::ProcessedMessageContent::ApplicationMessage(msg) => msg.into_bytes(),
        _ => panic!("Expected application message"),
    };
    assert_eq!(&plaintext1[..], b"message1");

    let subscriber2_session = open_session(&zenoh, subscriber2_identity).await;

    let subscriber2 = subscriber2_session
        .declare_subscriber(&key_expr, subscriber2_identity.to_vec())
        .await
        .unwrap();

    // Give the add commit for subscriber2 time to be synchronized before the
    // next application message is sent.
    tokio::time::sleep(std::time::Duration::from_millis(5)).await;

    publisher.put(b"message2").await.unwrap();

    let content2_sub1 = subscriber1.recv_async().await.unwrap();
    let plaintext2_sub1 = match content2_sub1 {
        openmls::prelude::ProcessedMessageContent::ApplicationMessage(msg) => msg.into_bytes(),
        _ => panic!("Expected application message"),
    };
    assert_eq!(&plaintext2_sub1[..], b"message2");

    let content2_sub2 = subscriber2.recv_async().await.unwrap();
    let plaintext2_sub2 = match content2_sub2 {
        openmls::prelude::ProcessedMessageContent::ApplicationMessage(msg) => msg.into_bytes(),
        _ => panic!("Expected application message"),
    };
    assert_eq!(&plaintext2_sub2[..], b"message2");

    subscriber1.undeclare().await.unwrap();

    // Give the leave request time to be processed and the resulting commit to
    // be synchronized.
    tokio::time::sleep(std::time::Duration::from_millis(5)).await;

    subscriber2_session
        .update_own_key_package(&key_expr)
        .await
        .unwrap();

    // Give the leave request time to be processed and the resulting commit to
    // be synchronized.
    tokio::time::sleep(std::time::Duration::from_millis(5)).await;

    publisher.put(b"message3").await.unwrap();

    let content3_sub2 = subscriber2.recv_async().await.unwrap();
    let plaintext3_sub2 = match content3_sub2 {
        openmls::prelude::ProcessedMessageContent::ApplicationMessage(msg) => msg.into_bytes(),
        _ => panic!("Expected application message"),
    };
    assert_eq!(&plaintext3_sub2[..], b"message3");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn test_authorized_member_can_remove_member() {
    let zenoh = TestZenoh::start().await;
    let key_expr: OwnedKeyExpr = "test/remove/data".parse().unwrap();
    let publisher_identity = b"publisher-remove";
    let subscriber1_identity = b"subscriber1-remove";
    let subscriber2_identity = b"subscriber2-remove";
    let auth_service = Arc::new(AllowListAuthService::new(HashMap::from([(
        key_expr.clone(),
        vec![
            (publisher_identity.to_vec(), AuthOperation::Join),
            (subscriber1_identity.to_vec(), AuthOperation::Join),
            (subscriber2_identity.to_vec(), AuthOperation::Join),
            (subscriber2_identity.to_vec(), AuthOperation::Remove),
        ],
    )])));

    let publisher_session = open_session(&zenoh, publisher_identity).await;

    publisher_session
        .enable_mls(&key_expr, auth_service.clone())
        .await
        .unwrap();

    let publisher = publisher_session
        .declare_publisher(&key_expr, publisher_identity.to_vec())
        .await
        .unwrap();

    let subscriber1_session = open_session(&zenoh, subscriber1_identity).await;

    let _subscriber1 = subscriber1_session
        .declare_subscriber(&key_expr, subscriber1_identity.to_vec())
        .await
        .unwrap();

    let subscriber2_session = open_session(&zenoh, subscriber2_identity).await;

    let subscriber2 = subscriber2_session
        .declare_subscriber(&key_expr, subscriber2_identity.to_vec())
        .await
        .unwrap();

    tokio::time::sleep(std::time::Duration::from_millis(5)).await;

    subscriber2_session
        .remove_member(&key_expr, subscriber1_identity)
        .await
        .unwrap();

    tokio::time::sleep(std::time::Duration::from_millis(5)).await;

    assert!(
        subscriber1_session
            .update_own_key_package(&key_expr)
            .await
            .is_err()
    );

    publisher.put(b"message-after-remove").await.unwrap();

    let content = subscriber2.recv_async().await.unwrap();
    let plaintext = match content {
        openmls::prelude::ProcessedMessageContent::ApplicationMessage(msg) => msg.into_bytes(),
        _ => panic!("Expected application message"),
    };
    assert_eq!(&plaintext[..], b"message-after-remove");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn test_session_can_use_two_publishers_and_subscribers_on_distinct_key_expressions() {
    let zenoh = TestZenoh::start().await;
    let key_expr_a: OwnedKeyExpr = "test/multi-session/a/data".parse().unwrap();
    let key_expr_b: OwnedKeyExpr = "test/multi-session/b/data".parse().unwrap();
    let membership_identity_a = b"membership-multi-session-a";
    let membership_identity_b = b"membership-multi-session-b";
    let publisher_identity = b"publisher-multi-session";
    let subscriber_identity = b"subscriber-multi-session";
    let allowed_members = || {
        vec![
            (publisher_identity.to_vec(), AuthOperation::Join),
            (subscriber_identity.to_vec(), AuthOperation::Join),
        ]
    };
    let auth_service = Arc::new(AllowListAuthService::new(HashMap::from([
        (key_expr_a.clone(), allowed_members()),
        (key_expr_b.clone(), allowed_members()),
    ])));

    let membership_session_a = open_session(&zenoh, membership_identity_a).await;
    membership_session_a
        .enable_mls(&key_expr_a, auth_service.clone())
        .await
        .unwrap();

    let membership_session_b = open_session(&zenoh, membership_identity_b).await;
    membership_session_b
        .enable_mls(&key_expr_b, auth_service.clone())
        .await
        .unwrap();

    let publisher_session = open_session(&zenoh, publisher_identity).await;
    let publisher_a = publisher_session
        .declare_publisher(&key_expr_a, publisher_identity.to_vec())
        .await
        .unwrap();
    let publisher_b = publisher_session
        .declare_publisher(&key_expr_b, publisher_identity.to_vec())
        .await
        .unwrap();

    let subscriber_session = open_session(&zenoh, subscriber_identity).await;
    let subscriber_a = subscriber_session
        .declare_subscriber(&key_expr_a, subscriber_identity.to_vec())
        .await
        .unwrap();
    let subscriber_b = subscriber_session
        .declare_subscriber(&key_expr_b, subscriber_identity.to_vec())
        .await
        .unwrap();

    tokio::time::sleep(std::time::Duration::from_millis(5)).await;

    publisher_a.put(b"message-a").await.unwrap();
    publisher_b.put(b"message-b").await.unwrap();

    let plaintext_a = recv_application_message(&subscriber_a).await;
    assert_eq!(plaintext_a.as_slice(), b"message-a");

    let plaintext_b = recv_application_message(&subscriber_b).await;
    assert_eq!(plaintext_b.as_slice(), b"message-b");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn test_membership_service_node_can_manage_two_key_expressions_without_pubsub() {
    let zenoh = TestZenoh::start().await;
    let key_expr_a: OwnedKeyExpr = "test/multi-membership-service/a/data".parse().unwrap();
    let key_expr_b: OwnedKeyExpr = "test/multi-membership-service/b/data".parse().unwrap();
    let membership_identity = b"membership-service-two-keyexprs";
    let publisher_a_identity = b"publisher-service-a";
    let subscriber_a_identity = b"subscriber-service-a";
    let publisher_b_identity = b"publisher-service-b";
    let subscriber_b_identity = b"subscriber-service-b";
    let auth_service = Arc::new(AllowListAuthService::new(HashMap::from([
        (
            key_expr_a.clone(),
            vec![
                (publisher_a_identity.to_vec(), AuthOperation::Join),
                (subscriber_a_identity.to_vec(), AuthOperation::Join),
            ],
        ),
        (
            key_expr_b.clone(),
            vec![
                (publisher_b_identity.to_vec(), AuthOperation::Join),
                (subscriber_b_identity.to_vec(), AuthOperation::Join),
            ],
        ),
    ])));

    let membership_session = open_session(&zenoh, membership_identity).await;
    membership_session
        .enable_mls(&key_expr_a, auth_service.clone())
        .await
        .unwrap();
    membership_session
        .enable_mls(&key_expr_b, auth_service.clone())
        .await
        .unwrap();

    let publisher_a_session = open_session(&zenoh, publisher_a_identity).await;
    let publisher_a = publisher_a_session
        .declare_publisher(&key_expr_a, publisher_a_identity.to_vec())
        .await
        .unwrap();

    let subscriber_a_session = open_session(&zenoh, subscriber_a_identity).await;
    let subscriber_a = subscriber_a_session
        .declare_subscriber(&key_expr_a, subscriber_a_identity.to_vec())
        .await
        .unwrap();

    let publisher_b_session = open_session(&zenoh, publisher_b_identity).await;
    let publisher_b = publisher_b_session
        .declare_publisher(&key_expr_b, publisher_b_identity.to_vec())
        .await
        .unwrap();

    let subscriber_b_session = open_session(&zenoh, subscriber_b_identity).await;
    let subscriber_b = subscriber_b_session
        .declare_subscriber(&key_expr_b, subscriber_b_identity.to_vec())
        .await
        .unwrap();

    tokio::time::sleep(std::time::Duration::from_millis(5)).await;

    publisher_a.put(b"service-message-a").await.unwrap();
    publisher_b.put(b"service-message-b").await.unwrap();

    let plaintext_a = recv_application_message(&subscriber_a).await;
    assert_eq!(plaintext_a.as_slice(), b"service-message-a");

    let plaintext_b = recv_application_message(&subscriber_b).await;
    assert_eq!(plaintext_b.as_slice(), b"service-message-b");
}
