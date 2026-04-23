use std::{collections::HashMap, sync::Arc};

use zenoh::key_expr::OwnedKeyExpr;
use zenoh_mls::{AllowListAuthService, AuthOperation, MlsSession, ZenohMlsConfig};

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn test_membership_service_host_can_self_update() {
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

    let publisher_session = MlsSession::open(ZenohMlsConfig {
        mls_identity: publisher_identity.to_vec(),
        ..Default::default()
    })
    .await
    .unwrap();

    publisher_session
        .enable_mls(&key_expr, auth_service.clone())
        .await
        .unwrap();

    let publisher = publisher_session
        .declare_publisher(&key_expr, publisher_identity.to_vec())
        .await
        .unwrap();

    let subscriber_session = MlsSession::open(ZenohMlsConfig {
        mls_identity: subscriber_identity.to_vec(),
        ..Default::default()
    })
    .await
    .unwrap();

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

    let publisher_session = MlsSession::open(ZenohMlsConfig {
        mls_identity: publisher_identity.to_vec(),
        ..Default::default()
    })
    .await
    .unwrap();

    publisher_session
        .enable_mls(&key_expr, auth_service.clone())
        .await
        .unwrap();

    let publisher = publisher_session
        .declare_publisher(&key_expr, publisher_identity.to_vec())
        .await
        .unwrap();

    let subscriber1_session = MlsSession::open(ZenohMlsConfig {
        mls_identity: subscriber1_identity.to_vec(),
        ..Default::default()
    })
    .await
    .unwrap();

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

    let subscriber2_session = MlsSession::open(ZenohMlsConfig {
        mls_identity: subscriber2_identity.to_vec(),
        ..Default::default()
    })
    .await
    .unwrap();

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

    let publisher_session = MlsSession::open(ZenohMlsConfig {
        mls_identity: publisher_identity.to_vec(),
        ..Default::default()
    })
    .await
    .unwrap();

    publisher_session
        .enable_mls(&key_expr, auth_service.clone())
        .await
        .unwrap();

    let publisher = publisher_session
        .declare_publisher(&key_expr, publisher_identity.to_vec())
        .await
        .unwrap();

    let subscriber1_session = MlsSession::open(ZenohMlsConfig {
        mls_identity: subscriber1_identity.to_vec(),
        ..Default::default()
    })
    .await
    .unwrap();

    let _subscriber1 = subscriber1_session
        .declare_subscriber(&key_expr, subscriber1_identity.to_vec())
        .await
        .unwrap();

    let subscriber2_session = MlsSession::open(ZenohMlsConfig {
        mls_identity: subscriber2_identity.to_vec(),
        ..Default::default()
    })
    .await
    .unwrap();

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
