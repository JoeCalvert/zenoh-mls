use std::{collections::HashMap, sync::Arc};

use zenoh::config::Config;
use zenoh::key_expr::OwnedKeyExpr;
use zenoh_mls::{AllowListAuthenticationService, MlsSession, ZenohMlsConfig};

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn test_basic_pubsub_with_joining_subscribers() {
    let key_expr: OwnedKeyExpr = "test/pubsub/data".parse().unwrap();
    let publisher_identity = b"publisher";
    let subscriber1_identity = b"subscriber1";
    let subscriber2_identity = b"subscriber2";
    let auth_service = Arc::new(AllowListAuthenticationService::new(HashMap::from([(
        key_expr.clone(),
        vec![
            publisher_identity.to_vec(),
            subscriber1_identity.to_vec(),
            subscriber2_identity.to_vec(),
        ],
    )])));

    let publisher_session = MlsSession::open(ZenohMlsConfig {
        mls_identity: publisher_identity.to_vec(),
        membership_service: true,
        ..Default::default()
    })
    .await
    .unwrap();

    publisher_session.enable_mls(&key_expr).await.unwrap();

    let publisher = publisher_session
        .declare_publisher(&key_expr, publisher_identity.to_vec(), auth_service.clone())
        .await
        .unwrap();

    let subscriber1_session = MlsSession::open(ZenohMlsConfig {
        mls_identity: subscriber1_identity.to_vec(),
        membership_service: true,
        ..Default::default()
    })
    .await
    .unwrap();

    let subscriber1 = subscriber1_session
        .declare_subscriber(
            &key_expr,
            subscriber1_identity.to_vec(),
            auth_service.clone(),
        )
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
        membership_service: true,
        ..Default::default()
    })
    .await
    .unwrap();

    let subscriber2 = subscriber2_session
        .declare_subscriber(&key_expr, subscriber2_identity.to_vec(), auth_service)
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
