use std::{
    collections::HashMap,
    io::{self, BufRead, Write},
    sync::Arc,
};

use tokio::sync::mpsc;
use tracing_subscriber::EnvFilter;
use tracing_subscriber::filter::Directive;
use zenoh::Config;
use zenoh::key_expr::{KeyExpr, OwnedKeyExpr};
use zenoh_mls::{AllowListAuthService, AuthOperation, AuthService, MlsSession, ZenohMlsConfig};

pub fn init_tracing() {
    // Disable admin logs to ignore noisy errors on leave
    // TODO: investigate further
    let filter = EnvFilter::from_default_env()
        .add_directive("zenoh::api::admin=off".parse::<Directive>().unwrap());
    let _ = tracing_subscriber::fmt().with_env_filter(filter).try_init();
}

pub fn prompt_user(prompt: &str) -> String {
    print!("{}", prompt);
    io::stdout().flush().expect("Failed to flush stdout");
    let mut input = String::new();
    io::stdin()
        .lock()
        .read_line(&mut input)
        .expect("Failed to read input");
    input.trim().to_string()
}

#[allow(dead_code)]
pub fn prompt_key_expr_with_default(prompt: &str, default: &str) -> OwnedKeyExpr {
    let key_expr_str = prompt_user(prompt);
    let key_expr = if key_expr_str.is_empty() {
        default.to_string()
    } else {
        key_expr_str
    };

    KeyExpr::new(&key_expr)
        .expect("Invalid key expression")
        .into_owned()
        .into()
}

#[allow(dead_code)]
pub async fn open_session(identity_prompt: &str) -> (MlsSession, Vec<u8>) {
    let identity = prompt_user(identity_prompt);
    open_session_with_identity(identity).await
}

#[allow(dead_code)]
pub async fn open_session_with_identity(identity: String) -> (MlsSession, Vec<u8>) {
    open_session_with_config(identity, None).await
}

pub async fn open_session_with_config(
    identity: String,
    config_path: Option<&str>,
) -> (MlsSession, Vec<u8>) {
    let identity_bytes = identity.into_bytes();
    let zenoh_config = match config_path {
        Some(path) => Config::from_file(path).expect("Failed to load Zenoh config file"),
        None => Config::default(),
    };
    let mls_config = ZenohMlsConfig {
        zenoh_config,
        mls_identity: identity_bytes.clone(),
        ..Default::default()
    };

    let session = MlsSession::open(mls_config)
        .await
        .expect("Failed to open MLS session");

    (session, identity_bytes)
}

#[allow(dead_code)]
pub fn build_auth_service() -> Arc<dyn AuthService> {
    // let auth_service = Arc::new(zenoh_mls::AllowAllAuthService);

    let key_expr: OwnedKeyExpr = "test".parse().expect("Invalid default key expression");
    let mut auth_service = AllowListAuthService::new(HashMap::new());
    let identities = vec![
        b"alice".to_vec(),
        b"bob".to_vec(),
        b"carl".to_vec(),
        b"dan".to_vec(),
    ];
    auth_service.insert(key_expr.clone(), identities.clone(), AuthOperation::Join);
    auth_service.insert(key_expr, identities, AuthOperation::Remove);

    Arc::new(auth_service)
}

#[allow(dead_code)]
pub fn spawn_stdin_commands() -> mpsc::UnboundedReceiver<String> {
    let (tx, rx) = mpsc::unbounded_channel();

    std::thread::spawn(move || {
        let stdin = io::stdin();
        let mut handle = stdin.lock();

        loop {
            let mut input = String::new();
            if handle.read_line(&mut input).is_err() {
                break;
            }

            if tx.send(input.trim().to_string()).is_err() {
                break;
            }
        }
    });

    rx
}
