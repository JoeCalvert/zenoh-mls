use std::io::{self, BufRead, Write};

use tokio::sync::mpsc;
use tracing_subscriber::EnvFilter;
use tracing_subscriber::filter::Directive;
use zenoh::config::Config;
use zenoh::key_expr::{KeyExpr, OwnedKeyExpr};
use zenoh_mls::{MlsConfig, MlsSession};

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

pub fn prompt_key_expr(prompt: &str) -> OwnedKeyExpr {
    let key_expr_str = prompt_user(prompt);
    KeyExpr::new(&key_expr_str)
        .expect("Invalid key expression")
        .into_owned()
        .into()
}

pub async fn open_session(identity_prompt: &str, group_manager: bool) -> MlsSession {
    let identity = prompt_user(identity_prompt);
    let mls_config = MlsConfig {
        zenoh_config: Config::default(),
        mls_identity: identity.into_bytes(),
        group_manager,
    };

    MlsSession::open(mls_config)
        .await
        .expect("Failed to open MLS session")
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
