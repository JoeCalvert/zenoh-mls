//! Zenoh-MLS Sub Example
//!
//! This example prompts the user for a key expression, then subscribes
//! to that key expression and prints decrypted messages received.
//!
//! Usage:
//! ```bash
//! cargo run --example sub
//! ```

use openmls::prelude::ProcessedMessageContent;
use tracing_subscriber::EnvFilter;
use std::io::{self, BufRead, Write};
use tokio::sync::mpsc;
use zenoh::config::Config;
use zenoh::key_expr::{KeyExpr, OwnedKeyExpr};
use zenoh_mls::{MlsConfig, MlsSession};

fn init_tracing() {
    let _ = tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::from_default_env())
        .try_init();
}

#[tokio::main]
async fn main() {
    init_tracing();
    println!("Zenoh-MLS Sub Example");
    println!("=====================\n");

    // Prompt for key expression
    let key_expr_str = prompt_user("Enter key expression to subscribe to: ");
    let key_expr: OwnedKeyExpr = KeyExpr::new(&key_expr_str)
        .expect("Invalid key expression")
        .into_owned()
        .into();

    // Prompt for identity
    let identity = prompt_user("Enter your identity (e.g., 'bob'): ");

    // Create MLS session
    let mls_config = MlsConfig {
        zenoh_config: Config::default(),
        mls_identity: identity.into_bytes(),
        group_manager: false,
    };

    let session = MlsSession::open(mls_config)
        .await
        .expect("Failed to open MLS session");

    // Declare subscriber
    let subscriber = session
        .declare_subscriber(&key_expr)
        .await
        .expect("Failed to declare subscriber");

    println!("\nSubscribed to: {}", key_expr);
    println!("Waiting for messages...");
    println!("Type /leave to leave the MLS group and exit");
    println!("Use Ctrl+C to exit without leaving explicitly\n");

    let mut subscriber = Some(subscriber);
    let mut command_rx = spawn_stdin_commands();

    loop {
        let Some(subscriber_ref) = subscriber.as_ref() else {
            break;
        };

        tokio::select! {
            recv_result = subscriber_ref.recv_async() => {
                match recv_result {
                    Ok(content) => match content {
                        ProcessedMessageContent::ApplicationMessage(app_msg) => {
                            let bytes = app_msg.into_bytes();
                            let message = String::from_utf8_lossy(&bytes);
                            println!("Received: {}", message);
                        }
                        _ => {
                            println!("Received unexpected message type: {:?}", content);
                        }
                    },
                    Err(e) => {
                        eprintln!("Error receiving message: {}", e);
                    }
                }
            }
            command = command_rx.recv() => {
                match command.as_deref() {
                    Some("/leave") => {
                        if let Some(subscriber) = subscriber.take() {
                            subscriber
                                .undeclare()
                                .await
                                .expect("Failed to leave MLS group");
                        }
                        println!("Left MLS group.");
                        break;
                    }
                    Some(command) if !command.is_empty() => {
                        println!("Unknown command: {}", command);
                    }
                    Some(_) => {}
                    None => break,
                }
            }
        }
    }
}

fn spawn_stdin_commands() -> mpsc::UnboundedReceiver<String> {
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

fn prompt_user(prompt: &str) -> String {
    print!("{}", prompt);
    io::stdout().flush().expect("Failed to flush stdout");
    let mut input = String::new();
    io::stdin()
        .lock()
        .read_line(&mut input)
        .expect("Failed to read input");
    input.trim().to_string()
}
