//! Zenoh-MLS Pub Example
//!
//! This example prompts the user for a key expression, then repeatedly
//! queries for messages to encrypt and publish using MLS end-to-end encryption.
//!
//! Usage:
//! ```bash
//! cargo run --example pub
//! ```

use std::io::{self, BufRead, Write};
use tracing_subscriber::EnvFilter;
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
    println!("Zenoh-MLS Pub Example");
    println!("=====================\n");

    // Prompt for key expression
    let key_expr_str = prompt_user("Enter key expression to publish on: ");
    let key_expr: OwnedKeyExpr = KeyExpr::new(&key_expr_str)
        .expect("Invalid key expression")
        .into_owned()
        .into();

    // Prompt for identity
    let identity = prompt_user("Enter your identity (e.g., 'alice'): ");

    // Create MLS session
    let mls_config = MlsConfig {
        zenoh_config: Config::default(),
        mls_identity: identity.into_bytes(),
        group_manager: true,
    };

    let session = MlsSession::open(mls_config)
        .await
        .expect("Failed to open MLS session");

    // Declare publisher
    let publisher = session
        .declare_publisher(&key_expr)
        .await
        .expect("Failed to declare publisher");

    println!("\nPublishing on: {}", key_expr);
    println!("Type messages to send");
    println!("Use /remove <name> to remove a member from the MLS group");
    println!("Use /leave to leave the MLS group and exit");
    println!("Use an empty line to exit without leaving explicitly\n");

    let stdin = io::stdin();
    let mut stdout = io::stdout();

    loop {
        print!("> ");
        stdout.flush().expect("Failed to flush stdout");

        let mut line = String::new();
        stdin
            .lock()
            .read_line(&mut line)
            .expect("Failed to read line");

        let message = line.trim();
        if message.is_empty() {
            break;
        }
        if message == "/leave" {
            publisher
                .undeclare()
                .await
                .expect("Failed to leave MLS group");
            println!("Left MLS group.");
            return;
        }
        if message == "/remove" {
            println!("Usage: /remove <name>");
            continue;
        }
        if let Some(name) = message.strip_prefix("/remove ") {
            let name = name.trim();
            if name.is_empty() {
                println!("Usage: /remove <name>");
                continue;
            }

            match session.remove_member(&key_expr, name.as_bytes()).await {
                Ok(()) => println!("Removed: {}", name),
                Err(err) => eprintln!("Failed to remove {}: {}", name, err),
            }
            continue;
        }

        publisher
            .put(message)
            .await
            .expect("Failed to publish message");

        println!("Published: {}", message);
    }

    println!("\nExiting...");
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
