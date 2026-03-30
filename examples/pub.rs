//! Zenoh-MLS Pub Example
//!
//! This example prompts the user for a key expression, then repeatedly
//! queries for messages to encrypt and publish using MLS end-to-end encryption.
//!
//! Usage:
//! ```bash
//! cargo run --example pub
//! ```

mod util;

use std::io::{self, BufRead, Write};
use util::{init_tracing, open_session, prompt_key_expr};
use zenoh::key_expr::OwnedKeyExpr;

#[tokio::main]
async fn main() {
    init_tracing();
    println!("Zenoh-MLS Pub Example");
    println!("=====================\n");

    let key_expr: OwnedKeyExpr = prompt_key_expr("Enter key expression to publish on: ");
    let session = open_session("Enter your identity (e.g., 'alice'): ", true).await;

    // Declare publisher
    let publisher = session
        .declare_publisher(&key_expr)
        .await
        .expect("Failed to declare publisher");

    println!("\nPublishing on: {}", key_expr);
    println!("Type messages to send");
    println!("Use /remove <name> to remove a member from the MLS group");
    println!("Use /update to rotate your MLS key package");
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
        if message == "/update" {
            match session.update_own_key_package(&key_expr).await {
                Ok(()) => println!("Updated own key package."),
                Err(err) => eprintln!("Failed to update own key package: {}", err),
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
