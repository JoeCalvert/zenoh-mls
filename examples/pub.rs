//! Zenoh-MLS Pub Example
//!
//! This example creates an MLS group for a key expression,
//! then encrypts and publishes messages to it while also serving
//! membership requests and synchronizing commits.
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
    let session = open_session("Enter your identity (e.g., 'alice'): ", false).await;

    // enable MLS in the group
    session
        .enable_mls(&key_expr)
        .await
        .expect("Failed to create MLS group");

    // Declare publisher
    let publisher = session
        .declare_publisher(&key_expr)
        .await
        .expect("Failed to declare publisher");

    println!("\nJoined MLS group on: {}", key_expr);
    println!("Membership service and commit sync are running for this peer.");
    println!("Type messages to send");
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
