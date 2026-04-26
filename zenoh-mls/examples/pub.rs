//! Zenoh-MLS Pub Example
//!
//! This example creates an MLS group for a key expression and then publishes
//! encrypted messages to it.
//!
//! Usage:
//! ```bash
//! cargo run --example pub
//! ```

mod util;

use std::io::{self, BufRead, Write};
use std::sync::Arc;
use util::{init_tracing, open_session, prompt_key_expr_with_default};
use zenoh::key_expr::OwnedKeyExpr;
use zenoh_mls::AllowAllAuthService;

#[tokio::main]
async fn main() {
    init_tracing();
    println!("Zenoh-MLS Pub Example");
    println!("=====================\n");

    let key_expr: OwnedKeyExpr =
        prompt_key_expr_with_default("Enter key expression to publish on [test]: ", "test");
    let (session, auth_data) = open_session("Enter your identity (e.g., 'alice'): ").await;
    let authentication_service = Arc::new(AllowAllAuthService);

    // enable MLS in the group
    session
        .enable_mls(&key_expr, authentication_service.clone())
        .await
        .expect("Failed to create MLS group");

    // Declare publisher
    let publisher = session
        .declare_publisher(&key_expr, auth_data)
        .await
        .expect("Failed to declare publisher");

    println!("\nJoined MLS group on: {}", key_expr);
    println!("Type messages to send");
    println!("Use /update to rotate your MLS key package");
    println!("Use /remove <identity> to remove a group member");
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
        if let Some(identity) = message.strip_prefix("/remove ") {
            match session.remove_member(&key_expr, identity.as_bytes()).await {
                Ok(()) => println!("Removed member: {}", identity),
                Err(err) => eprintln!("Failed to remove member {identity}: {err}"),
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
