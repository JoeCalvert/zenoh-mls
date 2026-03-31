//! Zenoh-MLS Coordinator Example
//!
//! This example bootstraps an MLS group for a specific key expression and
//! keeps the coordinator-side membership service alive so other peers can join.
//!
//! Usage:
//! ```bash
//! cargo run --example coordinator
//! ```

mod util;

use util::{init_tracing, open_session, prompt_key_expr, spawn_stdin_commands};
use zenoh::key_expr::OwnedKeyExpr;

#[tokio::main]
async fn main() {
    init_tracing();
    println!("Zenoh-MLS Coordinator Example");
    println!("=============================\n");

    let key_expr: OwnedKeyExpr = prompt_key_expr("Enter key expression to coordinate: ");
    let session = open_session("Enter coordinator identity (e.g., 'alice'): ", true).await;

    session
        .enable_mls(&key_expr)
        .await
        .expect("Failed to bootstrap MLS group");

    println!("\nBootstrapped MLS group on: {}", key_expr);
    println!("Other peers can now join by declaring a publisher or subscriber.");
    println!("Commands:");
    println!("  /remove <name>  Remove a member from the MLS group");
    println!("  /disable        Disable MLS for this key expression and exit");
    println!("  /help           Show commands again");
    println!("Use Ctrl+C to exit immediately.\n");

    let mut command_rx = spawn_stdin_commands();

    while let Some(command) = command_rx.recv().await {
        if command.is_empty() {
            continue;
        }

        if command == "/help" {
            println!("Commands:");
            println!("  /remove <name>  Remove a member from the MLS group");
            println!("  /disable        Disable MLS for this key expression and exit");
            continue;
        }

        if command == "/remove" {
            println!("Usage: /remove <name>");
            continue;
        }

        if let Some(name) = command.strip_prefix("/remove ") {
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

        if command == "/disable" {
            session
                .disable_mls(&key_expr)
                .await
                .expect("Failed to disable MLS");
            println!("Disabled MLS on {}.", key_expr);
            break;
        }

        println!("Unknown command: {}", command);
    }
}
