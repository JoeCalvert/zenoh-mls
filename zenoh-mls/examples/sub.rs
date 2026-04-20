//! Zenoh-MLS Sub Example
//!
//! This example joins an already created MLS group for a key expression,
//! subscribes to it, and prints decrypted messages received.
//!
//! Usage:
//! ```bash
//! cargo run --example sub
//! ```

mod util;

use openmls::prelude::ProcessedMessageContent;
use util::{init_tracing, open_session, prompt_key_expr_with_default, spawn_stdin_commands};
use zenoh::key_expr::OwnedKeyExpr;

#[tokio::main]
async fn main() {
    init_tracing();
    println!("Zenoh-MLS Sub Example");
    println!("=====================\n");

    let key_expr: OwnedKeyExpr =
        prompt_key_expr_with_default("Enter key expression to subscribe to [test]: ", "test");
    let (session, auth_data) = open_session("Enter your identity (e.g., 'bob'): ").await;
    // Declare subscriber
    let subscriber = session
        .declare_subscriber(&key_expr, auth_data)
        .await
        .expect("Failed to declare subscriber");

    println!("\nJoined MLS group and subscribed to: {}", key_expr);
    println!("Waiting for messages...");
    println!("Type /update to rotate your MLS key package");
    println!("Type /remove <identity> to remove a group member");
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
                    Some("/update") => {
                        match session.update_own_key_package(&key_expr).await {
                            Ok(()) => println!("Updated own key package."),
                            Err(err) => eprintln!("Failed to update own key package: {}", err),
                        }
                    }
                    Some(command) if command.starts_with("/remove ") => {
                        let identity = command.trim_start_matches("/remove ").trim();
                        match session.remove_member(&key_expr, identity.as_bytes()).await {
                            Ok(()) => println!("Removed member: {}", identity),
                            Err(err) => eprintln!("Failed to remove member {identity}: {err}"),
                        }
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
