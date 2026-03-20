//
// Copyright (c) 2026 Anchorage Research Group
//
// This program and the accompanying materials are made available under the
// terms of the Eclipse Public License 2.0 which is available at
// http://www.eclipse.org/legal/epl-2.0, or the Apache License, Version 2.0
// which is available at https://www.apache.org/licenses/LICENSE-2.0.
//
// SPDX-License-Identifier: EPL-2.0 OR Apache-2.0
//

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
use std::io::{self, BufRead, Write};
use zenoh::config::Config;
use zenoh::key_expr::{KeyExpr, OwnedKeyExpr};
use zenoh_mls::{MlsConfig, MlsSession};

#[tokio::main]
async fn main() {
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
    println!("Waiting for messages... (Ctrl+C to exit)\n");

    loop {
        match subscriber.recv_async().await {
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
