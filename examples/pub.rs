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
use zenoh::config::Config;
use zenoh::key_expr::{KeyExpr, OwnedKeyExpr};
use zenoh_mls::{MlsConfig, MlsSession};

#[tokio::main]
async fn main() {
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
    println!("Type messages to send (empty line to quit)\n");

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
