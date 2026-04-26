//! Eavesdropping subscriber example.
//!
//! Plain Zenoh subscriber (no MLS, no group membership) on an MLS-enabled key
//! expression. Prints raw payload bytes to show only ciphertext is visible.
//!
//! Run alongside `pub`:
//! ```bash
//! cargo run --example pub
//! cargo run --example eavesdrop_sub
//! ```

mod util;

use util::{init_tracing, prompt_key_expr_with_default};
use zenoh::Config;

#[tokio::main]
async fn main() {
    init_tracing();
    println!("Zenoh-MLS Eavesdrop Sub Example");
    println!("===============================\n");

    let key_expr =
        prompt_key_expr_with_default("Enter key expression to eavesdrop on [test]: ", "test");

    let session = zenoh::open(Config::default())
        .await
        .expect("Failed to open plain Zenoh session");

    let subscriber = session
        .declare_subscriber(&key_expr)
        .await
        .expect("Failed to declare plain subscriber");

    println!("\nEavesdropping on `{}` with no MLS group keys.", key_expr);
    println!("Press Ctrl+C to exit.\n");

    let mut count: usize = 0;
    loop {
        let sample = match subscriber.recv_async().await {
            Ok(sample) => sample,
            Err(err) => {
                eprintln!("recv error: {err}");
                break;
            }
        };

        let bytes = sample.payload().to_bytes();
        count += 1;

        println!(
            "[{count}] key={} len={} hex={}",
            sample.key_expr(),
            bytes.len(),
            hex::encode(&bytes)
        );
        println!("    utf8_lossy={:?}", String::from_utf8_lossy(&bytes));
    }
}
