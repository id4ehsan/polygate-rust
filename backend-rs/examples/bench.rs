//! Quick offline timings (not criterion): vault encrypt/decrypt of a
//! ~10 KiB settings object, admin scrypt hash, SSE proxy throughput.
//!   cargo run --release --example bench
use backend_rs::sse::{proxy_stream, ProxyOptions};
use backend_rs::vault::{decrypt_vault, encrypt_vault, hash_admin_password};
use bytes::Bytes;
use futures::stream::{self, StreamExt};
use serde_json::json;
use std::time::Instant;

fn main() {
    let settings = json!({
        "enabled": true,
        "providers": (0..20).map(|i| json!({ "id": format!("p{i}"), "apiKey": "x".repeat(64), "models": (0..10).map(|j| json!({"id": format!("m{j}")})).collect::<Vec<_>>() })).collect::<Vec<_>>(),
        "keys": [{ "id": "k", "value": "pg_x" }],
    });
    let key = [3u8; 32];
    let n = 2000;
    let t = Instant::now();
    let mut last = Vec::new();
    for _ in 0..n {
        last = encrypt_vault(&key, &settings);
    }
    println!(
        "vault encrypt ({} B file): {:?}/op",
        last.len(),
        t.elapsed() / n
    );
    let t = Instant::now();
    for _ in 0..n {
        std::hint::black_box(decrypt_vault(&key, &last).unwrap());
    }
    println!("vault decrypt: {:?}/op", t.elapsed() / n);

    let t = Instant::now();
    std::hint::black_box(hash_admin_password(
        "pässwörd-🔑-admin-12",
        "c760dad398234a30c37143513477e502",
    ));
    println!("admin scrypt hash (N=16384): {:?}", t.elapsed());

    let rt = tokio::runtime::Runtime::new().unwrap();
    rt.block_on(async {
        let chunk = Bytes::from(format!("data: {}\n\n", "x".repeat(1024)));
        let chunks = 10_000usize;
        let upstream = stream::iter((0..chunks).map(move |i| {
            Ok::<_, std::io::Error>(if i + 1 == chunks {
                Bytes::from("data: [DONE]\n\n")
            } else {
                chunk.clone()
            })
        }));
        let t = Instant::now();
        let mut s = Box::pin(proxy_stream(upstream, ProxyOptions::default()));
        let mut total = 0usize;
        while let Some(c) = s.next().await {
            total += c.unwrap().len();
        }
        println!(
            "sse proxy: {} chunks, {} B in {:?} ({:.0} MiB/s)",
            chunks,
            total,
            t.elapsed(),
            total as f64 / t.elapsed().as_secs_f64() / 1_048_576.0
        );
    });
}
