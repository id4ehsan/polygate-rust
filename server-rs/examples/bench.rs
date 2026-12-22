// Rough native bench: payload build + stream consume, no napi crossing.
use serde_json::json;
use server_rs::adapters::*;
use server_rs::pure::HarnessEnv;
use server_rs::stream::consume_non_stream;
use server_rs::tools::build_upstream_payload;
use std::time::Instant;
fn main() {
    let identity = IdentityRsAdapter::new(None);
    let token = TokenBudgetRsAdapter;
    let harness = HarnessEnv {
        cwd: "/tmp".into(),
        platform: "linux".into(),
        is_git_repo: false,
        date_override: None,
    };
    let body = json!({"model":"alpha-free","messages":[{"role":"system","content":"sys"},{"role":"user","content":"hello world"}],"tools":[{"type":"function","function":{"name":"mytool","description":"d","parameters":{"type":"object"}}}]});
    let n = 20_000;
    let t = Instant::now();
    let mut acc = 0usize;
    for _ in 0..n {
        let mut hex = || "0123456789abcdef".to_string();
        let p = build_upstream_payload(
            &body,
            "alpha-free",
            false,
            None,
            &identity,
            &token,
            &harness,
            &mut hex,
        );
        acc += p.upstream_body.to_string().len();
    }
    println!(
        "buildUpstreamPayload: {:?}/call (acc {acc})",
        t.elapsed() / n
    );
    let sse = (0..50).map(|i| format!("data: {{\"choices\":[{{\"index\":0,\"delta\":{{\"content\":\"tok{i} \"}},\"finish_reason\":null}}]}}\n\n")).collect::<String>()
        + "data: {\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"stop\"}],\"usage\":{\"prompt_tokens\":1,\"completion_tokens\":50,\"total_tokens\":51}}\n\ndata: [DONE]\n\n";
    let t = Instant::now();
    for _ in 0..n {
        let out = consume_non_stream(&sse, false, vec![], 10_000_000).unwrap();
        acc += out.assistant_text.len();
    }
    println!(
        "consumeNonStream(50 chunks): {:?}/call (acc {acc})",
        t.elapsed() / n
    );
}
