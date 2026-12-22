//! Final-gaps Task A: relay deploy/inspect/update/remove (mock
//! platform APIs via POLYGATE_RELAY_MOCK_BASE), Z.ai captcha-cards,
//! unknown /admin/zai/* 404, generator open-log platform behaviour.
//! Offline only: the "platforms" are a local 127.0.0.1 mock; no live
//! deploys, endpoints or credentials. Mirrors
//! original/tests/relay-manage.test.ts + zai-captcha-cards.test.ts.

use axum::body::Body;
use axum::http::{Request, StatusCode};
use backend_rs::config::Config;
use backend_rs::gateway::{router, AppState};
use http_body_util::BodyExt;
use serde_json::{json, Value};
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tower::ServiceExt;

const ADMIN: &[(&str, &str)] = &[
    ("authorization", "Bearer test-admin-token-123"),
    ("content-type", "application/json"),
];
const ACCOUNT: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

// --- mock platform server ------------------------------------------------------

#[derive(Clone, Debug)]
struct Seen {
    method: String,
    path: String,
    auth: String,
    body: String,
}

#[derive(Clone, Default)]
struct Platform {
    seen: Arc<Mutex<Vec<Seen>>>,
    fail_netlify_deploy: Arc<Mutex<bool>>,
}

impl Platform {
    fn answer(&self, seen: &Seen) -> (u16, Value) {
        let (method, path) = (seen.method.as_str(), seen.path.as_str());
        let body: Value = serde_json::from_str(&seen.body).unwrap_or(json!({}));
        // Relay verification (origin rewritten to the mock).
        if path == "/" || path.contains("/.netlify/functions/relay") {
            return (200, json!({ "data": [] }));
        }
        // Vercel
        if path.starts_with("/v2/teams") {
            return (
                200,
                json!({ "teams": [{ "id": "team_1", "slug": "me", "billing": { "plan": "hobby" } }] }),
            );
        }
        if path.starts_with("/v9/projects?") {
            return (200, json!({ "projects": [{}, {}], "pagination": {} }));
        }
        if path.starts_with("/v9/projects/") {
            return if method == "DELETE" {
                (200, json!({}))
            } else {
                (404, json!({ "error": "not found" }))
            };
        }
        if path.starts_with("/v13/deployments") && method == "POST" {
            let name = body["name"].as_str().unwrap_or_default();
            return (
                200,
                json!({ "id": "dpl_1", "readyState": "READY", "alias": [format!("{name}.vercel.app")], "url": "x.vercel.app" }),
            );
        }
        // Netlify
        if path == "/api/v1/sites" && method == "POST" {
            let name = body["name"].as_str().unwrap_or_default();
            return (
                200,
                json!({ "id": "site-1", "name": name, "account_id": "acct", "default_domain": format!("{name}.netlify.app") }),
            );
        }
        if path.starts_with("/api/v1/sites/") && method == "GET" {
            return (
                200,
                json!({ "id": "site-1", "name": "nl-one", "account_id": "acct", "default_domain": "nl-one.netlify.app" }),
            );
        }
        if path.ends_with("/deploys") && method == "POST" {
            if *self.fail_netlify_deploy.lock().unwrap() {
                return (500, json!({ "message": "netlify said no" }));
            }
            return (200, json!({ "id": "d1", "state": "ready", "required": [] }));
        }
        if path.starts_with("/api/v1/") {
            return (200, json!({}));
        }
        // Cloudflare
        if path.ends_with("/workers/subdomain") && method == "GET" {
            return (200, json!({ "result": { "subdomain": "me" } }));
        }
        if path.contains("/workers/scripts/") {
            return if method == "GET" {
                (404, json!({ "errors": [{ "message": "not found" }] }))
            } else {
                (200, json!({ "success": true, "result": {} }))
            };
        }
        // Deno Deploy
        if path == "/v2/apps" && method == "POST" {
            return (200, json!({ "id": "app_1", "slug": body["slug"] }));
        }
        if path.ends_with("/deploy") && method == "POST" {
            return (200, json!({ "id": "rev_1", "status": "succeeded" }));
        }
        if path.starts_with("/v2/apps/") {
            return if method == "DELETE" {
                (200, json!({}))
            } else {
                (404, json!({ "error": "not found" }))
            };
        }
        (404, json!({ "error": { "message": "mock: no route" } }))
    }
    fn calls(&self) -> Vec<Seen> {
        self.seen.lock().unwrap().clone()
    }
    fn clear(&self) {
        self.seen.lock().unwrap().clear();
    }
}

async fn start_platform(platform: Platform) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                break;
            };
            let platform = platform.clone();
            tokio::spawn(async move {
                let mut buf: Vec<u8> = Vec::new();
                let mut chunk = [0u8; 16384];
                let header_end = loop {
                    match socket.read(&mut chunk).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => {
                            buf.extend_from_slice(&chunk[..n]);
                            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                                break pos + 4;
                            }
                            if buf.len() > 4_194_304 {
                                return;
                            }
                        }
                    }
                };
                let head = String::from_utf8_lossy(&buf[..header_end]).to_string();
                let mut lines = head.lines();
                let request_line = lines.next().unwrap_or_default().to_string();
                let mut parts = request_line.split_whitespace();
                let method = parts.next().unwrap_or_default().to_string();
                let path = parts.next().unwrap_or_default().to_string();
                let (mut content_length, mut auth) = (0usize, String::new());
                for line in lines {
                    if let Some((k, v)) = line.split_once(':') {
                        match k.trim().to_ascii_lowercase().as_str() {
                            "content-length" => {
                                content_length = v.trim().parse().unwrap_or(0);
                            }
                            "authorization" => auth = v.trim().to_string(),
                            _ => {}
                        }
                    }
                }
                while buf.len() < header_end + content_length {
                    match socket.read(&mut chunk).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => buf.extend_from_slice(&chunk[..n]),
                    }
                }
                let seen = Seen {
                    method,
                    path,
                    auth,
                    body: String::from_utf8_lossy(
                        &buf[header_end..(header_end + content_length).min(buf.len())],
                    )
                    .into_owned(),
                };
                platform.seen.lock().unwrap().push(seen.clone());
                let (status, payload) = platform.answer(&seen);
                let payload = payload.to_string();
                let out = format!(
                    "HTTP/1.1 {status} X\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{payload}",
                    payload.len()
                );
                let _ = socket.write_all(out.as_bytes()).await;
                let _ = socket.shutdown().await;
            });
        }
    });
    format!("http://{addr}")
}

// --- app fixture -----------------------------------------------------------------

fn settings() -> Value {
    json!({
        "enabled": true, "maxConcurrent": 0, "maxQueue": 32,
        "timeoutMs": 120000, "retries": 0, "fallback": false,
        "strategy": "single", "rotate": false, "routeId": "direct",
        "refreshMinutes": 60, "autoProbe": false, "warpProxyPort": 40000,
        "providers": [],
        "routes": [{ "id": "direct", "name": "Direct connection", "kind": "direct", "url": "", "enabled": true, "models": [] }],
        "keys": [{ "id": "k1", "name": "Local client", "value": "pg_fixture", "enabled": true, "limit": 0 }],
        "admin": { "epoch": 0 },
    })
}

fn app() -> (axum::Router, Arc<Mutex<Value>>) {
    let dir = std::env::temp_dir().join(format!("backend-rs-relays-cards-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&dir);
    let state_path = dir.to_string_lossy().to_string();
    let config = Config::from_lookup(|k| match k {
        "POLYGATE_ADMIN_TOKEN" => Some("test-admin-token-123".into()),
        "POLYGATE_STATE" => Some(state_path.clone()),
        "POLYGATE_UI_DIST" => Some("/nonexistent-backend-rs-ui".into()),
        _ => None,
    });
    let state = AppState::new(config, [7u8; 32], "test-admin-token-123".into(), settings());
    let shared = state.settings.clone();
    (router(state), shared)
}

async fn call(
    app: axum::Router,
    method: &str,
    path: &str,
    body: &str,
) -> (StatusCode, Vec<(String, String)>, String) {
    let mut req = Request::builder()
        .method(method)
        .uri(path)
        .header("host", "127.0.0.1:4317");
    for (k, v) in ADMIN {
        req = req.header(*k, *v);
    }
    let resp = app
        .oneshot(req.body(Body::from(body.to_string())).unwrap())
        .await
        .unwrap();
    let status = resp.status();
    let headers = resp
        .headers()
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_str().unwrap_or_default().to_string()))
        .collect();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    (
        status,
        headers,
        String::from_utf8_lossy(&bytes).into_owned(),
    )
}

fn route_of(settings: &Arc<Mutex<Value>>, id: &str) -> Option<Value> {
    settings
        .lock()
        .unwrap()
        .get("routes")
        .and_then(Value::as_array)
        .and_then(|routes| routes.iter().find(|r| r["id"] == id).cloned())
}

// --- relays ----------------------------------------------------------------------

#[tokio::test]
async fn relay_deploy_inspect_update_remove_via_mock_platforms() {
    let platform = Platform::default();
    let base = start_platform(platform.clone()).await;
    std::env::set_var("POLYGATE_RELAY_MOCK_BASE", &base);
    std::env::set_var("POLYGATE_RELAY_POLL_MS", "1");
    std::env::set_var("POLYGATE_RELAY_VERIFY_MS", "1");
    let (app, shared) = app();

    // Inspect: Vercel only.
    let (status, _, body) = call(
        app.clone(),
        "POST",
        "/admin/relays/inspect",
        r#"{"platform":"netlify","token":"netlify-token-123456"}"#,
    )
    .await;
    assert_eq!(status, 400, "{body}");
    assert!(body.contains("Only Vercel accounts can be inspected"));
    let (status, _, body) = call(
        app.clone(),
        "POST",
        "/admin/relays/inspect",
        r#"{"platform":"vercel","token":"vercel-token-123456"}"#,
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let plan: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(plan["plan"], "hobby");
    assert_eq!(plan["limits"]["regionsPerProject"], 1);

    // Deploy Netlify + Cloudflare with remember; tokens stay masked.
    let (status, _, body) = call(
        app.clone(),
        "POST",
        "/admin/relays/deploy",
        r#"{"platform":"netlify","token":"netlify-token-123456","name":"nl-one","remember":true}"#,
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let nl: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(
        nl["url"],
        "https://nl-one.netlify.app/.netlify/functions/relay"
    );
    assert_eq!(nl["reachable"], true);
    let nl_id = nl["id"].as_str().unwrap().to_string();
    assert_eq!(
        route_of(&shared, &nl_id).unwrap()["deployed"]["siteId"],
        "site-1"
    );

    let (status, _, body) = call(
        app.clone(),
        "POST",
        "/admin/relays/deploy",
        &format!(
            r#"{{"platform":"cloudflare","token":"cloudflare-token-123456","name":"cf-one","accountId":"{ACCOUNT}","remember":true}}"#
        ),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let cf: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(cf["url"], "https://cf-one.me.workers.dev");
    assert_eq!(cf["only"], "kilo");
    let cf_id = cf["id"].as_str().unwrap().to_string();

    let (status, _, body) = call(app.clone(), "GET", "/admin/state", "").await;
    assert_eq!(status, 200);
    for secret in ["netlify-token-123456", "cloudflare-token-123456"] {
        assert!(!body.contains(secret), "token leaked in state: {body}");
    }
    assert!(body.contains("••••••••"), "{body}");

    // Saved-token deploy (no token/account typed) uses remembered ones.
    platform.clear();
    let (status, _, body) = call(
        app.clone(),
        "POST",
        "/admin/relays/deploy",
        r#"{"platform":"cloudflare","useSaved":true,"name":"cf-two"}"#,
    )
    .await;
    assert_eq!(status, 200, "{body}");
    assert!(platform
        .calls()
        .iter()
        .filter(|c| c.path.starts_with("/client/v4/"))
        .all(|c| c.auth == "Bearer cloudflare-token-123456"));

    // Forget only Netlify's token.
    let (status, _, _) = call(
        app.clone(),
        "POST",
        "/admin/relays/token/forget",
        r#"{"platform":"netlify"}"#,
    )
    .await;
    assert_eq!(status, 200);
    let (status, _, body) = call(
        app.clone(),
        "POST",
        "/admin/relays/deploy",
        r#"{"platform":"netlify","useSaved":true}"#,
    )
    .await;
    assert_eq!(status, 400, "{body}");
    assert!(body.contains("No Netlify token is saved"), "{body}");

    // Update Netlify: existing site, same access token, no env rewrite;
    // a failed publish keeps the site (no DELETE).
    let before_token = route_of(&shared, &nl_id).unwrap()["token"].clone();
    platform.clear();
    let (status, _, body) = call(
        app.clone(),
        "POST",
        "/admin/relays/update",
        &format!(r#"{{"id":"{nl_id}","token":"netlify-token-123456"}}"#),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let calls = platform.calls();
    assert!(!calls
        .iter()
        .any(|c| c.method == "POST" && c.path == "/api/v1/sites"));
    assert!(!calls.iter().any(|c| c.path.contains("/env")));
    assert!(calls
        .iter()
        .any(|c| c.method == "GET" && c.path.contains("/sites/site-1")));
    assert_eq!(route_of(&shared, &nl_id).unwrap()["token"], before_token);

    *platform.fail_netlify_deploy.lock().unwrap() = true;
    platform.clear();
    let (status, _, body) = call(
        app.clone(),
        "POST",
        "/admin/relays/update",
        &format!(r#"{{"id":"{nl_id}","token":"netlify-token-123456"}}"#),
    )
    .await;
    assert_eq!(status, 502, "{body}");
    assert!(!platform.calls().iter().any(|c| c.method == "DELETE"));
    *platform.fail_netlify_deploy.lock().unwrap() = false;

    // Wrong saved Cloudflare account: refused before any platform call.
    {
        let mut guard = shared.lock().unwrap();
        guard["deployAccounts"]["cloudflare"] = json!("b".repeat(32));
    }
    platform.clear();
    let (status, _, body) = call(
        app.clone(),
        "POST",
        "/admin/relays/update",
        &format!(r#"{{"id":"{cf_id}","useSaved":true}}"#),
    )
    .await;
    assert_eq!(status, 409, "{body}");
    assert!(body.contains("wrong_account"), "{body}");
    assert!(platform.calls().is_empty());
    {
        let mut guard = shared.lock().unwrap();
        guard["deployAccounts"]["cloudflare"] = json!(ACCOUNT);
    }

    // Vercel deploy into a team: update/remove stay in that team.
    let (status, _, body) = call(
        app.clone(),
        "POST",
        "/admin/relays/deploy",
        r#"{"platform":"vercel","token":"vercel-token-123456","name":"team-relay","region":"fra1","teamId":"team_9"}"#,
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let vc: Value = serde_json::from_str(&body).unwrap();
    let vc_id = vc["id"].as_str().unwrap().to_string();
    assert_eq!(
        route_of(&shared, &vc_id).unwrap()["deployed"]["team"],
        "team_9"
    );

    // Removal blocked while a provider depends on the relay.
    {
        let mut guard = shared.lock().unwrap();
        guard["providers"] = json!([{
            "id": "p-dep", "name": "Dependent", "kind": "openai", "enabled": true,
            "baseUrl": "http://127.0.0.1:9/v1", "apiKey": "", "models": [],
            "routeId": vc_id, "routes": { "ids": [vc_id], "mode": "order" },
        }]);
    }
    platform.clear();
    let (status, _, body) = call(
        app.clone(),
        "POST",
        "/admin/relays/remove",
        &format!(r#"{{"id":"{vc_id}","token":"vercel-token-123456"}}"#),
    )
    .await;
    assert_eq!(status, 409, "{body}");
    assert!(platform.calls().is_empty());
    assert!(route_of(&shared, &vc_id).is_some());
    {
        let mut guard = shared.lock().unwrap();
        guard["providers"] = json!([]);
    }
    platform.clear();
    let (status, _, body) = call(
        app.clone(),
        "POST",
        "/admin/relays/remove",
        &format!(r#"{{"id":"{vc_id}","token":"vercel-token-123456"}}"#),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    assert!(platform
        .calls()
        .iter()
        .any(|c| { c.method == "DELETE" && c.path == "/v9/projects/team-relay?teamId=team_9" }));
    assert!(route_of(&shared, &vc_id).is_none());

    // Legacy-name relay is recognised; a custom relay is not ours.
    {
        let mut guard = shared.lock().unwrap();
        let routes = guard["routes"].as_array_mut().unwrap();
        routes.push(json!({
            "id": "r-old", "name": "Vercel relay lhr1 (polygate-relay-lhr1-70e6)",
            "kind": "relay", "url": "https://polygate-relay-lhr1-70e6.vercel.app",
            "token": "old-token-12345", "enabled": true, "models": [],
        }));
        routes.push(json!({
            "id": "r-mine", "name": "My own relay", "kind": "relay",
            "url": "https://mine.example.com", "token": "mine-token-12345",
            "enabled": true, "models": [],
        }));
    }
    platform.clear();
    let (status, _, body) = call(
        app.clone(),
        "POST",
        "/admin/relays/remove",
        r#"{"id":"r-old","token":"vercel-token-123456"}"#,
    )
    .await;
    assert_eq!(status, 200, "{body}");
    assert!(platform
        .calls()
        .iter()
        .any(|c| c.path.contains("/v9/projects/polygate-relay-lhr1-70e6")));
    let (status, _, body) = call(
        app.clone(),
        "POST",
        "/admin/relays/remove",
        r#"{"id":"r-mine","token":"vercel-token-123456"}"#,
    )
    .await;
    assert_eq!(status, 400, "{body}");
    assert!(body.contains("did not deploy"), "{body}");
    let (status, _, _) = call(
        app.clone(),
        "POST",
        "/admin/relays/update",
        r#"{"id":"r-mine","token":"vercel-token-123456"}"#,
    )
    .await;
    assert_eq!(status, 400);
    let (status, _, _) = call(
        app.clone(),
        "POST",
        "/admin/relays/remove",
        r#"{"id":"r-nope","token":"vercel-token-123456"}"#,
    )
    .await;
    assert_eq!(status, 404);

    // Deno deploy + remove through the admin surface.
    let (status, _, body) = call(
        app.clone(),
        "POST",
        "/admin/relays/deploy",
        r#"{"platform":"deno","token":"deno-token-123456","name":"deno-one","accountId":"my-org.deno.net"}"#,
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let deno: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(deno["url"], "https://deno-one.my-org.deno.net");
    assert_eq!(deno["runtime"], "deno-deploy");
    let deno_id = deno["id"].as_str().unwrap().to_string();
    assert_eq!(
        route_of(&shared, &deno_id).unwrap()["deployed"]["siteId"],
        "app_1"
    );
    platform.clear();
    let (status, _, body) = call(
        app.clone(),
        "POST",
        "/admin/relays/remove",
        &format!(r#"{{"id":"{deno_id}","token":"deno-token-123456"}}"#),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    assert!(platform
        .calls()
        .iter()
        .any(|c| c.method == "DELETE" && c.path == "/v2/apps/app_1"));

    std::env::remove_var("POLYGATE_RELAY_MOCK_BASE");
}

// --- captcha cards -----------------------------------------------------------------

const TINY_PNG_B64: &str =
    "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg==";

fn publish_body(worker: &str, attempt: i64) -> String {
    json!({
        "workerId": worker,
        "bgDataUrl": format!("data:image/png;base64,{TINY_PNG_B64}"),
        "pieceDataUrl": format!("data:image/jpeg;base64,{TINY_PNG_B64}"),
        "bgCssWidth": 320, "bgCssHeight": 160,
        "puzzleCssWidth": 60, "puzzleCssHeight": 60,
        "puzzleLeftCss": 10, "puzzleTopCss": 40,
        "email": "a@example.com", "attempt": attempt,
    })
    .to_string()
}

#[tokio::test]
async fn captcha_cards_publish_solve_wait_images_and_unknown_routes() {
    let (app, _shared) = app();
    let worker = format!("w-cards-{}", std::process::id());

    // Publish, then republish: the first card is superseded.
    let (status, _, body) = call(
        app.clone(),
        "POST",
        "/admin/zai/captcha-cards/publish",
        &publish_body(&worker, 1),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let first: Value = serde_json::from_str(&body).unwrap();
    let first_id = first["id"].as_str().unwrap().to_string();
    assert_eq!(first_id.len(), 24);

    let wait_app = app.clone();
    let wait_path = format!("/admin/zai/captcha-cards/wait?id={first_id}&timeoutMs=5000");
    let waiter = tokio::spawn(async move { call(wait_app, "GET", &wait_path, "").await });
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;

    let (status, _, body) = call(
        app.clone(),
        "POST",
        "/admin/zai/captcha-cards/publish",
        &publish_body(&worker, 2),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let second: Value = serde_json::from_str(&body).unwrap();
    let second_id = second["id"].as_str().unwrap().to_string();
    let (status, _, body) = waiter.await.unwrap();
    assert_eq!(status, 200, "{body}");
    assert_eq!(
        serde_json::from_str::<Value>(&body).unwrap()["action"],
        "superseded"
    );

    // Superseded card's image is gone; live card lists with geometry.
    let (status, _, _) = call(
        app.clone(),
        "GET",
        &format!("/admin/zai/captcha-cards/{first_id}/img/bg"),
        "",
    )
    .await;
    assert_eq!(status, 404);
    let (status, _, body) = call(app.clone(), "GET", "/admin/zai/captcha-cards", "").await;
    assert_eq!(status, 200, "{body}");
    let list: Value = serde_json::from_str(&body).unwrap();
    let card = list["cards"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["id"] == second_id)
        .expect("published card listed")
        .clone();
    assert_eq!(card["geometry"]["maxDistance"], 250);
    assert_eq!(card["kind"], "manual");
    assert_eq!(card["attempt"], 2);
    assert!(list["counts"]["manual"].as_i64().unwrap() >= 1);
    let (status, _, body) = call(
        app.clone(),
        "GET",
        "/admin/zai/captcha-cards?kind=autogen",
        "",
    )
    .await;
    assert_eq!(status, 200);
    let auto: Value = serde_json::from_str(&body).unwrap();
    assert!(auto["cards"]
        .as_array()
        .unwrap()
        .iter()
        .all(|c| c["id"] != second_id));

    // Images serve raw bytes with the original headers.
    let (status, headers, body) = call(
        app.clone(),
        "GET",
        &format!("/admin/zai/captcha-cards/{second_id}/img/bg"),
        "",
    )
    .await;
    assert_eq!(status, 200);
    assert!(headers
        .iter()
        .any(|(k, v)| k == "content-type" && v == "image/png"));
    assert!(headers
        .iter()
        .any(|(k, v)| k == "cache-control" && v == "private, max-age=300"));
    assert!(!body.is_empty());
    let (status, headers, _) = call(
        app.clone(),
        "GET",
        &format!("/admin/zai/captcha-cards/{second_id}/img/piece"),
        "",
    )
    .await;
    assert_eq!(status, 200);
    assert!(headers
        .iter()
        .any(|(k, v)| k == "content-type" && v == "image/jpeg"));

    // Solve clamps to maxDistance and wakes the waiter; status solving.
    let wait_app = app.clone();
    let wait_path = format!("/admin/zai/captcha-cards/wait?id={second_id}&timeoutMs=5000");
    let waiter = tokio::spawn(async move { call(wait_app, "GET", &wait_path, "").await });
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    let (status, _, body) = call(
        app.clone(),
        "POST",
        "/admin/zai/captcha-cards/solve",
        &format!(r#"{{"id":"{second_id}","distance":999}}"#),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(
        serde_json::from_str::<Value>(&body).unwrap()["distance"],
        250
    );
    let (_, _, body) = waiter.await.unwrap();
    let action: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(action["action"], "solve");
    assert_eq!(action["distance"], 250);

    // Resolve removes it; refresh/abandon wake waiters on a fresh card.
    let (status, _, _) = call(
        app.clone(),
        "POST",
        "/admin/zai/captcha-cards/resolve",
        &format!(r#"{{"id":"{second_id}","outcome":"success"}}"#),
    )
    .await;
    assert_eq!(status, 200);
    let (status, _, body) = call(
        app.clone(),
        "POST",
        "/admin/zai/captcha-cards/publish",
        &publish_body(&worker, 3),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let third_id = serde_json::from_str::<Value>(&body).unwrap()["id"]
        .as_str()
        .unwrap()
        .to_string();
    let (status, _, _) = call(
        app.clone(),
        "POST",
        "/admin/zai/captcha-cards/refresh",
        &format!(r#"{{"id":"{third_id}"}}"#),
    )
    .await;
    assert_eq!(status, 200);
    // Pending refresh is delivered to the next poll.
    let (status, _, body) = call(
        app.clone(),
        "GET",
        &format!("/admin/zai/captcha-cards/wait?id={third_id}&timeoutMs=1000"),
        "",
    )
    .await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(
        serde_json::from_str::<Value>(&body).unwrap()["action"],
        "refresh"
    );
    let (status, _, _) = call(
        app.clone(),
        "POST",
        "/admin/zai/captcha-cards/abandon",
        &format!(r#"{{"id":"{third_id}"}}"#),
    )
    .await;
    assert_eq!(status, 200);
    let (status, _, body) = call(
        app.clone(),
        "GET",
        &format!("/admin/zai/captcha-cards/wait?id={third_id}&timeoutMs=1000"),
        "",
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(
        serde_json::from_str::<Value>(&body).unwrap()["action"],
        "abandon"
    );

    // Validation + missing cards.
    let (status, _, body) = call(
        app.clone(),
        "POST",
        "/admin/zai/captcha-cards/publish",
        r#"{"workerId":"","bgDataUrl":"x","pieceDataUrl":"y"}"#,
    )
    .await;
    assert_eq!(status, 400, "{body}");
    let (status, _, body) = call(
        app.clone(),
        "POST",
        "/admin/zai/captcha-cards/solve",
        r#"{"id":"nope","distance":10}"#,
    )
    .await;
    assert_eq!(status, 404, "{body}");
    assert!(body.contains("Captcha card no longer exists"));
    let (status, _, _) = call(app.clone(), "GET", "/admin/zai/captcha-cards/wait", "").await;
    assert_eq!(status, 400);

    // Unknown zai subroutes: original 404, never 501. Mint stays 501.
    for path in [
        "/admin/zai/nope",
        "/admin/zai/captcha-cards/nope",
        "/admin/zaiXYZ",
    ] {
        let (status, _, body) = call(app.clone(), "GET", path, "").await;
        assert_eq!(status, 404, "{path}: {body}");
        assert!(body.contains("Admin endpoint not found"), "{path}: {body}");
    }
    let (status, _, body) = call(app.clone(), "POST", "/admin/zai/captcha/mint", "{}").await;
    assert_eq!(status, 501, "{body}");

    // Generator open-log: unknown worker 404s with the original
    // message (platform check happens only for a real finished
    // worker with a confined log file).
    let (status, _, body) = call(
        app.clone(),
        "POST",
        "/admin/zai/generator/workers/open-log",
        r#"{"id":"w-nope","startedAt":1}"#,
    )
    .await;
    assert_eq!(status, 404, "{body}");
    assert!(body.contains("Worker is no longer available"), "{body}");
}
