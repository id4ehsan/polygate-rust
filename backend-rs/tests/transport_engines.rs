//! Offline tests for non-direct transport + engines. Mock loopback
//! servers only; no live endpoints, no credentials.

use backend_rs::engines::*;
use backend_rs::providers::{ChatRequest, HttpUpstream, Upstream, UpstreamError};
use backend_rs::transport::*;
use serde_json::{json, Value};
use std::collections::HashSet;
use std::io::{Read, Write};
use std::net::TcpListener;

fn settings(routes: Value) -> Value {
    json!({
        "routeId": "direct", "rotate": false, "strategy": "single",
        "routes": routes,
    })
}
fn route(id: &str, kind: &str, url: &str) -> Value {
    json!({ "id": id, "name": id, "kind": kind, "url": url, "enabled": true, "models": [] })
}

#[test]
fn selection_spread_failover_and_no_silent_direct() {
    let mut state = RouterState::default();
    let ready = Readiness::default();
    let mut cfg = settings(json!([
        route("direct", "direct", ""),
        route("p1", "proxy", "http://8.8.8.8:8080"),
        route("p2", "proxy", "http://8.8.4.4:8080"),
        route("warp", "warp", "socks5://127.0.0.1:40000"),
    ]));
    cfg["rotate"] = json!(true);
    cfg["strategy"] = json!("round_robin");
    cfg["routeId"] = json!("p1");
    // Spread excludes direct (spreadDirect off) and warp (not ready).
    let first = route_for(
        &mut state,
        &cfg,
        "",
        "",
        Some("openai"),
        false,
        1000,
        &ready,
        0.0,
    )
    .unwrap();
    let second = route_for(
        &mut state,
        &cfg,
        "",
        "",
        Some("openai"),
        false,
        1000,
        &ready,
        0.0,
    )
    .unwrap();
    assert_eq!(first["id"], "p1");
    assert_eq!(second["id"], "p2");
    // Peek does not move the cursor.
    let peeked = route_for(
        &mut state,
        &cfg,
        "",
        "",
        Some("openai"),
        true,
        1000,
        &ready,
        0.0,
    )
    .unwrap();
    assert_eq!(peeked["id"], "p1");

    // Selected warp with no failover candidate: error, never direct.
    let mut cfg = settings(json!([
        route("direct", "direct", ""),
        route("warp", "warp", "socks5://127.0.0.1:40000"),
    ]));
    cfg["routeId"] = json!("warp");
    let err = route_for(
        &mut state,
        &cfg,
        "",
        "",
        Some("free"),
        false,
        1000,
        &ready,
        0.0,
    )
    .unwrap_err();
    assert!(matches!(err, TransportError::Unavailable(_)), "{err}");
    assert!(err.to_string().contains("not connected"), "{err}");

    // Failover order: warp first when ready, direct only if allowed.
    let ready2 = Readiness {
        warp_ready: true,
        ..Default::default()
    };
    let cfg = settings(json!([
        route("direct", "direct", ""),
        route("p1", "proxy", "http://8.8.8.8:8080"),
        route("warp", "warp", "socks5://127.0.0.1:40000"),
    ]));
    let order: Vec<String> = failover_routes(&state, &cfg, "p1", Some("openai"), 1000, &ready2)
        .iter()
        .map(|r| r["id"].as_str().unwrap().to_string())
        .collect();
    assert_eq!(order, ["warp"]); // direct excluded: allowDirect off
}

#[test]
fn selection_provider_lists_exhaustion_kilo_public_pool() {
    let mut state = RouterState::default();
    let ready = Readiness::default();
    let mut exhausted = route("relay1", "relay", "https://relay.example");
    exhausted["exhaustedUntil"] = json!(9999);
    let cfg = settings(json!([
        route("direct", "direct", ""),
        exhausted,
        route("p1", "proxy", "http://8.8.8.8:8080"),
        route("proxy-pool", "proxy", "pool://verified"),
    ]));
    // Free provider pinned to exhausted relay with backups: moves on,
    // but not to the public pool without clean standby.
    let provider = json!({ "id": "free", "name": "Free", "kind": "free", "routeId": "relay1" });
    let picked =
        route_for_provider(&mut state, &cfg, &provider, "", false, 1000, &ready, 0.0).unwrap();
    assert_eq!(picked["id"], "p1");
    // OpenAI provider with its own list stays inside it.
    let provider = json!({
        "id": "mine", "name": "Mine", "kind": "openai",
        "routes": { "ids": ["relay1"], "paused": [] },
    });
    // Exhaustion does not apply to openai, so the relay still serves.
    let picked =
        route_for_provider(&mut state, &cfg, &provider, "", false, 1000, &ready, 0.0).unwrap();
    assert_eq!(picked["id"], "relay1");
    // Kilo limit rests the route for Kilo only.
    state.kilo_limit_route("p1", 9999);
    let kilo = json!({
        "id": "kilo", "name": "Kilo", "kind": "kilo",
        "routes": { "ids": ["p1", "relay1"] },
    });
    let picked = route_for_provider(&mut state, &cfg, &kilo, "", false, 1000, &ready, 0.0).unwrap();
    assert_eq!(picked["id"], "relay1");
    // All paused: explicit error.
    let paused = json!({
        "id": "mine", "name": "Mine", "kind": "openai",
        "routes": { "ids": ["p1"], "paused": ["p1"] },
    });
    let err =
        route_for_provider(&mut state, &cfg, &paused, "", false, 1000, &ready, 0.0).unwrap_err();
    assert!(err.to_string().contains("paused"), "{err}");
    // route_after stays in the list and skips tried exits.
    let current = route("p1", "proxy", "http://8.8.8.8:8080");
    let next = route_after(&state, &cfg, &kilo, &current, &[], 1000, &ready).unwrap();
    assert_eq!(next["id"], "relay1");
}

#[test]
fn plans_fail_closed_and_relay_shaping() {
    let target = "https://api.example.com/v1/chat/completions?x=1";
    for (route_value, needle) in [
        (route("warp", "warp", "socks5://127.0.0.1:40000"), "Aether"),
        (route("psiphon", "proxy", "psiphon://local"), "Psiphon"),
        (
            route("surfshark", "proxy", "surfshark://local"),
            "not connected",
        ),
        (
            route("proxy-pool", "proxy", "pool://verified"),
            "No model-ready proxy",
        ),
    ] {
        let err = plan_for_route(&route_value, target, true).unwrap_err();
        assert!(err.to_string().contains(needle), "{err}");
        assert!(
            err.to_string().contains("not sent") || needle == "No model-ready proxy",
            "{err}"
        );
    }
    // Relay rewrite.
    let mut relay = route("r1", "relay", "https://relay.example/hook");
    relay["token"] = json!("secret-token");
    let plan = plan_for_route(&relay, target, true).unwrap();
    let (url, headers) = rewrite_for_plan(
        &plan,
        target,
        &[
            ("authorization".into(), "Bearer k".into()),
            ("host".into(), "api.example.com".into()),
        ],
    )
    .unwrap();
    assert_eq!(url, "https://relay.example/hook");
    assert!(headers
        .iter()
        .any(|(k, v)| k == "x-relay-target" && v == "https://api.example.com"));
    assert!(headers
        .iter()
        .any(|(k, v)| k == "x-relay-path" && v == "/v1/chat/completions?x=1"));
    assert!(headers
        .iter()
        .any(|(k, v)| k == "x-relay-key" && v == "secret-token"));
    assert!(!headers.iter().any(|(k, _)| k == "host"));
    // Relay cannot reach plain http; direct off + public host = refuse.
    let err = plan_for_route(&relay, "http://api.example.com/v1", false).unwrap_err();
    assert!(err.to_string().contains("Direct is switched off"), "{err}");
    // Private target through relay falls back to direct (original rule).
    assert_eq!(
        plan_for_route(&relay, "http://192.168.1.5:8080/v1", false).unwrap(),
        ExitPlan::Direct
    );
    assert!(private_host("10.0.0.5"));
    assert!(private_host("printer.local"));
    assert!(!private_host("api.example.com"));
    assert_eq!(scope_of_url("https://opencode.ai/x"), ExitScope::OpenCode);
    assert_eq!(scope_of_kind(Some("kilo")), ExitScope::Kilo);
}

#[test]
fn relay_platform_off_and_breaker() {
    let (message, until) = relay_platform_off(
        503,
        &[("x-vercel-error".into(), "DEPLOYMENT_DISABLED".into())],
        "",
        "My relay",
        1000,
    )
    .unwrap();
    assert!(message.contains("Vercel has switched off"), "{message}");
    assert_eq!(until, 1000 + 6 * 3_600_000);
    // Relay's own answer (runtime header) is never platform-off.
    assert!(relay_platform_off(
        503,
        &[("x-relay-runtime".into(), "bun".into())],
        "DEPLOYMENT_DISABLED",
        "r",
        0
    )
    .is_none());
    assert_eq!(
        plain_route_error("connect ECONNREFUSED 1.2.3.4", None),
        "Connection refused: nothing is listening at that address"
    );

    // Breaker: 3 failures rest the route when another exit can stand in.
    let mut cfg = settings(json!([
        route("direct", "direct", ""),
        route("p1", "proxy", "http://8.8.8.8:8080"),
        route("p2", "proxy", "http://8.8.4.4:8080"),
    ]));
    let ready = Readiness::default();
    assert!(!route_failed(
        &mut cfg,
        "p1",
        "ECONNREFUSED",
        false,
        1000,
        &ready
    ));
    assert!(!route_failed(
        &mut cfg,
        "p1",
        "ECONNREFUSED",
        false,
        1000,
        &ready
    ));
    assert!(route_failed(
        &mut cfg,
        "p1",
        "ECONNREFUSED",
        false,
        1000,
        &ready
    ));
    let p1 = &cfg["routes"][1];
    assert_eq!(p1["cooldownUntil"], 31_000);
    assert_eq!(
        p1["status"],
        "Connection refused: nothing is listening at that address"
    );
}

#[test]
fn exit_group_pick_scopes_and_renew_budget() {
    let mut group = ExitGroup::new("surfshark", "Surfshark", "location");
    group.order = vec!["de".into(), "nl".into()];
    for (region, ip) in [("de", "1.1.1.1"), ("nl", "2.2.2.2")] {
        let mut inst = ExitInstance::new(region, 47400);
        inst.state = ExitState::Ready;
        inst.exit_ip = ip.into();
        group.instances.insert(region.into(), inst);
    }
    assert_eq!(group.ready(ExitScope::OpenCode, 1000), 2);
    group.mark_spent("de", 9999);
    // Used up for OpenCode, still ready for Kilo/other.
    assert_eq!(group.ready(ExitScope::OpenCode, 1000), 1);
    assert_eq!(group.ready(ExitScope::Kilo, 1000), 2);
    let (region, _) = group
        .pick(&HashSet::new(), ExitScope::OpenCode, 1000)
        .unwrap();
    assert_eq!(region, "nl");
    assert!(group.note_renew_attempt("de", ExitScope::OpenCode, 1000));
    assert!(group.note_renew_attempt("de", ExitScope::OpenCode, 2000));
    assert!(group.note_renew_attempt("de", ExitScope::OpenCode, 3000));
    assert!(!group.note_renew_attempt("de", ExitScope::OpenCode, 4000));
    group.mark_clean("de");
    assert_eq!(group.ready(ExitScope::OpenCode, 1000), 2);
}

#[test]
fn warp_psiphon_fail_closed_status_and_settings() {
    let cfg = json!({
        "routeId": "warp", "warpProxyPort": 40000,
        "warp": { "engine": "embedded", "pool": 2 },
        "psiphon": { "enabled": true, "regions": ["NL", "DE"] },
        "routes": [route("warp", "warp", "socks5://127.0.0.1:40000")],
    });
    // WARP via Aether sidecar (ADR-020): no bundled binary under the
    // test cwd, so status is honest not-installed and connect fails
    // closed explicit, never direct.
    let warp = WarpEngine::new(std::env::temp_dir().join("polygate-warp-test-state"));
    let status = warp.status(&cfg, false);
    assert_eq!(status["connected"], false);
    assert_eq!(status["helper"]["kind"], "aether");
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let err = rt.block_on(warp.connect(&cfg)).unwrap_err();
    assert_eq!(err.code, "warp_not_installed", "{err:?}");
    assert!(rt.block_on(warp.rotate(&cfg)).is_err());
    let (patched, _) =
        warp_settings_patch(&cfg, &json!({ "pool": 9, "split": "on" }), None).unwrap();
    assert_eq!(patched["pool"], 4);
    assert_eq!(patched["split"], "on");

    // Psiphon (ADR-018 bundled sidecar): with no client in the
    // search folders, status is honest and connect/update fail
    // closed 503 psiphon_not_installed; renew of a non-running
    // region is 409. Settings validation matches the original.
    let engine = psiphon_engine_missing();
    let status = engine.status(&cfg);
    assert_eq!(status["installed"], false);
    assert_eq!(status["live"], 0);
    assert_eq!(status["running"], false);
    let err = engine.connect(&cfg).unwrap_err();
    assert_eq!(err.http_status(), 503, "{err}");
    assert_eq!(err.code(), "psiphon_not_installed");
    assert_eq!(engine.renew(&cfg, "NL").unwrap_err().http_status(), 409);
    assert_eq!(engine.update(&cfg).unwrap_err().http_status(), 503);
    engine
        .set_settings(&cfg, &json!({ "regions": ["fr", "de"] }))
        .unwrap();
    assert_eq!(engine.settings_value()["regions"], json!(["FR", "DE"]));
    assert!(engine
        .set_settings(&cfg, &json!({ "regions": ["XX1"] }))
        .is_err());
    // Plan fails closed while nothing is connected.
    let err = engine
        .plan(&cfg, &HashSet::new(), ExitScope::Other)
        .unwrap_err();
    assert!(matches!(err, TransportError::Unavailable(_)), "{err}");
}

#[test]
fn surfshark_parse_keys_status_plan_fail_closed() {
    let servers = parse_surfshark_servers(&json!([
        { "connectionName": "de-fra.prod.surfshark.com", "country": "Germany", "countryCode": "DE",
          "location": "Frankfurt", "pubKey": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", "load": 12 },
        { "connectionName": "evil.example.com", "country": "X", "location": "Y",
          "pubKey": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=" },
        { "connectionName": "nl-ams.prod.surfshark.com", "country": "Netherlands", "countryCode": "NL",
          "location": "Amsterdam", "pubKey": "not-a-key" },
    ]));
    assert_eq!(servers.len(), 1);
    assert_eq!(servers[0].id, "de-fra");

    // A real X25519 keypair from wireproxy-rs derivation.
    let private = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
    let (stored_private, public) = surfshark_keys_patch(Some(private), None).unwrap();
    assert_eq!(stored_private, private);
    assert_eq!(public.len(), 44);
    assert!(surfshark_keys_patch(
        Some(private),
        Some("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")
    )
    .is_err());
    assert!(surfshark_keys_patch(None, None).is_err());

    let cfg = json!({
        "routeId": "surfshark",
        "surfshark": { "enabled": true, "regions": ["de-fra"], "mode": "spread",
                       "servers": surfshark_servers_json(&servers) },
        "routes": [route("surfshark", "proxy", "surfshark://local")],
    });
    let mut engine = SurfsharkEngine::new();
    let status = engine.status(&cfg);
    assert_eq!(status["live"], 0);
    assert_eq!(status["keys"]["saved"], false);
    // No keys: connect refuses with the reason, plan fails closed.
    assert!(engine.connect(&cfg).is_err());
    let err = engine
        .plan(&cfg, &HashSet::new(), ExitScope::Other)
        .unwrap_err();
    assert!(err.to_string().contains("not connected"), "{err}");
}

#[test]
fn proxy_parsing_and_pool_health() {
    assert!(is_public_host("8.8.8.8"));
    assert!(!is_public_host("192.168.1.1"));
    assert!(!is_public_host("::ffff:127.0.0.1"));
    assert!(!is_public_host("localhost"));

    let (found, warning) = parse_proxy_text(
        "socks5://user:pass@8.8.8.8:1080\n8.8.4.4:8080\n192.168.0.1:8080\nhttps://1.1.1.1:8443\n9.9.9.9:3128:login:secret\n",
        "http",
        false,
    );
    assert!(warning.unwrap().contains("TLS-to-proxy"));
    let urls: Vec<&str> = found.iter().map(|c| c.url.as_str()).collect();
    assert!(urls.contains(&"socks5://8.8.8.8:1080"), "{urls:?}");
    assert!(urls.contains(&"http://8.8.4.4:8080"), "{urls:?}");
    assert!(!urls.iter().any(|u| u.contains("192.168")), "{urls:?}");
    assert!(!urls.iter().any(|u| u.contains("1.1.1.1")), "{urls:?}");
    let login = found.iter().find(|c| c.host == "9.9.9.9").unwrap();
    assert!(login.proxy.contains("login:secret@"), "{}", login.proxy);

    let (found, _) = parse_proxy_text(
        r#"[{"ip":"8.8.8.8","port":1080,"protocol":"socks5","username":"u","password":"p"}]"#,
        "all",
        true,
    );
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].proto, "socks5");

    let (links, rest) = split_links("https://example.com/list.txt\n8.8.8.8:8080\n");
    assert_eq!(links, ["https://example.com/list.txt"]);
    assert!(rest.contains("8.8.8.8:8080"));

    // Pool pick/report/exhausted.
    let cfg = json!({ "strategy": "single", "pool": { "mode": "ready", "deepTest": true } });
    let mut pool = PoolEngine::default();
    for (host, ip) in [
        ("8.8.8.8", "1.1.1.1"),
        ("8.8.4.4", "1.1.1.1"),
        ("9.9.9.9", "2.2.2.2"),
    ] {
        pool.stored.push(StoredProxy {
            candidate: Candidate {
                url: format!("http://{host}:8080"),
                proxy: format!("http://{host}:8080"),
                proto: "http".into(),
                host: host.into(),
                port: 8080,
            },
            latency_ms: Some(100),
            exit_ip: Some(ip.into()),
            added_at: 0,
        });
        pool.report(&cfg, &format!("http://{host}:8080"), "ok", 100, true, 1000);
    }
    assert_eq!(pool.summary(&cfg, 2000)["ready"], 3);
    let pick = pool
        .pick(
            &cfg,
            &route("proxy-pool", "proxy", "pool://verified"),
            &HashSet::new(),
            2000,
            0.0,
        )
        .unwrap();
    assert_eq!(pick.host, "8.8.8.8");
    // Exhausting one exit IP retires both proxies behind it.
    pool.exhausted("http://8.8.8.8:8080", 999_999, 2000);
    assert_eq!(pool.summary(&cfg, 3000)["ready"], 1);
    assert_eq!(
        PoolEngine::classify(429, "FreeUsageLimit reached").0,
        "exhausted"
    );
    assert_eq!(PoolEngine::classify(403, "").0, "blocked");
}

#[test]
fn probe_engine_runs_and_backoff() {
    let provider = json!({ "id": "free", "name": "Free", "kind": "free", "enabled": true });
    let models = vec![
        json!({ "id": "m1", "providerId": "free", "cooldownUntil": 0, "checkedAt": 0 }),
        json!({ "id": "m2", "providerId": "free", "cooldownUntil": 0, "checkedAt": 0 }),
        json!({ "id": "m3", "providerId": "free", "cooldownUntil": 0, "checkedAt": 0 }),
    ];
    let mut engine = ProbeEngine::default();
    let mut calls = 0;
    let run = engine
        .run_check(&provider, &models, 1000, &mut |_| {
            calls += 1;
            Ok(ProbeOutcome {
                status: if calls == 2 { 429 } else { 200 },
                model_scope: false,
            })
        })
        .unwrap();
    assert_eq!(run.done, 2); // halted on provider 429
    assert!(run.note.unwrap().contains("asked to slow down"));

    let cfg = json!({
        "enabled": true, "autoProbe": true, "refreshMinutes": 60,
        "providers": [provider],
    });
    let mut engine = ProbeEngine::default();
    assert_eq!(
        engine
            .next_auto_check(&cfg, &cfg["providers"][0], &models, 10_000_000)
            .as_deref(),
        Some("m1")
    );
    engine.auto_check_tick(&cfg, &models, 10_000_000, &mut |_| {
        Ok(ProbeOutcome {
            status: 429,
            model_scope: false,
        })
    });
    // Backed off: no further auto check inside 15 minutes.
    let mut probed = false;
    engine.auto_check_tick(&cfg, &models, 10_060_000, &mut |_| {
        probed = true;
        Ok(ProbeOutcome {
            status: 200,
            model_scope: false,
        })
    });
    assert!(!probed);
}

#[test]
fn relay_engine_reroll_gate() {
    let cfg = json!({ "relayRecheck": true });
    let relay = route("r1", "relay", "https://relay.example");
    let mut engine = RelayEngine::default();
    assert!(engine.reroll_due(&cfg, &relay, 1_000_000));
    engine.reroll_begin("r1", 1_000_000);
    assert!(!engine.reroll_due(&cfg, &relay, 1_100_000));
    engine.reroll_end("r1");
    assert!(!engine.reroll_due(&cfg, &relay, 1_100_000)); // 9-minute gap
                                                          // Relay deploy/inspect/update/remove live in relays.rs now
                                                          // (tests/relays_captcha_cards.rs); reroll bookkeeping stays here.
}

/// Mock SOCKS5 server that tunnels to a mock HTTP origin; the CONNECT
/// bridge must carry bytes through it, and a refused SOCKS dial must
/// surface as 502, never a direct connection.
#[test]
fn socks_bridge_carries_and_fails_closed() {
    // Origin.
    let origin = TcpListener::bind("127.0.0.1:0").unwrap();
    let origin_port = origin.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for stream in origin.incoming() {
            let Ok(mut stream) = stream else { continue };
            std::thread::spawn(move || {
                let mut buf = [0u8; 4096];
                let _ = stream.read(&mut buf);
                let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
            });
        }
    });
    // SOCKS5 mock: no-auth, CONNECT to 127.0.0.1:<origin_port> only
    // (it ignores the requested port and dials the origin).
    let socks = TcpListener::bind("127.0.0.1:0").unwrap();
    let socks_port = socks.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for stream in socks.incoming() {
            let Ok(mut stream) = stream else { continue };
            std::thread::spawn(move || {
                let mut greeting = [0u8; 3];
                if stream.read_exact(&mut greeting).is_err() {
                    return;
                }
                let _ = stream.write_all(&[0x05, 0x00]);
                let mut head = [0u8; 4];
                if stream.read_exact(&mut head).is_err() {
                    return;
                }
                // Drain address + port.
                let skip = match head[3] {
                    0x01 => 6,
                    0x03 => {
                        let mut len = [0u8; 1];
                        let _ = stream.read_exact(&mut len);
                        len[0] as usize + 2
                    }
                    _ => 18,
                };
                let mut rest = vec![0u8; skip];
                let _ = stream.read_exact(&mut rest);
                let Ok(mut upstream) = std::net::TcpStream::connect(("127.0.0.1", origin_port))
                else {
                    return;
                };
                let _ = stream.write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0]);
                let mut a = stream.try_clone().unwrap();
                let mut b = upstream.try_clone().unwrap();
                std::thread::spawn(move || {
                    let _ = std::io::copy(&mut a, &mut b);
                });
                let _ = std::io::copy(&mut upstream, &mut stream);
            });
        }
    });

    // SOCKS5: direct socks5h plan (reqwest speaks SOCKS itself,
    // same path as the WARP trace probe; no CONNECT bridge hop).
    // Regression 2026-12-22: WARP trace warp=on yet route test
    // through the bridge failed ~10 s with a bare reqwest error.
    let plan = proxy_plan(&format!("socks5://127.0.0.1:{socks_port}")).unwrap();
    let ExitPlan::Proxy { url } = &plan else {
        panic!("expected socks5h proxy plan, got {plan:?}");
    };
    assert_eq!(url, &format!("socks5h://127.0.0.1:{socks_port}"));
    let client = client_for_plan(&plan).unwrap();
    let rt = tokio::runtime::Runtime::new().unwrap();
    let body = rt.block_on(async {
        client
            .get("http://example.com/")
            .timeout(std::time::Duration::from_secs(5))
            .send()
            .await
            .expect("mock socks5 must carry the request")
            .text()
            .await
            .unwrap()
    });
    assert_eq!(body, "ok");

    // SOCKS4 with a host name and no remote DNS: explicit refusal.
    let plan = proxy_plan("socks4://127.0.0.1:9").unwrap();
    let ExitPlan::Bridge { proxy_url, .. } = &plan else {
        panic!("expected bridge plan");
    };
    let bridge_port: u16 = proxy_url.rsplit(':').next().unwrap().parse().unwrap();
    let mut client = std::net::TcpStream::connect(("127.0.0.1", bridge_port)).unwrap();
    client
        .write_all(b"CONNECT example.com:443 HTTP/1.1\r\n\r\n")
        .unwrap();
    let mut buf = [0u8; 1024];
    let n = client.read(&mut buf).unwrap();
    let response = String::from_utf8_lossy(&buf[..n]).into_owned();
    assert!(response.contains("502"), "{response}");
    assert!(response.contains("SOCKS4"), "{response}");
}

#[tokio::test]
async fn http_upstream_warp_not_connected_and_proxy_carries() {
    // WARP route not connected (Aether, ADR-020): 503 before any dial.
    let upstream = HttpUpstream::new();
    let err = upstream
        .chat(ChatRequest {
            protocol: String::new(), raw_body: Value::Null, workspace_id: String::new(), client_stream: false,
            provider: json!({ "id": "mine", "kind": "openai", "baseUrl": "https://api.example.com/v1", "apiKey": "k" }),
            model: json!({ "id": "mine/m", "upstreamId": "m" }),
            chat: json!({ "messages": [] }),
            route: route("warp", "warp", "socks5://127.0.0.1:40000"),
            session: "s".into(),
            request_id: "r".into(),
        })
        .await
        .err()
        .expect("warp must fail");
    assert!(matches!(err, UpstreamError::Gateway(503, _, _)), "{err}");

    // HTTP proxy route: mock CONNECT proxy answers the chat itself.
    let proxy = TcpListener::bind("127.0.0.1:0").unwrap();
    let proxy_port = proxy.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for stream in proxy.incoming() {
            let Ok(mut stream) = stream else { continue };
            std::thread::spawn(move || {
                let mut buf = vec![0u8; 8192];
                let n = stream.read(&mut buf).unwrap_or(0);
                let head = String::from_utf8_lossy(&buf[..n]).into_owned();
                assert!(head.starts_with("CONNECT api.example.com:443"), "{head}");
                let _ = stream.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n");
                // reqwest now speaks TLS to us; we cannot. Close so the
                // client errors — the CONNECT assertion is the proof
                // the proxy exit was used, not a direct dial.
                drop(stream);
            });
        }
    });
    let err = upstream
        .chat(ChatRequest {
            protocol: String::new(), raw_body: Value::Null, workspace_id: String::new(), client_stream: false,
            provider: json!({ "id": "mine", "kind": "openai", "baseUrl": "https://api.example.com/v1", "apiKey": "k" }),
            model: json!({ "id": "mine/m", "upstreamId": "m" }),
            chat: json!({ "messages": [] }),
            route: route("p1", "proxy", &format!("http://127.0.0.1:{proxy_port}")),
            session: "s".into(),
            request_id: "r".into(),
        })
        .await
        .err()
        .expect("TLS to mock proxy must fail after CONNECT");
    assert!(matches!(err, UpstreamError::Transport(_)), "{err}");
}

#[tokio::test]
async fn relay_catalog_rewrite_reaches_mock_relay() {
    let relay = TcpListener::bind("127.0.0.1:0").unwrap();
    let relay_port = relay.local_addr().unwrap().port();
    let (tx, rx) = std::sync::mpsc::channel::<String>();
    std::thread::spawn(move || {
        if let Some(Ok(mut stream)) = relay.incoming().next() {
            let mut buf = vec![0u8; 8192];
            let n = stream.read(&mut buf).unwrap_or(0);
            let _ = tx.send(String::from_utf8_lossy(&buf[..n]).into_owned());
            let body = r#"{"data":[{"id":"m1"}]}"#;
            let _ = stream.write_all(
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
                    body.len()
                )
                .as_bytes(),
            );
        }
    });
    let mut route_value = route(
        "r1",
        "relay",
        &format!("http://127.0.0.1:{relay_port}/hook"),
    );
    route_value["token"] = json!("relay-token");
    let upstream = HttpUpstream::new();
    let catalog = upstream
        .catalog(backend_rs::providers::CatalogRequest {
            provider: json!({ "id": "mine", "kind": "openai", "baseUrl": "https://api.example.com/v1", "apiKey": "k" }),
            route: route_value,
        })
        .await
        .unwrap();
    assert_eq!(catalog[0]["id"], "m1");
    let head = rx.recv().unwrap();
    assert!(
        head.contains("x-relay-target: https://api.example.com"),
        "{head}"
    );
    assert!(head.contains("x-relay-path: /v1/models"), "{head}");
    assert!(head.contains("x-relay-key: relay-token"), "{head}");
}

#[test]
fn pool_status_counts_always_numeric_with_stages() {
    // Regression: counts was built only from present health statuses, so
    // `counts.all` was undefined and the Proxies page crashed on
    // `counts.all.toLocaleString()` (fresh install: counts was `{}`).
    let cfg = json!({
        "routeId": "direct", "previousRouteId": "direct",
        "routes": [route("direct", "direct", "")],
        "pool": { "mode": "ready", "deepTest": true, "apiMaxLatencyMs": 2500 },
    });
    let list_job = json!({
        "running": false, "kind": "idle", "phase": "idle", "total": 0,
        "done": 0, "passed": 0, "message": "", "startedAt": 0, "finishedAt": 0,
    });
    let empty = PoolEngine::default();
    let v = empty.status(
        &cfg,
        Some("all"),
        None,
        None,
        Some("best"),
        1,
        25,
        &list_job,
    );
    for key in ["all", "ready", "api", "exhausted", "failed", "untested"] {
        assert_eq!(v["counts"][key], 0, "counts.{key} must be numeric: {v}");
    }
    assert_eq!(v["ready"], 0);
    assert_eq!(v["list"]["passed"], 0);
    assert_eq!(v["list"]["total"], 0);
    assert_eq!(v["api"]["gate"], 2500);
    assert!(v["api"]["url"].as_str().is_some_and(|u| !u.is_empty()));
    assert_eq!(v["route"]["previous"], "direct");
    assert_eq!(v["route"]["attached"], false);
    assert_eq!(v["route"]["active"], false);
    assert_eq!(v["total"], 0);
    assert_eq!(v["page"], 1);
    assert_eq!(v["pageSize"], 25);

    // One entry per stage; counts/tabs follow stageOf(), not raw status.
    let mut pool = PoolEngine::default();
    let health = |url: &str, status: &str| PoolHealth {
        url: url.into(),
        status: status.into(),
        latency: 0,
        checked_at: 0,
        deep: false,
        error: String::new(),
        failures: 0,
        successes: 0,
        cool_until: 0,
        opened: 0,
        exhausted_until: 0,
        api_ok: None,
        api_latency: 0,
        api_at: 0,
        warm_at: 0,
        warm_ms: 0,
        warm_fails: 0,
    };
    for (host, proto) in [
        ("8.8.8.8", "http"),
        ("8.8.4.4", "socks5"),
        ("9.9.9.9", "http"),
        ("1.1.1.1", "http"),
        ("1.0.0.1", "http"),
    ] {
        pool.stored.push(StoredProxy {
            candidate: Candidate {
                url: format!("{proto}://{host}:8080"),
                proxy: format!("{proto}://{host}:8080"),
                proto: proto.into(),
                host: host.into(),
                port: 8080,
            },
            latency_ms: Some(100),
            exit_ip: None,
            added_at: 0,
        });
    }
    let mut ready = health("http://8.8.8.8:8080", "ready");
    ready.deep = true;
    pool.health.insert(ready.url.clone(), ready);
    let mut api = health("socks5://8.8.4.4:8080", "untested");
    api.api_ok = Some(true);
    api.api_latency = 100;
    pool.health.insert(api.url.clone(), api);
    // Raw status "blocked" is the "failed" tab.
    let blocked = health("http://9.9.9.9:8080", "blocked");
    pool.health.insert(blocked.url.clone(), blocked);
    let mut exhausted = health("http://1.1.1.1:8080", "exhausted");
    exhausted.exhausted_until = i64::MAX / 2;
    pool.health.insert(exhausted.url.clone(), exhausted);
    // 1.0.0.1 has no health record: untested.

    let v = pool.status(
        &cfg,
        Some("all"),
        None,
        None,
        Some("best"),
        1,
        25,
        &list_job,
    );
    assert_eq!(
        v["counts"],
        json!({ "all": 5, "ready": 1, "api": 1, "exhausted": 1, "failed": 1, "untested": 1 }),
        "{v}"
    );
    assert_eq!(v["ready"], 1);
    assert_eq!(
        v["entries"][0]["stage"], "ready",
        "best sort puts ready first"
    );
    let failed = pool.status(&cfg, Some("failed"), None, None, None, 1, 25, &list_job);
    assert_eq!(failed["total"], 1);
    assert_eq!(failed["entries"][0]["host"], "9.9.9.9");
    assert_eq!(failed["entries"][0]["stage"], "failed");
    let socks = pool.status(
        &cfg,
        Some("all"),
        None,
        Some("socks5"),
        None,
        1,
        25,
        &list_job,
    );
    assert_eq!(socks["total"], 1);
    assert_eq!(socks["entries"][0]["stage"], "api");
}

fn psiphon_engine_missing() -> PsiphonEngine {
    let root = std::env::temp_dir().join(format!(
        "polygate-backend-psiphon-missing-{}",
        std::process::id()
    ));
    let mut config =
        psiphon_rs::SupervisorConfig::new(root.join("state"), vec![root.join("nowhere")]);
    config.platform = "linux".into();
    config.arch = "x64".into();
    PsiphonEngine::with_supervisor(std::sync::Arc::new(psiphon_rs::Supervisor::new(
        config,
        psiphon_rs::PsiphonSettings::default(),
        psiphon_rs::RouteStatus::default(),
    )))
}

#[cfg(unix)]
#[test]
fn psiphon_fake_sidecar_connect_plan_disconnect() {
    use std::os::unix::fs::PermissionsExt;
    let root = std::env::temp_dir().join(format!(
        "polygate-backend-psiphon-fake-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let folder = root.join("psiphon");
    std::fs::create_dir_all(&folder).unwrap();
    let core = folder.join("psiphon-tunnel-core-linux-amd64");
    std::fs::write(
        &core,
        "#!/bin/sh\necho '{\"noticeType\":\"Tunnels\",\"data\":{\"count\":1}}'\nwhile true; do sleep 1; done\n",
    )
    .unwrap();
    std::fs::set_permissions(&core, std::fs::Permissions::from_mode(0o755)).unwrap();
    std::fs::write(folder.join("psiphon.json"), "{}").unwrap();
    std::fs::write(folder.join("server-list.dat"), "00\n").unwrap();
    let mut config = psiphon_rs::SupervisorConfig::new(root.join("state"), vec![folder]);
    config.platform = "linux".into();
    config.arch = "x64".into();
    let engine = PsiphonEngine::with_supervisor(std::sync::Arc::new(psiphon_rs::Supervisor::new(
        config,
        psiphon_rs::PsiphonSettings::default(),
        psiphon_rs::RouteStatus::default(),
    )));
    let cfg = json!({
        "routeId": "psiphon",
        "psiphon": { "enabled": true, "regions": ["DE"] },
        "routes": [route("psiphon", "proxy", "psiphon://local")],
    });
    let status = engine.connect(&cfg).unwrap();
    assert_eq!(status["installed"], true);
    assert_eq!(status["running"], true);
    // Readiness follows the client's Tunnels notice.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    loop {
        if engine.status(&cfg)["live"] == 1 {
            break;
        }
        assert!(std::time::Instant::now() < deadline, "region never ready");
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    let (plan, region) = engine
        .plan(&cfg, &HashSet::new(), ExitScope::Other)
        .unwrap();
    assert_eq!(region, "DE");
    assert!(matches!(plan, ExitPlan::Proxy { .. }), "{plan:?}"); // socks5h direct, no bridge hop
    assert_eq!(engine.ready_count(&cfg, ExitScope::Other), 1);
    let status = engine.disconnect(&cfg).unwrap();
    assert_eq!(status["running"], false);
    assert!(engine
        .plan(&cfg, &HashSet::new(), ExitScope::Other)
        .is_err());
    std::fs::remove_dir_all(&root).ok();
}
