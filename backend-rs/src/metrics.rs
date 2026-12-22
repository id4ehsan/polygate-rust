//! Metrics body (metrics.ts): `metrics()`, `prometheus()`, `usage()`,
//! `relayReport()`, `failureText()`. All SQL is the original's, run
//! against activity.sqlite; `now` is supplied for deterministic tests.

use crate::activity::{one_json, rows_json, Activity};
use rusqlite::params;
use serde_json::{json, Value};

type Result<T> = rusqlite::Result<T>;

fn num(v: Option<&Value>) -> f64 {
    v.and_then(Value::as_f64).unwrap_or(0.0)
}
fn int(v: Option<&Value>) -> i64 {
    v.and_then(Value::as_i64).unwrap_or_else(|| num(v) as i64)
}
fn text(v: Option<&Value>) -> String {
    v.and_then(Value::as_str).unwrap_or("").to_string()
}
fn round1(x: f64) -> f64 {
    (x * 10.0).round() / 10.0
}

fn key_name(settings: &Value, id: &str) -> String {
    if id.is_empty() {
        return "No key".into();
    }
    settings
        .get("keys")
        .and_then(Value::as_array)
        .and_then(|keys| {
            keys.iter()
                .find(|k| k.get("id").and_then(Value::as_str) == Some(id))
        })
        .and_then(|k| k.get("name").and_then(Value::as_str))
        .map(str::to_string)
        .unwrap_or_else(|| format!("Deleted key {}", &id[..id.len().min(6)]))
}

fn account_name(settings: &Value, id: &str) -> String {
    if id.is_empty() {
        return "-".into();
    }
    // Pool lookup order mirrors metrics.ts accountName(): zai, deepai,
    // freebuff (by id), then qwenwork/workbuddy (by uid).
    let find = |path: &str, key: &str| {
        settings
            .pointer(path)
            .and_then(Value::as_array)
            .and_then(|accounts| {
                accounts
                    .iter()
                    .find(|a| a.get(key).and_then(Value::as_str) == Some(id))
                    .cloned()
            })
    };
    let pick = |account: &Value, fields: &[&str]| {
        fields
            .iter()
            .find_map(|field| {
                account
                    .get(field)
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
            })
            .map(str::to_string)
    };
    for (path, key, fields) in [
        ("/zai/accounts", "id", &["email", "name"][..]),
        ("/deepai/accounts", "id", &["name"][..]),
        ("/freebuff/accounts", "id", &["email", "name"][..]),
        ("/qwenwork/accounts", "uid", &["remark", "name"][..]),
        ("/workbuddy/accounts", "uid", &["remark", "name"][..]),
    ] {
        if let Some(account) = find(path, key) {
            return pick(&account, fields)
                .unwrap_or_else(|| format!("Account {}", &id[..id.len().min(8)]));
        }
    }
    format!("Account {}", &id[..id.len().min(8)])
}

/// `performanceHistory()`: fixed minute boundaries, last 30 minutes.
pub fn performance_history(activity: &Activity, now: i64) -> Result<Value> {
    let end = now.div_euclid(60_000);
    let rows = rows_json(
        &activity.conn,
        "SELECT time/60000 slot, COUNT(*) n, AVG(ms) latency, \
         SUM(CASE WHEN output>0 AND ms>0 THEN output ELSE 0 END) tokens, \
         SUM(CASE WHEN output>0 AND ms>0 THEN ms ELSE 0 END) duration \
         FROM requests WHERE time>=?1 AND time<=?2 AND status BETWEEN 200 AND 299 GROUP BY slot",
        params![(end - 29) * 60_000, now],
    )?;
    let by_minute: std::collections::HashMap<i64, Value> = rows
        .into_iter()
        .map(|row| (int(row.get("slot")), row))
        .collect();
    let out: Vec<Value> = (0..30)
        .map(|idx| {
            let slot = end - 29 + idx;
            let sample = by_minute.get(&slot);
            let duration = sample.map(|s| num(s.get("duration"))).unwrap_or(0.0);
            json!({
                "time": slot * 60_000,
                "requests": sample.map(|s| int(s.get("n"))).unwrap_or(0),
                "latency": sample.map(|s| json!(num(s.get("latency")).round() as i64)),
                "speed": if duration != 0.0 {
                    json!((num(sample.unwrap().get("tokens")) * 10_000.0 / duration).round() / 10.0)
                } else {
                    Value::Null
                },
            })
        })
        .collect();
    Ok(Value::Array(out))
}

/// `providerHistory()`: availability only in minutes with observed
/// upstream outcomes, bucketed into 24 hourly slots.
pub fn provider_history(activity: &Activity, now: i64) -> Result<Value> {
    let end = now.div_euclid(60_000);
    let start = end - 1439;
    let rows = rows_json(
        &activity.conn,
        "SELECT provider,(minute-?1)/60 slot, COUNT(*) observed,SUM(up) healthy FROM (\
           SELECT provider,time/60000 minute,MAX(CASE WHEN status BETWEEN 200 AND 299 THEN 1 ELSE 0 END) up \
           FROM requests WHERE time>=?2 AND time<=?3 AND provider<>'' AND status<>499 \
             AND (status BETWEEN 200 AND 299 OR fault=1) GROUP BY provider,minute\
         ) GROUP BY provider,slot",
        params![start, start * 60_000, now],
    )?;
    let mut order: Vec<String> = Vec::new();
    let mut entries: std::collections::HashMap<String, Value> = std::collections::HashMap::new();
    for row in rows {
        let provider = text(row.get("provider"));
        if !entries.contains_key(&provider) {
            order.push(provider.clone());
            entries.insert(
                provider.clone(),
                json!({
                    "provider": provider, "observed": 0, "healthy": 0,
                    "hours": (0..24).map(|h| json!({
                        "time": (start + 60 * h) * 60_000, "observed": 0, "healthy": 0,
                    })).collect::<Vec<_>>(),
                }),
            );
        }
        let entry = entries.get_mut(&provider).unwrap();
        let slot = int(row.get("slot")) as usize;
        let observed = int(row.get("observed"));
        let healthy = int(row.get("healthy"));
        if slot < 24 {
            entry["hours"][slot]["observed"] = json!(observed);
            entry["hours"][slot]["healthy"] = json!(healthy);
        }
        entry["observed"] = json!(int(entry.get("observed")) + observed);
        entry["healthy"] = json!(int(entry.get("healthy")) + healthy);
    }
    Ok(Value::Array(
        order
            .into_iter()
            .filter_map(|provider| entries.remove(&provider))
            .collect(),
    ))
}

/// `failureText()`: unwrap {error:{message}} / {message} / {error},
/// collapse whitespace, cap at 160 chars (UTF-16 units in JS).
pub fn failure_text(raw: &str) -> String {
    let mut text = raw.trim().to_string();
    if let Ok(parsed) = serde_json::from_str::<Value>(&text) {
        let inner = parsed
            .pointer("/error/message")
            .or_else(|| parsed.get("message"))
            .or_else(|| parsed.get("error"));
        if let Some(s) = inner.and_then(Value::as_str) {
            text = s.to_string();
        }
    }
    let collapsed = text.split_whitespace().collect::<Vec<_>>().join(" ");
    collapsed.chars().take(160).collect()
}

fn top_failures(activity: &Activity, since: i64, until: i64) -> Result<Vec<Value>> {
    let rows = rows_json(
        &activity.conn,
        "SELECT status, error, model, time FROM requests WHERE time>?1 AND time<=?2 AND status>=400 AND status<>499 ORDER BY time DESC LIMIT 5000",
        params![since, until],
    )?;
    // Insertion-ordered map keyed by status:digit-masked message.
    let mut order: Vec<String> = Vec::new();
    let mut seen: std::collections::HashMap<String, Value> = std::collections::HashMap::new();
    for r in rows {
        let status = int(r.get("status"));
        let message = {
            let m = failure_text(&text(r.get("error")));
            if m.is_empty() {
                format!("HTTP {status}")
            } else {
                m
            }
        };
        let masked: String = message
            .chars()
            .map(|c| if c.is_ascii_digit() { '#' } else { c })
            .collect();
        // JS replaces each run of digits with one '#'.
        let mut key_masked = String::new();
        let mut in_digits = false;
        for c in masked.chars() {
            if c == '#' {
                if !in_digits {
                    key_masked.push('#');
                }
                in_digits = true;
            } else {
                key_masked.push(c);
                in_digits = false;
            }
        }
        let key = format!("{status}:{key_masked}");
        if let Some(had) = seen.get_mut(&key) {
            let count = int(had.get("count")) + 1;
            had["count"] = json!(count);
        } else {
            order.push(key.clone());
            seen.insert(
                key,
                json!({
                    "message": message, "status": status, "count": 1,
                    "lastAt": int(r.get("time")), "model": text(r.get("model")),
                }),
            );
        }
    }
    let mut values: Vec<Value> = order.iter().filter_map(|k| seen.get(k).cloned()).collect();
    // JS sort is stable: equal counts keep first-seen (newest) order.
    values.sort_by_key(|a| std::cmp::Reverse(int(a.get("count"))));
    values.truncate(5);
    Ok(values)
}

const HOUR_MS: i64 = 3_600_000;

struct HourRow {
    h: i64,
    n: i64,
    errors: i64,
    input: i64,
    output: i64,
    ms: i64,
}

/// `windowHours()`: complete-hour rollups + retained detail at the edges.
fn window_hours(activity: &Activity, since: i64, until: i64, live: bool) -> Result<Vec<HourRow>> {
    let first = (since + 1 + HOUR_MS - 1).div_euclid(HOUR_MS); // ceil((since+1)/hour)
    let mut end = (until + 1).div_euclid(HOUR_MS);
    if live && (until + 1) % HOUR_MS != 0 {
        let future = one_json(
            &activity.conn,
            "SELECT 1 n FROM requests WHERE time>?1 AND time<?2 LIMIT 1",
            params![until, (end + 1) * HOUR_MS],
        )?;
        if future.and_then(|r| r.get("n").cloned()).is_none() {
            end += 1;
        }
    }
    let rows = rows_json(
        &activity.conn,
        "SELECT hour h, requests n, errors, input, output, ms FROM usage_hourly WHERE hour>=?1 AND hour<?2 \
         UNION ALL SELECT time/3600000 h, COUNT(*), SUM(CASE WHEN status>=400 THEN 1 ELSE 0 END), COALESCE(SUM(input),0), COALESCE(SUM(output),0), COALESCE(SUM(ms),0) \
         FROM requests WHERE (time>?3 AND time<?4) OR (time>=?5 AND time<=?6) GROUP BY time/3600000 ORDER BY h",
        params![first, end, since, first * HOUR_MS, end * HOUR_MS, until],
    )?;
    Ok(rows
        .iter()
        .map(|r| HourRow {
            h: int(r.get("h")),
            n: int(r.get("n")),
            errors: int(r.get("errors")),
            input: int(r.get("input")),
            output: int(r.get("output")),
            ms: int(r.get("ms")),
        })
        .collect())
}

fn percentile(sorted: &[i64], p: f64) -> i64 {
    if sorted.is_empty() {
        0
    } else {
        sorted[((sorted.len() as f64 * p) as usize).min(sorted.len() - 1)]
    }
}

/// `metrics(now, rangeHours)`; range coerced to 1/6/24 as in the original.
pub fn metrics(
    activity: &Activity,
    settings: &Value,
    now: i64,
    range_hours: i64,
    uptime_seconds: i64,
) -> Result<Value> {
    let hours: i64 = match range_hours {
        1 => 1,
        6 => 6,
        _ => 24,
    };
    let window_ms = hours * HOUR_MS;
    let since = now - window_ms;
    let minute = now - 60_000;
    let bucket_ms: i64 = match hours {
        1 => 5 * 60_000,
        6 => 15 * 60_000,
        _ => HOUR_MS,
    };
    let hourly: Vec<HourRow> = if hours == 24 {
        window_hours(activity, since, now, true)?
            .into_iter()
            .map(|r| HourRow {
                h: r.h * HOUR_MS,
                ..r
            })
            .collect()
    } else {
        rows_json(
            &activity.conn,
            &format!(
                "SELECT (time/{bucket_ms})*{bucket_ms} h, COUNT(*) n, SUM(CASE WHEN status>=400 THEN 1 ELSE 0 END) errors, COALESCE(SUM(input),0) input, COALESCE(SUM(output),0) output, COALESCE(SUM(ms),0) ms FROM requests WHERE time>?1 AND time<=?2 GROUP BY time/{bucket_ms} ORDER BY h"
            ),
            params![since, now],
        )?
        .iter()
        .map(|r| HourRow {
            h: int(r.get("h")),
            n: int(r.get("n")),
            errors: int(r.get("errors")),
            input: int(r.get("input")),
            output: int(r.get("output")),
            ms: int(r.get("ms")),
        })
        .collect()
    };
    let sum = |f: fn(&HourRow) -> i64| hourly.iter().map(f).sum::<i64>();
    let n = sum(|r| r.n);
    let errors = sum(|r| r.errors);
    let latencies: Vec<i64> = rows_json(
        &activity.conn,
        "SELECT ms FROM requests WHERE time>?1 AND time<=?2 AND status<400 ORDER BY ms",
        params![since, now],
    )?
    .iter()
    .map(|r| int(r.get("ms")))
    .collect();
    let live = one_json(
        &activity.conn,
        "SELECT COUNT(*) n, COALESCE(SUM(input+output),0) tokens FROM requests WHERE time>?1 AND time<=?2",
        params![minute, now],
    )?
    .unwrap_or_else(|| json!({}));
    let speed = one_json(
        &activity.conn,
        "SELECT COALESCE(SUM(output),0) out, COALESCE(SUM(ms),0) ms FROM requests WHERE time>?1 AND time<=?2 AND status<400 AND output>0",
        params![since, now],
    )?
    .unwrap_or_else(|| json!({}));
    let grouped = |sql: &str| rows_json(&activity.conn, sql, params![since, now]);
    let by_model = grouped("SELECT model, COUNT(*) n, SUM(CASE WHEN status>=400 THEN 1 ELSE 0 END) errors, COALESCE(SUM(input+output),0) tokens, COALESCE(AVG(ms),0) avg FROM requests WHERE time>?1 AND time<=?2 GROUP BY model ORDER BY n DESC LIMIT 12")?;
    let by_route = grouped("SELECT CASE WHEN route='' THEN '-' ELSE route END route, COUNT(*) n, SUM(CASE WHEN status>=400 THEN 1 ELSE 0 END) errors, COALESCE(AVG(ms),0) avg FROM requests WHERE time>?1 AND time<=?2 GROUP BY route ORDER BY n DESC LIMIT 12")?;
    let by_status = grouped(
        "SELECT status, COUNT(*) n FROM requests WHERE time>?1 AND time<=?2 GROUP BY status ORDER BY n DESC LIMIT 8",
    )?;
    let by_provider = grouped("SELECT provider, COUNT(*) n, SUM(CASE WHEN status>=400 THEN 1 ELSE 0 END) errors, COALESCE(SUM(input+output),0) tokens, COALESCE(AVG(ms),0) avg FROM requests WHERE time>?1 AND time<=?2 GROUP BY provider ORDER BY n DESC LIMIT 60")?;
    let by_link = grouped("SELECT provider, route, COUNT(*) n FROM requests WHERE time>?1 AND time<=?2 AND route<>'' GROUP BY provider, route LIMIT 500")?;
    let by_key = grouped("SELECT keyId, COUNT(*) n, COALESCE(SUM(input+output),0) tokens FROM requests WHERE time>?1 AND time<=?2 GROUP BY keyId ORDER BY n DESC LIMIT 8")?;
    let by_account = grouped("SELECT accountId, COUNT(*) n, SUM(CASE WHEN status>=400 THEN 1 ELSE 0 END) errors, COALESCE(SUM(input+output),0) tokens, COALESCE(AVG(ms),0) avg FROM requests WHERE time>?1 AND time<=?2 AND accountId IS NOT NULL AND accountId<>'' GROUP BY accountId ORDER BY n DESC LIMIT 12")?;
    let before: i64 = if hours == 24 {
        window_hours(activity, since - window_ms, since, false)?
            .iter()
            .map(|r| r.n)
            .sum()
    } else {
        int(one_json(
            &activity.conn,
            "SELECT COUNT(*) n FROM requests WHERE time>?1 AND time<=?2",
            params![since - window_ms, since],
        )?
        .as_ref()
        .and_then(|r| r.get("n")))
    };
    let speed_ms = num(speed.get("ms"));
    Ok(json!({
        "rangeHours": hours,
        "uptimeSeconds": uptime_seconds,
        "requests": n,
        "successRate": if n > 0 { json!(round1((n - errors) as f64 / n as f64 * 100.0)) } else { Value::Null },
        "errors": errors,
        "inputTokens": sum(|r| r.input),
        "outputTokens": sum(|r| r.output),
        "avgMs": if n > 0 { (sum(|r| r.ms) as f64 / n as f64).round() as i64 } else { 0 },
        "p50": percentile(&latencies, 0.5),
        "p95": percentile(&latencies, 0.95),
        "p99": percentile(&latencies, 0.99),
        "rpm": int(live.get("n")),
        "tpm": int(live.get("tokens")),
        "tokensPerSecond": if speed_ms != 0.0 { round1(num(speed.get("out")) / (speed_ms / 1000.0)) } else { 0.0 },
        "hourly": hourly.iter().map(|r| json!({
            "hour": r.h, "requests": r.n, "errors": r.errors,
            "tokens": r.input + r.output,
            "avgMs": if r.n > 0 { (r.ms as f64 / r.n as f64).round() as i64 } else { 0 },
        })).collect::<Vec<_>>(),
        "byModel": by_model.iter().map(|r| json!({
            "model": r.get("model").cloned().unwrap_or(Value::Null),
            "requests": int(r.get("n")), "errors": int(r.get("errors")),
            "tokens": int(r.get("tokens")), "avgMs": num(r.get("avg")).round() as i64,
        })).collect::<Vec<_>>(),
        "byRoute": by_route.iter().map(|r| json!({
            "route": r.get("route").cloned().unwrap_or(Value::Null),
            "requests": int(r.get("n")), "errors": int(r.get("errors")),
            "avgMs": num(r.get("avg")).round() as i64,
        })).collect::<Vec<_>>(),
        "byStatus": by_status.iter().map(|r| json!({
            "status": int(r.get("status")), "requests": int(r.get("n")),
        })).collect::<Vec<_>>(),
        "byProvider": by_provider.iter().map(|r| json!({
            "provider": text(r.get("provider")), "requests": int(r.get("n")),
            "errors": int(r.get("errors")), "tokens": int(r.get("tokens")),
            "avgMs": num(r.get("avg")).round() as i64,
        })).collect::<Vec<_>>(),
        "byLink": by_link.iter().map(|r| json!({
            "provider": text(r.get("provider")), "route": text(r.get("route")),
            "requests": int(r.get("n")),
        })).collect::<Vec<_>>(),
        "byKey": by_key.iter().map(|r| json!({
            "name": key_name(settings, &text(r.get("keyId"))),
            "requests": int(r.get("n")), "tokens": int(r.get("tokens")),
        })).collect::<Vec<_>>(),
        "byAccount": by_account.iter().map(|r| json!({
            "accountId": text(r.get("accountId")),
            "name": account_name(settings, &text(r.get("accountId"))),
            "requests": int(r.get("n")), "errors": int(r.get("errors")),
            "tokens": int(r.get("tokens")), "avgMs": num(r.get("avg")).round() as i64,
        })).collect::<Vec<_>>(),
        "previousRequests": before,
        "failures": top_failures(activity, since, now)?,
        "keys": settings.get("keys").and_then(Value::as_array).map(|keys| {
            keys.iter().map(|k| json!({
                "id": k.get("id").cloned().unwrap_or(Value::Null),
                "name": k.get("name").cloned().unwrap_or(Value::Null),
                "requests": int(k.get("requests")), "tokens": int(k.get("used")),
                "budget": int(k.get("budget")), "lastUsed": int(k.get("lastUsed")),
            })).collect::<Vec<_>>()
        }).unwrap_or_default(),
    }))
}

/// `prometheus()` text exposition. Queue/readiness/model counts are
/// supplied by the gateway (they live outside activity.sqlite).
#[allow(clippy::too_many_arguments)]
pub fn prometheus(
    activity: &Activity,
    settings: &Value,
    now: i64,
    uptime_seconds: i64,
    queue_active: i64,
    queue_waiting: i64,
    ready: bool,
    models_ready: i64,
    routes_up: i64,
) -> Result<String> {
    let m = metrics(activity, settings, now, 24, uptime_seconds)?;
    let mut lines: Vec<String> = Vec::new();
    let mut add = |name: &str, help: &str, ty: &str, samples: &[(&str, f64)]| {
        lines.push(format!("# HELP {name} {help}"));
        lines.push(format!("# TYPE {name} {ty}"));
        for (labels, value) in samples {
            // JS prints integers without a decimal point.
            let v = if value.fract() == 0.0 {
                format!("{}", *value as i64)
            } else {
                format!("{value}")
            };
            lines.push(format!("{name}{labels} {v}"));
        }
    };
    let requests = num(m.get("requests"));
    let errors = num(m.get("errors"));
    add(
        "polygate_requests_24h",
        "Requests in the last 24 hours.",
        "gauge",
        &[
            ("{result=\"success\"}", requests - errors),
            ("{result=\"error\"}", errors),
        ],
    );
    add(
        "polygate_tokens_24h",
        "Tokens in the last 24 hours.",
        "gauge",
        &[
            ("{type=\"input\"}", num(m.get("inputTokens"))),
            ("{type=\"output\"}", num(m.get("outputTokens"))),
        ],
    );
    add(
        "polygate_latency_ms",
        "Successful request latency over 24 hours.",
        "gauge",
        &[
            ("{quantile=\"0.5\"}", num(m.get("p50"))),
            ("{quantile=\"0.95\"}", num(m.get("p95"))),
            ("{quantile=\"0.99\"}", num(m.get("p99"))),
        ],
    );
    add(
        "polygate_requests_per_minute",
        "Requests in the last minute.",
        "gauge",
        &[("", num(m.get("rpm")))],
    );
    add(
        "polygate_queue",
        "Admission queue state.",
        "gauge",
        &[
            ("{state=\"active\"}", queue_active as f64),
            ("{state=\"waiting\"}", queue_waiting as f64),
        ],
    );
    add(
        "polygate_ready",
        "1 when the gateway can serve requests.",
        "gauge",
        &[("", if ready { 1.0 } else { 0.0 })],
    );
    add(
        "polygate_models_ready",
        "Models that are not unavailable.",
        "gauge",
        &[("", models_ready as f64)],
    );
    add(
        "polygate_routes_up",
        "Enabled routes that are not cooling down.",
        "gauge",
        &[("", routes_up as f64)],
    );
    add(
        "polygate_uptime_seconds",
        "Process uptime.",
        "counter",
        &[("", uptime_seconds as f64)],
    );
    Ok(lines.join("\n") + "\n")
}

/// `usage(rawDays)` over the 400-day daily rollups.
pub fn usage(activity: &Activity, settings: &Value, now: i64, raw_days: i64) -> Result<Value> {
    let days: i64 = if [7, 30, 90, 365].contains(&raw_days) {
        raw_days
    } else {
        30
    };
    let today = now.div_euclid(86_400_000);
    let first = today - days + 1;
    let base = rows_json(
        &activity.conn,
        "SELECT day, COALESCE(SUM(requests),0) n, COALESCE(SUM(errors),0) errors, COALESCE(SUM(input),0) input, COALESCE(SUM(output),0) output, COALESCE(SUM(ms),0) ms FROM usage_daily WHERE day>=?1 GROUP BY day",
        params![first],
    )?;
    let daily: Vec<Value> = (0..days)
        .map(|i| {
            let r = base.iter().find(|x| int(x.get("day")) == first + i);
            json!({
                "day": (first + i) * 86_400_000,
                "requests": r.map(|x| int(x.get("n"))).unwrap_or(0),
                "errors": r.map(|x| int(x.get("errors"))).unwrap_or(0),
                "input": r.map(|x| int(x.get("input"))).unwrap_or(0),
                "output": r.map(|x| int(x.get("output"))).unwrap_or(0),
            })
        })
        .collect();
    let group = |column: &str, table: &str, label: &dyn Fn(&str) -> String| -> Result<Vec<Value>> {
        let top = rows_json(
            &activity.conn,
            &format!(
                "SELECT {column} name, SUM(requests) n, SUM(errors) errors, SUM(input+output) tokens, SUM(ms) ms FROM {table} WHERE day>=?1 GROUP BY {column} ORDER BY n DESC LIMIT 10"
            ),
            params![first],
        )?;
        let mut out = Vec::new();
        for t in top {
            let name = text(t.get("name"));
            let per = rows_json(
                &activity.conn,
                &format!(
                    "SELECT day, SUM(requests) n FROM {table} WHERE day>=?1 AND {column}=?2 GROUP BY day"
                ),
                params![first, name],
            )?;
            let n = int(t.get("n"));
            out.push(json!({
                "name": label(&name),
                "requests": n,
                "errors": int(t.get("errors")),
                "tokens": int(t.get("tokens")),
                "avgMs": if n > 0 { (num(t.get("ms")) / n as f64).round() as i64 } else { 0 },
                "daily": (0..days).map(|i| {
                    per.iter()
                        .find(|x| int(x.get("day")) == first + i)
                        .map(|x| int(x.get("n")))
                        .unwrap_or(0)
                }).collect::<Vec<_>>(),
            }));
        }
        Ok(out)
    };
    let dash = |name: &str| {
        if name.is_empty() {
            "-".to_string()
        } else {
            name.to_string()
        }
    };
    let requests: i64 = daily.iter().map(|d| int(d.get("requests"))).sum();
    // JS reduce keeps the FIRST busiest day on ties.
    let busiest = daily.iter().fold(
        daily.first().cloned().unwrap_or_else(|| json!({})),
        |b, d| {
            if int(d.get("requests")) > int(b.get("requests")) {
                d.clone()
            } else {
                b
            }
        },
    );
    Ok(json!({
        "days": days,
        "daily": daily,
        "models": group("model", "usage_daily", &dash)?,
        "routes": group("route", "usage_daily", &dash)?,
        "keys": group("key", "usage_keys_daily", &|name| key_name(settings, name))?,
        "accounts": group("account", "usage_accounts_daily", &|name| account_name(settings, name))?,
        "totals": {
            "requests": requests,
            "errors": daily.iter().map(|d| int(d.get("errors"))).sum::<i64>(),
            "input": daily.iter().map(|d| int(d.get("input"))).sum::<i64>(),
            "output": daily.iter().map(|d| int(d.get("output"))).sum::<i64>(),
            "activeDays": daily.iter().filter(|d| int(d.get("requests")) > 0).count(),
            "busiestDay": if int(busiest.get("requests")) > 0 { int(busiest.get("day")) } else { 0 },
            "busiestRequests": int(busiest.get("requests")),
        },
    }))
}

/// `relayReport(days)`.
pub fn relay_report(activity: &Activity, settings: &Value, now: i64, days: i64) -> Result<Value> {
    let first = now.div_euclid(86_400_000) - days + 1;
    let counts = rows_json(
        &activity.conn,
        "SELECT route, outcome, SUM(n) n FROM route_outcomes WHERE day>=?1 GROUP BY route, outcome",
        params![first],
    )?;
    let seen = rows_json(
        &activity.conn,
        "SELECT route, COUNT(DISTINCT day) d FROM route_outcomes WHERE day>=?1 GROUP BY route",
        params![first],
    )?;
    let relays: Vec<Value> = settings
        .get("routes")
        .and_then(Value::as_array)
        .map(|routes| {
            routes
                .iter()
                .filter(|r| r.get("kind").and_then(Value::as_str) == Some("relay"))
                .map(|r| {
                    let id = text(r.get("id"));
                    let n = |outcome: &str| {
                        counts
                            .iter()
                            .find(|c| {
                                text(c.get("route")) == id
                                    && text(c.get("outcome")) == outcome
                            })
                            .map(|c| int(c.get("n")))
                            .unwrap_or(0)
                    };
                    let (ok, refused, used_up, redirected, failed) = (
                        n("ok"),
                        n("refused"),
                        n("used_up"),
                        n("redirected"),
                        n("failed"),
                    );
                    let bad = refused + redirected + failed;
                    let total = ok + used_up + bad;
                    let active_days = seen
                        .iter()
                        .find(|s| text(s.get("route")) == id)
                        .map(|s| int(s.get("d")))
                        .unwrap_or(0);
                    let name = text(r.get("name"));
                    let region = r
                        .pointer("/deployed/region")
                        .and_then(Value::as_str)
                        .map(str::to_string)
                        .filter(|s| !s.is_empty())
                        .unwrap_or_else(|| relay_region_from_name(&name));
                    let (tone, advice): (&str, String) = if total == 0 {
                        ("neutral", "Nothing has gone through it in this period.".into())
                    } else if ok == 0 && bad >= 5 && active_days >= 2 {
                        (
                            "bad",
                            format!("It has never worked in this period ({bad} refused, redirected or failed over {active_days} days). Another region may be accepted."),
                        )
                    } else if ok == 0 && bad >= 3 {
                        (
                            "warn",
                            "Nothing has worked through it yet. Give it a little longer, or try another region.".into(),
                        )
                    } else if ok == 0 && used_up > 0 && bad == 0 {
                        (
                            "neutral",
                            "OpenCode returned limit/access errors with a retry time. This does not prove the relay failed or guarantee a daily reset.".into(),
                        )
                    } else if bad > ok {
                        ("warn", "It fails more often than it works.".into())
                    } else {
                        ("good", "Working.".into())
                    };
                    json!({
                        "id": id, "name": name, "region": region,
                        "platform": r.pointer("/deployed/platform").and_then(Value::as_str).unwrap_or(""),
                        "enabled": r.get("enabled").cloned().unwrap_or(Value::Null),
                        "ok": ok, "refused": refused, "usedUp": used_up,
                        "redirected": redirected, "failed": failed,
                        "activeDays": active_days, "tone": tone, "advice": advice,
                    })
                })
                .collect()
        })
        .unwrap_or_default();
    Ok(json!({ "days": days, "relays": relays }))
}

/// /^\w+ relay ([a-z]{3}\d) / on the route name.
fn relay_region_from_name(name: &str) -> String {
    let mut parts = name.splitn(3, ' ');
    let (Some(_word), Some(relay), Some(rest)) = (parts.next(), parts.next(), parts.next()) else {
        return String::new();
    };
    if relay != "relay" {
        return String::new();
    }
    let code: String = rest.chars().take(4).collect();
    let bytes = code.as_bytes();
    if bytes.len() == 4
        && bytes[..3].iter().all(|b| b.is_ascii_lowercase())
        && bytes[3].is_ascii_digit()
        && rest.chars().nth(4) == Some(' ')
    {
        code
    } else {
        String::new()
    }
}
