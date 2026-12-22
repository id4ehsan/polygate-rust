use backend_rs::activity::{Activity, LogRow};
use std::path::PathBuf;

fn fixtures() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("fixtures")
}
fn temp_copy(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "backend-rs-{tag}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("activity.sqlite");
    std::fs::copy(fixtures().join("activity.sqlite"), &path).unwrap();
    path
}

fn t0() -> i64 {
    let manifest: serde_json::Value =
        serde_json::from_slice(&std::fs::read(fixtures().join("manifest.json")).unwrap()).unwrap();
    manifest["activity"]["t0"].as_i64().unwrap()
}

#[test]
fn opens_bun_created_db_fixture() {
    let path = temp_copy("activity-open");
    let (activity, journal) = Activity::open(&path, t0() + 7_200_000).unwrap();
    assert_eq!(journal, "wal");
    let conn = &activity.conn;
    let user_version: i64 = conn
        .query_row("PRAGMA user_version", [], |r| r.get(0))
        .unwrap();
    assert_eq!(user_version, 1);
    let mut stmt = conn
        .prepare("SELECT name FROM sqlite_master WHERE type IN ('table','index') ORDER BY name")
        .unwrap();
    let names: Vec<String> = stmt
        .query_map([], |r| r.get(0))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    for expected in [
        "models",
        "requests",
        "requests_time",
        "requests_session",
        "requests_account",
        "usage_daily",
        "usage_keys_daily",
        "usage_accounts_daily",
        "usage_hourly",
        "route_outcomes",
    ] {
        assert!(
            names.iter().any(|n| n == expected),
            "missing {expected}: {names:?}"
        );
    }
    let (status, fault, session): (i64, i64, Option<String>) = conn
        .query_row(
            "SELECT status, fault, session FROM requests WHERE id='fixture-req-2'",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .unwrap();
    assert_eq!((status, fault), (502, 1));
    assert_eq!(session, None);
    let models = activity.load_models().unwrap();
    assert_eq!(models.len(), 1);
    assert!(models[0].contains("fixture-model"));
    // Rollups written by Bun record().
    let (reqs, errors, input, output): (i64, i64, i64, i64) = conn
        .query_row(
            "SELECT requests, errors, input, output FROM usage_daily WHERE model='fixture-model'",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .unwrap();
    assert_eq!((reqs, errors, input, output), (2, 1, 10, 20));
    std::fs::remove_dir_all(path.parent().unwrap()).ok();
}

#[test]
fn write_read_round_trip_on_fixture_db() {
    let path = temp_copy("activity-write");
    let (mut activity, _) = Activity::open(&path, t0() + 7_200_000).unwrap();
    activity
        .record(
            &LogRow {
                id: "rust-req-1".into(),
                time: t0() + 7_200_000,
                model: "fixture-model".into(),
                provider: "kilo".into(),
                protocol: "chat".into(),
                route: "direct".into(),
                status: 200,
                ms: 50,
                input: 3,
                output: 4,
                key_id: "fixture-key".into(),
                session: Some("fixture-session".into()),
                account_id: Some("fixture-account".into()),
                ..Default::default()
            },
            t0() + 7_200_000,
        )
        .unwrap();
    activity.tally_route("direct", "ok", t0() + 7_200_000);
    drop(activity);
    // Reopen: rows + rollups persisted, schema init is idempotent.
    let (activity, journal) = Activity::open(&path, t0() + 7_200_000).unwrap();
    assert_eq!(journal, "wal");
    let count: i64 = activity
        .conn
        .query_row("SELECT COUNT(*) FROM requests", [], |r| r.get(0))
        .unwrap();
    assert_eq!(count, 3);
    let (reqs, input): (i64, i64) = activity
        .conn
        .query_row(
            "SELECT requests, input FROM usage_daily WHERE model='fixture-model'",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!((reqs, input), (3, 13));
    let outcomes: i64 = activity
        .conn
        .query_row(
            "SELECT n FROM route_outcomes WHERE route='direct' AND outcome='ok'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(outcomes, 2, "one Bun tally + one Rust tally");
    std::fs::remove_dir_all(path.parent().unwrap()).ok();
}

#[test]
fn read_only_snapshot_opens_wal_fixture_without_modifying() {
    let path = temp_copy("activity-ro");
    let before = std::fs::read(&path).unwrap();
    let activity = Activity::open_read_only_snapshot(&path, t0() + 7_200_000).unwrap();
    let count: i64 = activity
        .conn
        .query_row("SELECT COUNT(*) FROM requests", [], |r| r.get(0))
        .unwrap();
    assert_eq!(count, 2);
    drop(activity);
    assert_eq!(std::fs::read(&path).unwrap(), before, "file untouched");
    // Missing file in read-only mode = empty in-memory DB.
    let missing = path.parent().unwrap().join("nope.sqlite");
    let activity = Activity::open_read_only_snapshot(&missing, t0()).unwrap();
    let count: i64 = activity
        .conn
        .query_row("SELECT COUNT(*) FROM requests", [], |r| r.get(0))
        .unwrap();
    assert_eq!(count, 0);
    std::fs::remove_dir_all(path.parent().unwrap()).ok();
}

#[test]
fn fresh_db_gets_full_schema_and_user_version() {
    let dir = std::env::temp_dir().join(format!(
        "backend-rs-activity-fresh-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("activity.sqlite");
    let (activity, journal) = Activity::open(&path, t0()).unwrap();
    assert_eq!(journal, "wal");
    let user_version: i64 = activity
        .conn
        .query_row("PRAGMA user_version", [], |r| r.get(0))
        .unwrap();
    assert_eq!(user_version, 1);
    drop(activity);
    assert!(dir.join("activity.sqlite-wal").exists() || path.exists());
    std::fs::remove_dir_all(&dir).ok();
}
