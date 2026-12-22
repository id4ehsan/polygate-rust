//! Settings in the original app location (Bob 2026-12-21).

use backend_rs::vault::{migrate_legacy_state_to, state_dir_from_env};
use std::collections::HashMap;
use std::path::PathBuf;

fn env(pairs: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> {
    let map: HashMap<String, String> = pairs
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();
    move |k| map.get(k).cloned()
}

#[test]
fn original_app_location_and_env_overrides() {
    // Env overrides always win.
    assert_eq!(
        state_dir_from_env(env(&[("POLYGATE_STATE", "/tmp/x")])),
        PathBuf::from("/tmp/x")
    );
    assert_eq!(
        state_dir_from_env(env(&[("POLYGATE_USER_DATA", "/tmp/ud")])),
        PathBuf::from("/tmp/ud/state")
    );
    #[cfg(windows)]
    assert_eq!(
        state_dir_from_env(env(&[
            ("APPDATA", r"C:\Users\Bob\AppData\Roaming"),
            ("LOCALAPPDATA", r"C:\Users\Bob\AppData\Local"),
        ])),
        PathBuf::from(r"C:\Users\Bob\AppData\Roaming\Polygate\state")
    );
    #[cfg(all(not(windows), not(target_os = "macos")))]
    assert_eq!(
        state_dir_from_env(env(&[("HOME", "/home/bob")])),
        PathBuf::from("/home/bob/.config/Polygate/state")
    );
}

#[test]
fn migration_newest_wins_copy_if_absent() {
    let base =
        std::env::temp_dir().join(format!("polygate-settings-location-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    let old = base.join("local/state");
    let newer = base.join("dev/state");
    let target = base.join("appdata/Polygate/state");
    for (dir, body) in [(&old, "old"), (&newer, "new")] {
        std::fs::create_dir_all(dir).unwrap();
        std::fs::write(dir.join("settings.vault"), body).unwrap();
        std::fs::write(dir.join("vault.key"), body).unwrap();
    }
    // Make `newer` unambiguously newest.
    std::thread::sleep(std::time::Duration::from_millis(20));
    std::fs::write(newer.join("settings.vault"), "new").unwrap();
    let copied = migrate_legacy_state_to(&target, &[old.clone(), newer.clone()]).unwrap();
    assert_eq!(copied, 2);
    assert_eq!(
        std::fs::read_to_string(target.join("settings.vault")).unwrap(),
        "new"
    );
    // Legacy intact, second run no-op (target wins).
    assert!(old.join("settings.vault").exists());
    assert_eq!(migrate_legacy_state_to(&target, &[old, newer]).unwrap(), 0);
    let _ = std::fs::remove_dir_all(&base);
}
