use backend_rs::vault::*;
use serde_json::{json, Value};
use std::path::PathBuf;

fn fixtures() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("fixtures")
}
fn manifest() -> Value {
    serde_json::from_slice(&std::fs::read(fixtures().join("manifest.json")).unwrap()).unwrap()
}
fn master() -> MasterKey {
    std::fs::read(fixtures().join("vault.key"))
        .unwrap()
        .try_into()
        .unwrap()
}

#[test]
fn rust_opens_bun_vault_fixture() {
    let raw = std::fs::read(fixtures().join("settings.vault")).unwrap();
    // Layout: IV(12) || tag(16) || ct, no header.
    assert!(raw.len() > 28);
    let settings = decrypt_vault(&master(), &raw).unwrap();
    let m = manifest();
    assert_eq!(settings["timeoutMs"], m["expectedSettings"]["timeoutMs"]);
    assert_eq!(
        settings["fixtureMarker"],
        m["expectedSettings"]["fixtureMarker"]
    );
    let provider_ids: Vec<&str> = settings["providers"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| p["id"].as_str().unwrap())
        .collect();
    assert_eq!(
        provider_ids,
        vec!["opencode", "kilo", "zai", "deepai", "nexamodel"]
    );
    assert_eq!(settings["admin"]["password"]["salt"], m["adminSalt"]);
    assert_eq!(settings["admin"]["password"]["hash"], m["adminHash"]);
}

#[test]
fn reencrypt_round_trips_and_preserves_unknown_fields() {
    let raw = std::fs::read(fixtures().join("settings.vault")).unwrap();
    let settings = decrypt_vault(&master(), &raw).unwrap();
    let again = encrypt_vault(&master(), &settings);
    assert_ne!(again, raw, "fresh IV per write");
    let back = decrypt_vault(&master(), &again).unwrap();
    assert_eq!(back, settings, "unknown fields + key order preserved");
}

#[test]
fn wrong_key_and_truncation_are_unreadable() {
    let raw = std::fs::read(fixtures().join("settings.vault")).unwrap();
    let mut wrong = master();
    wrong[0] ^= 1;
    assert!(matches!(
        decrypt_vault(&wrong, &raw),
        Err(VaultError::Unreadable(_))
    ));
    assert!(matches!(
        decrypt_vault(&master(), &raw[..20]),
        Err(VaultError::Unreadable(_))
    ));
    let mut tampered = raw.clone();
    tampered[40] ^= 1;
    assert!(decrypt_vault(&master(), &tampered).is_err());
}

#[test]
fn admin_hash_matches_bun_non_ascii() {
    let m = manifest();
    let password = m["adminPassword"].as_str().unwrap();
    let salt = m["adminSalt"].as_str().unwrap();
    assert_eq!(salt.len(), 32, "salt is a 32-char hex string");
    assert_eq!(
        hash_admin_password(password, salt),
        m["adminHash"].as_str().unwrap(),
        "scrypt(password UTF-8, salt hex-string bytes, N=16384)"
    );
    let stored = json!({ "salt": salt, "hash": m["adminHash"] });
    assert!(admin_password_matches(password, &stored));
    assert!(!admin_password_matches("wrong-password", &stored));
    // T5 guard: hex-decoded salt bytes must NOT produce the stored hash.
    let decoded = from_hex(salt).unwrap();
    assert_ne!(decoded.as_slice(), salt.as_bytes());
}

#[test]
fn session_key_and_cookie_match_bun() {
    let m = manifest();
    assert_eq!(
        to_hex(&derive_key(&master(), "polygate-session")),
        m["sessionKeyHex"].as_str().unwrap()
    );
    let epoch = m["adminEpoch"].as_i64().unwrap();
    let cookie = create_session(&master(), epoch, 1_000_000, 7);
    assert!(session_valid(&master(), &cookie, epoch, 1_000_001));
    assert!(!session_valid(&master(), &cookie, epoch + 1, 1_000_001));
    assert!(!session_valid(
        &master(),
        &cookie,
        epoch,
        1_000_000 + 8 * 86_400_000
    ));
}

#[test]
fn rust_opens_bun_backups_ascii_and_unicode() {
    let m = manifest();
    for (file, pass_key) in [
        ("backup-ascii.pgbackup", "backupAsciiPassphrase"),
        ("backup-unicode.pgbackup", "backupUnicodePassphrase"),
    ] {
        let raw = std::fs::read_to_string(fixtures().join(file)).unwrap();
        let parsed: Value = serde_json::from_str(&raw).unwrap();
        assert_eq!(parsed["format"], "polygate-backup");
        assert_eq!(parsed["version"], 1);
        assert_eq!(parsed["kdf"]["N"], 32768);
        let opened = open_backup(&raw, m[pass_key].as_str().unwrap()).unwrap();
        assert_eq!(opened["fixtureMarker"], "backend-rs-fixture-✓");
        assert!(opened.get("admin").is_none(), "admin never in a backup");
        assert!(open_backup(&raw, "wrong-passphrase").is_err());
    }
}

#[test]
fn rust_backup_round_trips_and_validates() {
    let settings = json!({
        "enabled": true, "admin": { "password": { "salt": "x", "hash": "y" } },
        "providers": [], "routes": [], "keys": [{ "id": "k", "value": "v" }],
        "fixtureMarker": "backend-rs-fixture-✓"
    });
    let file = create_backup(
        &settings,
        "pässwörd-🔑-backup",
        "2026-12-12T00:00:00.000Z",
        "0.7.2",
    )
    .unwrap();
    let opened = open_backup(&file, "pässwörd-🔑-backup").unwrap();
    assert_eq!(opened["fixtureMarker"], "backend-rs-fixture-✓");
    assert!(opened.get("admin").is_none());
    // Short passphrase, bad format, hostile KDF cost.
    assert!(matches!(
        create_backup(&settings, "short", "t", "0.7.2"),
        Err(VaultError::ShortPassphrase)
    ));
    assert!(open_backup("not json", "long-enough").is_err());
    let mut hostile: Value = serde_json::from_str(&file).unwrap();
    hostile["kdf"]["N"] = json!(1 << 24);
    assert!(open_backup(&hostile.to_string(), "pässwörd-🔑-backup").is_err());
}

fn temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "backend-rs-{tag}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn vault_dir_lifecycle_and_unreadable_rename() {
    let dir = temp_dir("vault");
    let vault = Vault::open(dir.clone(), false).unwrap();
    assert_eq!(std::fs::read(dir.join("vault.key")).unwrap().len(), 32);
    assert!(vault.load_settings().unwrap().is_none());
    let settings = json!({ "enabled": true, "fixtureMarker": "x" });
    vault.write_settings(&settings).unwrap();
    // Reopen with the same key file.
    let vault2 = Vault::open(dir.clone(), false).unwrap();
    assert_eq!(vault2.master, vault.master);
    assert_eq!(vault2.load_settings().unwrap().unwrap(), settings);
    // Corrupt the vault: read-write renames it aside and loads defaults.
    std::fs::write(
        dir.join("settings.vault"),
        b"garbage-garbage-garbage-garbage!",
    )
    .unwrap();
    assert!(vault2.load_settings().unwrap().is_none());
    let kept: Vec<_> = std::fs::read_dir(&dir)
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| e.file_name().to_string_lossy().contains("unreadable-"))
        .collect();
    assert_eq!(kept.len(), 1);
    // Read-only: corrupt vault throws, nothing is renamed or created.
    std::fs::write(
        dir.join("settings.vault"),
        b"garbage-garbage-garbage-garbage!",
    )
    .unwrap();
    let ro = Vault::open(dir.clone(), true).unwrap();
    assert!(ro.load_settings().is_err());
    assert!(dir.join("settings.vault").exists());
    assert!(ro.write_settings(&settings).is_err());
    std::fs::remove_dir_all(&dir).ok();
}
