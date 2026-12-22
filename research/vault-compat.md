# Vault compatibility — Polygate Rust+Tauri port

Scope: ADR-005 (accepted 2026-12-12, `rust/DECISIONS.md`): the Rust app must open the
existing `settings.vault`, `activity.sqlite` and `.pgbackup` files byte-for-byte, and
fresh installs must write files the original (Bun/Node) build can also open. No migration,
no new vault format.

Sources checked 2026-12-12. Original code is the reference copy at
`~/workspace/polygate-port/original/` (v0.7.2). Crate claims cite the crate's own docs
(docs.rs / Node.js docs / sqlite.org) — see §6. Anything not verified from a primary
source is marked **UNVERIFIED** in §5.

## 1. Exact formats extracted from the original

### 1.1 State directory and file modes

`backend/state.ts:10-15` — `stateDir` is `$POLYGATE_STATE`, else Windows
`%LOCALAPPDATA%\Polygate\state`, else `$XDG_STATE_HOME/polygate` or
`~/.local/state/polygate`. Directory created mode `0o700`; files mode `0o600`.
`POLYGATE_READ_ONLY_STATE=1` opens without creating or writing anything.

### 1.2 `vault.key` — the master key

`backend/state.ts:13-15` — a raw 32-byte file, `randomBytes(32)`, written once with
flag `'wx'` (fail if it exists). It is **not** a passphrase and is never derived: it
is used directly as the AES-256 key. If the file is missing in read-write mode a new
random key is created (which orphans any existing `settings.vault`); in read-only mode
a missing key means an ephemeral random key is used in memory only.

### 1.3 `settings.vault` — AES-256-GCM, no AAD, no header

`backend/state.ts:99-110` (write) and `state.ts:78-83` (read):

| Field | Bytes | Value |
|---|---|---|
| IV / nonce | 0–11 (12 bytes) | `randomBytes(12)`, fresh per write |
| Auth tag | 12–27 (16 bytes) | `cipher.getAuthTag()` |
| Ciphertext | 28–end | `cipher.update(JSON.stringify(settings)) + cipher.final()` |

- Cipher: `createCipheriv('aes-256-gcm', master, iv)` / `createDecipheriv`, key = the
  raw 32 bytes of `vault.key`, no AAD (`setAAD` is never called), default tag length
  16 bytes. Node's `createCipheriv` documents GCM tag length default 16 and a 32-byte
  key for AES-256 — Node.js crypto docs, `crypto.createCipheriv`
  (https://nodejs.org/api/crypto.html).
- Plaintext is the UTF-8 JSON of the whole `Settings` object (key order = JS
  insertion order; see trap T7). GCM adds no padding, so ciphertext length == plaintext
  length.
- Write path is atomic: temp file `<file>.<pid>.<4 random hex>.tmp`, `fsync`, rename
  over the old file (`writeFileAtomic`, `state.ts:17-31`); a short write throws instead
  of producing a truncated vault.
- Read failure (wrong key, truncated/corrupt file): in read-write mode the unreadable
  file is renamed to `settings.vault.unreadable-<Date.now()>` and defaults are loaded
  (`state.ts:84-97`); in read-only mode it throws and changes nothing. The Rust port
  must reproduce this behaviour, including **not** saving defaults over a vault it
  could not open.

### 1.4 Derived keys — HMAC-SHA256, not a KDF

`backend/state.ts:32`: `deriveKey = (label) => createHmac('sha256', master).update(label).digest()`.
Used in `backend/auth.ts:116-117`: session key = `deriveKey('polygate-session')`,
session cookie signature = `HMAC-SHA256(sessionKey, body)` hex. The label is the
literal ASCII string `'polygate-session'`; the HMAC key is the raw 32-byte master key.
Any other `deriveKey` call sites must be found by grep before porting (only this one
was found in `backend/`).

### 1.5 Dashboard admin password hash — scrypt with Node defaults

`backend/auth.ts:79`: `hashPassword = (password, salt = randomBytes(16).toString('hex')) =>
({ salt, hash: scryptSync(password, salt, 32).toString('hex') })`. Note the traps:

- `scryptSync` is called with **no options**, so Node defaults apply: `N = 16384`
  (`cost`), `r = 8`, `p = 1`, `maxmem = 32 MiB` — Node.js crypto docs,
  `crypto.scryptSync(password, salt, keylen[, options])`
  (https://nodejs.org/api/crypto.html#cryptoscryptsyncpassword-salt-keylen-options,
  Node v26.15.0 docs, checked 2026-12-12).
- The salt is passed as a **hex string** (32 ASCII chars), not as raw bytes, and the
  password as a JS string. The Rust port must feed scrypt exactly the same byte
  sequences (see trap T5). This hash lives *inside* the vault JSON, so it is only
  reachable after the vault is decrypted — but verification of a login must reproduce
  it exactly.
- `equal()` (`state.ts:112`) compares with `timingSafeEqual` after a length check.

### 1.6 Backup files (`.pgbackup`) — scrypt + AES-256-GCM in JSON

`backend/backup.ts:11-24` (write) and `backup.ts:27-50` (read). File is a JSON object:

```json
{
  "format": "polygate-backup", "version": 1,
  "created": "<ISO-8601>", "app": "<polygate version, e.g. 0.7.2>",
  "kdf": { "name": "scrypt", "N": 32768, "r": 8, "p": 1, "salt": "<base64, 16 bytes>" },
  "iv": "<base64, 12 bytes>", "tag": "<base64, 16 bytes>", "data": "<base64, ciphertext>"
}
```

- KDF: `scryptSync(passphrase, salt, 32, { N: 1<<15, r: 8, p: 1, maxmem: 128*1024*1024 })`
  (`backup.ts:13-14`). Memory needed is ~`128*N*r` = 32 MiB for N=32768, r=8 — hence
  the 128 MiB `maxmem` (Node's default 32 MiB would reject it; Node docs state it is
  an error when approximately `128*N*r > maxmem`).
- Cipher: same AES-256-GCM, key = the 32-byte scrypt output, fresh 12-byte IV, no AAD,
  tag stored separately as base64 (unlike the vault, where the tag is inline).
- Plaintext: `JSON.stringify(content)` where `content` is `settings` **minus `admin`**
  (dashboard password is never in a backup; `backup.ts:20`). Filename:
  `polygate-backup-<YYYY-MM-DD>.pgbackup`.
- Reader validation (`backup.ts:36-40`): `format` must be `polygate-backup`, `version`
  must be `1`; **N may be 16384, 32768 or 65536** (writer only ever emits 32768),
  `r` must be 8, `p` must be 1 — anything else is rejected before any KDF work
  ("The file chooses the cost of the key derivation: refuse values that would tie the
  server up"). Passphrase must be ≥ 8 characters (`checkPassphrase`, `backup.ts:15`).
  Wrong passphrase and damaged file both surface as the same error.
- Restore (`backup.ts:77-93`): the current vault is first copied to
  `settings.vault.before-restore-<Date.now()>`; the candidate is written via
  `writeVault` (re-encrypted under this machine's `vault.key`) before it replaces the
  running settings; `admin` and `https` are kept from the running settings.

### 1.7 `activity.sqlite` — bun:sqlite, WAL, `user_version = 1`

`backend/state.ts:111-183`. Opened with `new Database(path, { create: true })`,
then `PRAGMA journal_mode=WAL`. Full schema as executed at startup (order matters
only for the migration logic):

```sql
CREATE TABLE IF NOT EXISTS models (id TEXT PRIMARY KEY, data TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS requests (
  id TEXT PRIMARY KEY, time INTEGER, model TEXT, provider TEXT, protocol TEXT,
  route TEXT, status INTEGER, ms INTEGER, input INTEGER, output INTEGER,
  error TEXT, keyId TEXT);
CREATE INDEX IF NOT EXISTS requests_time ON requests(time);
-- added later by ALTER TABLE if missing (checked via PRAGMA table_info):
--   fault   INTEGER NOT NULL DEFAULT 0   (then backfilled: fault=1 WHERE status>=500 OR status=429)
--   detail  TEXT
--   session TEXT
--   accountId TEXT
CREATE INDEX IF NOT EXISTS requests_session ON requests(session) WHERE session IS NOT NULL;
CREATE INDEX IF NOT EXISTS requests_account ON requests(accountId) WHERE accountId IS NOT NULL;
CREATE TABLE IF NOT EXISTS usage_daily (
  day INTEGER NOT NULL, model TEXT NOT NULL, route TEXT NOT NULL,
  requests INTEGER NOT NULL DEFAULT 0, errors INTEGER NOT NULL DEFAULT 0,
  input INTEGER NOT NULL DEFAULT 0, output INTEGER NOT NULL DEFAULT 0,
  ms INTEGER NOT NULL DEFAULT 0, PRIMARY KEY (day, model, route));
CREATE TABLE IF NOT EXISTS usage_keys_daily (
  day INTEGER NOT NULL, key TEXT NOT NULL, requests INTEGER NOT NULL DEFAULT 0,
  errors INTEGER NOT NULL DEFAULT 0, input INTEGER NOT NULL DEFAULT 0,
  output INTEGER NOT NULL DEFAULT 0, ms INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (day, key));
CREATE TABLE IF NOT EXISTS usage_accounts_daily (
  day INTEGER NOT NULL, account TEXT NOT NULL, requests INTEGER NOT NULL DEFAULT 0,
  errors INTEGER NOT NULL DEFAULT 0, input INTEGER NOT NULL DEFAULT 0,
  output INTEGER NOT NULL DEFAULT 0, ms INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (day, account));
-- usage_hourly is created ONLY inside migrateHourly(), gated on PRAGMA user_version:
CREATE TABLE IF NOT EXISTS usage_hourly (
  hour INTEGER PRIMARY KEY, requests INTEGER NOT NULL DEFAULT 0,
  errors INTEGER NOT NULL DEFAULT 0, input INTEGER NOT NULL DEFAULT 0,
  output INTEGER NOT NULL DEFAULT 0, ms INTEGER NOT NULL DEFAULT 0);
-- ... backfilled from requests of the last 72 h (max-per-hour, never shrinks),
-- then PRAGMA user_version=1  (inside one immediate transaction)
CREATE TABLE IF NOT EXISTS route_outcomes (
  day INTEGER NOT NULL, route TEXT NOT NULL, outcome TEXT NOT NULL,
  n INTEGER NOT NULL DEFAULT 0, PRIMARY KEY (day, route, outcome));
```

Semantics the port must preserve (all in `state.ts`): days are UTC days
(`time/86400000` integer division on ms epoch); hours are `time/3600000`; `requests`
rows are pruned to 7 days / newest 100 000; `usage_daily`/`usage_keys_daily`/
`usage_accounts_daily` kept 400 days, `usage_hourly` 72 h, `route_outcomes` 90 days;
`fault=1` marks upstream model faults only (status ≥ 500 or 429 at insert time, plus
the backfill); `record()` upserts all four rollup tables per request.

Read-only mode (`POLYGATE_READ_ONLY_STATE=1`, `state.ts:111-121`): the file is opened
read-only, `serialize()`d, and the snapshot is opened in memory via
`Database.deserialize()` — **after patching snapshot bytes 18 and 19 to `1`**, because
the serialised header still says WAL (2) while an in-memory DB has no WAL sidecar.
That byte patch is a Bun-specific workaround the Rust port must reproduce if it keeps
the read-only snapshot path (see trap T9).

## 2. Rust crate verification (primary sources)

| Need | Crate / version checked | Verdict |
|---|---|---|
| AES-256-GCM | `aes-gcm` 0.10.3 — https://docs.rs/crate/aes-gcm/0.10.3 (checked 2026-12-12) | **Yes.** `Aes256Gcm`, 32-byte key, 12-byte `Nonce`. The `Aead` trait (`aead` crate, https://docs.rs/aead/latest/aead/trait.Aead.html) documents `encrypt` returns ciphertext "with the authentication tag appended" and that "the default implementation assumes a postfix tag (ala AES-GCM…)". So `encrypt()` yields `ciphertext \|\| tag(16)`; the vault layout (`iv \|\| tag \|\| ct`) must be assembled by splitting the last 16 bytes off, and decryption by re-appending the stored tag to the stored ciphertext. No AAD is used on either side. |
| scrypt | `scrypt` 0.11.0 — https://docs.rs/crate/scrypt/0.11.0 (2023-03-05; 0.12.0 exists, 2026-04-22) | **Yes, with a version trap (T4).** `scrypt(password, salt, &params, &mut output)` — https://docs.rs/scrypt/0.11.0/scrypt/fn.scrypt.html. `Params::new(log_n, r, p, len)` — https://docs.rs/scrypt/0.11.0/scrypt/struct.Params.html — with `log_n = 15` for N=32768, `r = 8`, `p = 1`, `len = 32`; recommended values are exactly log_n=15, r=8, p=1, len=32. The crate has no `maxmem` parameter: memory use is implicit in N/r/p, so the Node `maxmem: 128 MiB` guard has no direct equivalent — the port must enforce the reader-side N allow-list itself (already in the format) before calling scrypt. |
| HMAC-SHA256 | `hmac` (RustCrypto) + `sha2` | **Yes, by construction** (standard `Hmac<Sha256>`); **UNVERIFIED** in this session — the `hmac` docs page was not opened. Verify `Mac::new_from_slice` / `update` / `finalize` at implementation time. No format risk: HMAC-SHA256 is fully specified. |
| SQLite | `rusqlite` 0.37.0, feature `bundled` — https://docs.rs/crate/rusqlite/0.37.0 (checked 2026-12-12) | **Yes.** "Rusqlite is an ergonomic wrapper for using SQLite from Rust"; `bundled` "compile[s] and link[s] in an up to date version of SQLite… avoids depending on the version of SQLite on the users system". Bundled SQLite is 3.50.2 as of rusqlite 0.37.0 / libsqlite3-sys 0.35.0. `PRAGMA journal_mode=WAL` and `PRAGMA user_version` are plain SQL executed via `execute_batch`/`pragma_update`, so the exact DDL in §1.7 can be replayed verbatim. Feature `serialize` exposes `Connection::serialize` / `deserialize` — https://docs.rs/rusqlite/0.41.1/src/rusqlite/serialize.rs.html — matching the Bun read-only snapshot path. |
| SQLite file format | sqlite.org, "Database File Format" — https://www3.sqlite.org/matrix/fileformat.html (checked 2026-12-12) | **Yes.** "This document describes… the on-disk database file format used by all releases of SQLite since version 3.0.0 (2004-06-18)." `user_version` is a 32-bit field at header offset 60; bytes 18/19 are the file-format write/read versions (1 = rollback journal, 2 = WAL) — which is exactly why `state.ts` patches them to 1 for an in-memory snapshot. The format has not changed since 3.0, so any SQLite ≥ 3.7 (WAL) reads the file. |

## 3. Recommended crate set (pin at implementation time)

```toml
aes-gcm  = "0.10"   # Aes256Gcm, Aead, KeyInit, Nonce
scrypt   = "0.11"   # NOTE trap T4: 0.11 takes len in Params::new; 0.10 does not
hmac     = "0.12"   # Hmac<Sha256> for deriveKey (verify docs at build time)
sha2     = "0.10"
rusqlite = { version = "0.37", features = ["bundled", "serialize"] }
```

Do not use `scrypt` 0.12 without re-checking its `Params::new` signature — its
`Params` docs (https://docs.rs/crate/scrypt/latest/source/src/mcf.rs) show a
different shape. Prefer `scrypt` 0.11 until the port's fixture tests pass against it.

## 4. Semantic traps

- **T1 — Tag placement is inverted between the two libraries.** Node keeps the tag
  separate (`getAuthTag()` / `setAuthTag()`); `aes-gcm` appends it to the ciphertext.
  Vault read must be `ct || tag` reassembled from bytes `[28..] + [12..28]`; vault write
  must split the last 16 bytes of `encrypt()` output back out to bytes `[12..28]`.
  Getting this backwards produces a valid-looking file that neither side can open.
- **T2 — Vault has no magic, no version, no AAD.** The first 28 bytes are just IV+tag.
  Any file shorter than 28 bytes, or any decryption failure, is indistinguishable from
  a wrong key — the port must follow `state.ts` and treat all failures identically
  (rename aside / throw in read-only mode), never attempt a "repair".
- **T3 — IV reuse is catastrophic and silent.** A fresh random 12-byte IV per write is
  load-bearing (GCM nonce reuse leaks plaintext XOR and the auth key). The port must
  never cache or reuse an IV, and must use a CSPRNG (`rand` / `getrandom`), not a
  counter.
- **T4 — `scrypt` `Params::new` arity changed between 0.10 and 0.11.** 0.10:
  `Params::new(log_n, r, p)` (len fixed at 32); 0.11: `Params::new(log_n, r, p, len)`
  (len must be 10–64). Copying a 0.10 call into a 0.11 build (or vice versa) fails to
  compile — annoying but safe. Worse: `Params::recommended()` changed from
  log_n=15 (0.10) to log_n=17 (0.11) — never use `recommended()` for the backup KDF;
  always construct `Params::new(15, 8, 1, 32)` explicitly. For the admin hash, use
  `Params::new(14, 8, 1, 32)` (N=16384).
- **T5 — Admin-hash salt is a hex string, backup salt is raw bytes.** `auth.ts`
  passes the 32-char hex string itself to `scryptSync`; `backup.ts` passes the raw
  16-byte salt (base64 in the file). Feeding hex-decoded bytes to the admin-hash scrypt
  silently produces a different hash and locks every user out. Both call sites must
  have fixture tests with the exact byte inputs.
- **T6 — Node `scryptSync` string encoding.** The backup passphrase and the admin
  password/salt are passed as JS strings. **UNVERIFIED** from a primary source in this
  session whether Node encodes those strings as UTF-8 for scrypt (the Node docs warn
  only to "consider caveats when using strings as inputs to cryptographic APIs").
  The Rust port should pass `passphrase.as_bytes()` (UTF-8) and prove it with a
  fixture containing a non-ASCII passphrase before shipping.
- **T7 — Vault plaintext is JSON with JS key order and JS number formatting.**
  Decryption only needs `serde_json` to parse it, but *re-encryption* must preserve
  the settings the user had: unknown/extra fields in an old vault must round-trip
  (the original does `{...initialSettings(), ...parsed}` then `withBuiltIns`, i.e.
  unknown top-level keys survive in memory and are re-saved). A Rust `Settings`
  struct that drops unknown fields would silently delete user data on first save.
  Use `#[serde(flatten)]` catch-alls or preserve the raw JSON value.
- **T8 — SQLite version skew is real but bounded.** `bun:sqlite` bundles its own
  SQLite; `rusqlite` `bundled` ships 3.50.2. The file format is stable since 3.0
  (sqlite.org), and all DDL used is ancient SQL, so reads are safe. The risk is
  behavioural, not format: `ON CONFLICT … DO UPDATE`, partial indexes
  (`WHERE session IS NOT NULL`), and `PRAGMA journal_mode=WAL` return values differ
  subtly across versions. The port must check the *returned* journal mode after
  `PRAGMA journal_mode=WAL` (it can silently stay `delete` on some filesystems) and
  must not assume `user_version` survives a `VACUUM` (it does, but verify by fixture).
- **T9 — Read-only snapshot byte patch.** `state.ts` sets snapshot bytes 18/19 to 1
  (rollback-journal format) before `Database.deserialize`. With rusqlite's
  `serialize` feature the same trick applies to the `OwnedData` bytes — but the
  offsets (18/19) and the WAL semantics come from sqlite.org's header layout, not
  from rusqlite docs, so the port must test the read-only path against a real WAL
  database with un-checkpointed frames, not just a clean file. Also note:
  `serialize()` includes committed WAL pages, so a copy of only `activity.sqlite`
  (without `-wal`) loses recent commits — never copy the bare file as a "backup".
- **T10 — `migrateHourly` is not idempotent by SQL alone.** It is gated on
  `user_version >= 1` and runs inside one `immediate` transaction; the backfill uses
  `ON CONFLICT(hour) DO UPDATE … WHERE excluded.requests > usage_hourly.requests`
  (never shrinks a counter). A Rust re-implementation that re-runs the backfill
  unconditionally, or outside a transaction, can double-count or shrink history.
  Preserve the gate and the transaction.
- **T11 — `vault.key` creation race.** The original uses flag `'wx'` (create-only).
  Two processes starting at once must not both write a key; the Rust equivalent is
  `OpenOptions::create_new(true)`. If creation fails with "already exists", re-read
  the file instead of generating a new key.

## 5. What could NOT be verified from a primary source (do not assume)

1. The `hmac` crate's exact API for `Hmac<Sha256>` (not opened; standard but
   unverified here).
2. Whether Node encodes scrypt string inputs as UTF-8 (trap T6) — needs a fixture
   with a non-ASCII passphrase generated by the original.
3. Which SQLite version `bun:sqlite` in the pinned Bun release bundles, and whether
   any `PRAGMA` default differs from rusqlite's bundled 3.50.2 — needs a fixture DB
   opened by both.
4. Whether `serde_json`'s float formatting matches `JSON.stringify` for every number
   the settings can hold (relevant to ADR-004 byte-for-byte wire behaviour, not to
   vault readability — JSON parsing is order/format-insensitive on read).

## 6. Sources

- Original (read-only reference): `backend/state.ts` (vault, SQLite, `deriveKey`,
  `writeFileAtomic`), `backend/backup.ts` (backup format/KDF), `backend/auth.ts:79,116`
  (admin hash, session HMAC), `tests/backup.test.ts` (round-trip + tamper + N
  allow-list expectations). Polygate v0.7.2.
- Node.js crypto docs, v26.15.0: `crypto.scryptSync` defaults (N=16384, r=8, p=1,
  maxmem=32 MiB; error when ~`128*N*r > maxmem`) —
  https://nodejs.org/api/crypto.html#cryptoscryptsyncpassword-salt-keylen-options ;
  `crypto.createCipheriv` (AES-256 = 32-byte key, GCM IV 12 bytes, tag 16 bytes) —
  https://nodejs.org/api/crypto.html
- `aes-gcm` 0.10.3: https://docs.rs/crate/aes-gcm/0.10.3
- `aead` crate, `Aead` trait (postfix tag): https://docs.rs/aead/latest/aead/trait.Aead.html
- `scrypt` 0.11.0: https://docs.rs/crate/scrypt/0.11.0 ;
  `scrypt()`: https://docs.rs/scrypt/0.11.0/scrypt/fn.scrypt.html ;
  `Params`: https://docs.rs/scrypt/0.11.0/scrypt/struct.Params.html
  (0.10.0 for the arity comparison: https://docs.rs/crate/scrypt/0.10.0/source/src/params.rs)
- `rusqlite` 0.37.0 (bundled SQLite 3.50.2): https://docs.rs/crate/rusqlite/0.37.0 ;
  `serialize`/`deserialize`: https://docs.rs/rusqlite/0.41.1/src/rusqlite/serialize.rs.html
- SQLite, "Database File Format" (format stable since 3.0.0, header offsets 18/19 and
  60): https://www3.sqlite.org/matrix/fileformat.html

## 7. Recommendation

**Adopt `aes-gcm` 0.10 + `scrypt` 0.11 + `hmac`/`sha2` + `rusqlite` 0.37
(`bundled`, `serialize`).** All four formats are reproducible byte-for-byte; the
only conversions are mechanical (tag split/reassembly, scrypt `log_n` = 15/14,
HMAC label bytes). Before any gateway unit is wired to the vault, build the fixture
gate from ADR-005: generate a vault, a backup (including a non-ASCII passphrase),
an admin hash, and a WAL-mode `activity.sqlite` with the original Bun build, then
assert the Rust code opens all four and re-encrypts a vault the original can still
open. Pay special attention to traps T1, T5, T6 and T7 — each fails silently.
