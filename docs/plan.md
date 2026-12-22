# Rust migration plan: original (TypeScript/JavaScript)

4 packages, 122 source files (44647 lines), 142 test files, 52 UI files, grouped into 83 units.

| Ready | Caution | Blocked | Keep in source language |
| ---: | ---: | ---: | ---: |
| 16 | 14 | 2 | 51 |

## Start here

Best first ports: safe to port (readiness) and worth porting (loops and string work, tests, size).

| # | Unit | Lines | Priority | Readiness | Tests | Bridge | Main risks |
| ---: | --- | ---: | ---: | ---: | ---: | --- | --- |
| 1 | `src/appearance.ts` | 71 | 77 | 96 | 1 | napi-rs | Callback-shaped APIs (3); Insertion-ordered maps and object keys (2); Exceptions (5) |
| 2 | `src/mini-logic.ts` | 134 | 65 | 80 | 1 | napi-rs | String offsets and slicing (2); Regex features the `regex` crate lacks (2); Intl and locale-aware strings (1) |
| 3 | `vendor/bridge/proxy.js` | 200 | 65 | 79 | 5 | napi-rs | State outside the arguments (globals, environment) (11); Async and promises (6); URL and encoding APIs (2) |
| 4 | `vendor/bridge/panel.js` | 269 | 56 | 92 | 0 | napi-rs | - |
| 5 | `vendor/bridge/token-budget.js` | 55 | 54 | 94 | 0 | napi-rs | Reflection and prototypes (1); Exceptions (2) |
| 6 | `vendor/bridge/transport-fingerprint.js` | 130 | 53 | 80 | 0 | napi-rs | String offsets and slicing (2); Async and promises (3); Exceptions (11) |
| 7 | `vendor/captcha-mint/captcha.ts` | 66 | 49 | 81 | 0 | napi-rs | Async and promises (10); State outside the arguments (globals, environment) (6); Exceptions (6) |
| 8 | `vendor/captcha-mint/captcha-token.ts` | 21 | 48 | 90 | 0 | napi-rs | Regex features the `regex` crate lacks (2); Exceptions (1); JSON round-trips (1) |
| 9 | `vendor/captcha-mint/captcha-transport.ts` | 69 | 47 | 71 | 0 | napi-rs | Regex features the `regex` crate lacks (1); Async and promises (3); State outside the arguments (globals, environment) (3) |
| 10 | `src/api.ts` | 21 | 44 | 67 | 0 | napi-rs | String offsets and slicing (1); Async and promises (3); URL and encoding APIs (2) |

### `src/appearance.ts`

71 lines in 1 file, wave 0, priority 77, readiness 96, bridge **napi-rs**.

- Leaf: imports no other unit.
- 1 test file imports it directly.
- Callback-shaped APIs x3: `src/appearance.ts:73`, `src/appearance.ts:88`
- Insertion-ordered maps and object keys x2: `src/appearance.ts:70`, `src/appearance.ts:77`
- Exceptions x5: `src/appearance.ts:62`, `src/appearance.ts:65`, `src/appearance.ts:70`

### `src/mini-logic.ts`

134 lines in 1 file, wave 0, priority 65, readiness 80, bridge **napi-rs**.

- Leaf: imports no other unit.
- 1 test file imports it directly.
- String offsets and slicing x2: `src/mini-logic.ts:138`, `src/mini-logic.ts:144`
- Regex features the `regex` crate lacks x2: `src/mini-logic.ts:143`, `src/mini-logic.ts:148`
- Intl and locale-aware strings x1: `src/mini-logic.ts:152`
- Date parsing x1: `src/mini-logic.ts:152`
- Number semantics x12: `src/mini-logic.ts:107`, `src/mini-logic.ts:108`, `src/mini-logic.ts:109`

### `vendor/bridge/proxy.js`

200 lines in 1 file, wave 0, priority 65, readiness 79, bridge **napi-rs**.

- Leaf: imports no other unit.
- 5 test files import it directly.
- State outside the arguments (globals, environment) x11: `vendor/bridge/proxy.js:29`, `vendor/bridge/proxy.js:31`, `vendor/bridge/proxy.js:90`
- Async and promises x6: `vendor/bridge/proxy.js:198`, `vendor/bridge/proxy.js:207`, `vendor/bridge/proxy.js:212`
- URL and encoding APIs x2: `vendor/bridge/proxy.js:50`, `vendor/bridge/proxy.js:80`
- Exceptions x9: `vendor/bridge/proxy.js:49`, `vendor/bridge/proxy.js:79`, `vendor/bridge/proxy.js:101`
- Clock and random numbers x3: `vendor/bridge/proxy.js:206`, `vendor/bridge/proxy.js:221`, `vendor/bridge/proxy.js:225`
- JSON round-trips x2: `vendor/bridge/proxy.js:108`, `vendor/bridge/proxy.js:163`

### `vendor/bridge/panel.js`

269 lines in 1 file, wave 0, priority 56, readiness 92, bridge **napi-rs**.

- Leaf: imports no other unit.
- No tests found: write characterization tests against the original code first.

### `vendor/bridge/token-budget.js`

55 lines in 1 file, wave 2, priority 54, readiness 94, bridge **napi-rs**.

- Imports `vendor/bridge/identity.js`: port it first, or port them together.
- No tests found: write characterization tests against the original code first.
- Reflection and prototypes x1: `vendor/bridge/token-budget.js:41`
- Exceptions x2: `vendor/bridge/token-budget.js:46`, `vendor/bridge/token-budget.js:91`

## Why these picks, and what is left to decide

- `src/appearance.ts`: Pick 1 of 10: priority 77, readiness 96, 71 lines, status ready.
  - 3 of 7 exports cannot cross the bridge as declared: `bridge` keeps them in the original and says why.
- `src/mini-logic.ts`: Pick 2 of 10: priority 65, readiness 80, 134 lines, status ready.
  - Ties with `vendor/bridge/proxy.js` on priority; it comes first by its higher readiness. If the user needs `vendor/bridge/proxy.js` sooner, take that one first.
  - Look at `src/mini-logic.ts:138`, `src/mini-logic.ts:144`, `src/mini-logic.ts:143`, `src/mini-logic.ts:148`, `src/mini-logic.ts:152`.
- `vendor/bridge/proxy.js`: Pick 3 of 10: priority 65, readiness 79, 200 lines, status ready.
  - 1 of 10 exports cannot cross the bridge as declared: `bridge` keeps it in the original and says why.
- `vendor/bridge/panel.js`: Pick 4 of 10: priority 56, readiness 92, 269 lines, status ready.
  - Within 2 priority points of `vendor/bridge/token-budget.js`: the scores do not tell them apart. Ask which the user needs first.
- `vendor/bridge/token-budget.js`: Pick 5 of 10: priority 54, readiness 94, 55 lines, status ready.
  - Within 1 priority points of `vendor/bridge/transport-fingerprint.js`: the scores do not tell them apart. Ask which the user needs first.
- `vendor/bridge/transport-fingerprint.js`: Pick 6 of 10: priority 53, readiness 80, 130 lines, status ready.
  - Look at `vendor/bridge/transport-fingerprint.js:50`, `vendor/bridge/transport-fingerprint.js:64`.
- `vendor/captcha-mint/captcha.ts`: Pick 7 of 10: priority 49, readiness 81, 66 lines, status ready.
  - Within 1 priority points of `vendor/captcha-mint/captcha-token.ts`: the scores do not tell them apart. Ask which the user needs first.
  - 3 of 4 exports cannot cross the bridge as declared: `bridge` keeps them in the original and says why.
- `vendor/captcha-mint/captcha-token.ts`: Pick 8 of 10: priority 48, readiness 90, 21 lines, status ready.
  - Within 1 priority points of `vendor/captcha-mint/captcha-transport.ts`: the scores do not tell them apart. Ask which the user needs first.
  - Look at `vendor/captcha-mint/captcha-token.ts:17`, `vendor/captcha-mint/captcha-token.ts:27`.
- `vendor/captcha-mint/captcha-transport.ts`: Pick 9 of 10: priority 47, readiness 71, 69 lines, status ready.
  - 5 of 6 exports cannot cross the bridge as declared: `bridge` keeps them in the original and says why.
  - Look at `vendor/captcha-mint/captcha-transport.ts:53`.
- `src/api.ts`: Pick 10 of 10: priority 44, readiness 67, 21 lines, status ready.
  - 4 of 6 exports cannot cross the bridge as declared: `bridge` keeps them in the original and says why.
  - Look at `src/api.ts:3`.

## Order by package

Packages come after the workspace packages they use. Inside a package, port by wave: a unit's imports are in earlier waves.

### 1. polygate (`.`, node, 142 test files)

| Wave | Unit | Status | Lines | Readiness | Bridge | Main risks |
| ---: | --- | --- | ---: | ---: | --- | --- |
| 0 | `src/agent-diff.tsx` | keep | 10 | 100 | keep | Regex features the `regex` crate lacks (1) |
| 0 | `src/appearance.ts` | ready | 71 | 96 | napi-rs | Callback-shaped APIs (3); Insertion-ordered maps and object keys (2) |
| 0 | `public/` | ready | 30 | 94 | napi-rs | String offsets and slicing (3); Exceptions (2) |
| 0 | `src/guide.tsx` | keep | 90 | 88 | keep | Regex features the `regex` crate lacks (1); Dynamic typing (1) |
| 0 | `src/model-pick.tsx` | keep | 31 | 86 | keep | Regex features the `regex` crate lacks (1); Insertion-ordered maps and object keys (3) |
| 0 | `assets/banners/launch-2026/` | ready | 58 | 80 | napi-rs | Async and promises (26); URL and encoding APIs (4) |
| 0 | `src/mini-logic.ts` | ready | 134 | 80 | napi-rs | String offsets and slicing (2); Regex features the `regex` crate lacks (2) |
| 0 | `src/api.ts` | ready | 21 | 67 | napi-rs | String offsets and slicing (1); Async and promises (3) |
| 0 | `relays/vercel-bun/api/` | ready | 61 | 66 | napi-rs | Regex features the `regex` crate lacks (3); String offsets and slicing (2) |
| 0 | `src/markdown.tsx` | keep | 57 | 60 | keep | Regex features the `regex` crate lacks (14); String offsets and slicing (6) |
| 0 | `relays/` | ready | 162 | 53 | napi-rs | Regex features the `regex` crate lacks (10); String offsets and slicing (3) |
| 0 | `desktop/` | caution | 500 | 17 | napi-rs | String offsets and slicing (12); Regex features the `regex` crate lacks (7) |
| 0 | `vendor/protocols/` | caution | 3110 | 0 | napi-rs | String offsets and slicing (33); Regex features the `regex` crate lacks (10) |
| 4 | `backend/` | caution | 21163 | 0 | napi-rs | String offsets and slicing (451); Regex features the `regex` crate lacks (210) |
| 5 | `src/daypass.tsx` | keep | 6 | 87 | keep | String offsets and slicing (1); Date parsing (1) |
| 5 | `src/ui.tsx` | keep | 133 | 30 | keep | Date parsing (6); Intl and locale-aware strings (5) |
| 5 | `src/agent-logic.ts` | caution | 376 | 25 | napi-rs | String offsets and slicing (20); Regex features the `regex` crate lacks (10) |
| 5 | `scripts/` | caution | 697 | 0 | napi-rs | Regex features the `regex` crate lacks (15); String offsets and slicing (11) |
| 6 | `src/agent-skills.tsx` | keep | 26 | 92 | keep | Callback-shaped APIs (5) |
| 6 | `src/appearance-panel.tsx` | keep | 106 | 89 | keep | Callback-shaped APIs (2); Insertion-ordered maps and object keys (1) |
| 6 | `src/desktop.tsx` | keep | 42 | 89 | keep | Callback-shaped APIs (9); Async and promises (4) |
| 6 | `src/recovery.tsx` | keep | 31 | 84 | keep | Async and promises (4); Insertion-ordered maps and object keys (3) |
| 6 | `src/route-test.tsx` | keep | 54 | 84 | keep | String offsets and slicing (1); Async and promises (2) |
| 6 | `src/backup.tsx` | keep | 52 | 83 | keep | Async and promises (6); Dynamic typing (3) |
| 6 | `src/zai-reasoning.tsx` | keep | 221 | 82 | keep | Async and promises (6); Dynamic typing (3) |
| 6 | `src/agent-forms.tsx` | keep | 85 | 77 | keep | Dynamic typing (5); Callback-shaped APIs (5) |
| 6 | `src/usage.tsx` | keep | 46 | 76 | keep | Intl and locale-aware strings (6); Date parsing (2) |
| 6 | `src/updates.tsx` | keep | 78 | 74 | keep | Intl and locale-aware strings (1); Date parsing (1) |
| 6 | `src/mini.tsx` | keep | 379 | 71 | keep | Intl and locale-aware strings (1); Callback-shaped APIs (8) |
| 6 | `src/relay-deploy.tsx` | keep | 125 | 58 | keep | String offsets and slicing (3); Regex features the `regex` crate lacks (1) |
| 6 | `src/overview-parts.tsx` | keep | 88 | 55 | keep | Intl and locale-aware strings (7); Regex features the `regex` crate lacks (3) |
| 6 | `src/confirm.tsx` | keep | 332 | 23 | keep | String offsets and slicing (3); Intl and locale-aware strings (1) |
| 7 | `src/model-checks.tsx` | keep | 32 | 94 | keep | Async and promises (2); Clock and random numbers (1) |
| 7 | `src/agent-children.tsx` | keep | 38 | 88 | keep | Dynamic typing (3); Async and promises (2) |
| 7 | `src/provider-routes.tsx` | keep | 73 | 78 | keep | String offsets and slicing (2); Async and promises (2) |
| 7 | `src/agent-library.tsx` | keep | 103 | 71 | keep | Regex features the `regex` crate lacks (2); Async and promises (8) |
| 7 | `src/route-preview.tsx` | keep | 50 | 71 | keep | String offsets and slicing (2); Regex features the `regex` crate lacks (1) |
| 7 | `src/agent-project.tsx` | keep | 59 | 70 | keep | String offsets and slicing (1); Regex features the `regex` crate lacks (1) |
| 7 | `src/relay-manage.tsx` | keep | 70 | 68 | keep | String offsets and slicing (2); Regex features the `regex` crate lacks (1) |
| 7 | `src/key-dialog.tsx` | keep | 66 | 64 | keep | Date parsing (5); String offsets and slicing (2) |
| 7 | `src/provider-edit.tsx` | keep | 120 | 61 | keep | Regex features the `regex` crate lacks (2); String offsets and slicing (1) |
| 7 | `src/zai-accounts.tsx` | keep | 384 | 39 | keep | String offsets and slicing (3); Intl and locale-aware strings (2) |
| 7 | `src/logs.tsx` | keep | 170 | 27 | keep | Intl and locale-aware strings (9); Date parsing (8) |
| 8 | `src/routing-policy.tsx` | keep | 71 | 74 | keep | String offsets and slicing (2); Date parsing (1) |
| 8 | `src/agent-workspace.tsx` | keep | 83 | 73 | keep | String offsets and slicing (1); Async and promises (10) |
| 8 | `src/chains.tsx` | keep | 90 | 68 | keep | Intl and locale-aware strings (1); Callback-shaped APIs (12) |
| 8 | `src/proxy-lists.tsx` | keep | 84 | 62 | keep | Intl and locale-aware strings (3); Regex features the `regex` crate lacks (2) |
| 8 | `src/panels.tsx` | keep | 471 | 0 | keep | Intl and locale-aware strings (20); String offsets and slicing (4) |
| 9 | `src/doctor.tsx` | keep | 195 | 83 | keep | Async and promises (6); Dynamic typing (3) |
| 9 | `src/zai-claims.tsx` | keep | 343 | 77 | keep | Async and promises (9); Dynamic typing (3) |
| 9 | `src/psiphon.tsx` | keep | 69 | 73 | keep | String offsets and slicing (1); Date parsing (1) |
| 9 | `src/surfshark.tsx` | keep | 100 | 67 | keep | String offsets and slicing (1); Date parsing (1) |
| 9 | `src/zai-captcha-cards.tsx` | keep | 395 | 60 | keep | String offsets and slicing (2); Regex features the `regex` crate lacks (1) |
| 9 | `src/zai-mail.tsx` | keep | 576 | 47 | keep | Regex features the `regex` crate lacks (2); Intl and locale-aware strings (1) |
| 9 | `src/routing-map.tsx` | keep | 317 | 46 | keep | String offsets and slicing (5); Intl and locale-aware strings (4) |
| 9 | `src/playground.tsx` | keep | 188 | 41 | keep | String offsets and slicing (6); Intl and locale-aware strings (2) |
| 9 | `src/deepai-accounts.tsx` | keep | 941 | 38 | keep | Regex features the `regex` crate lacks (1); Intl and locale-aware strings (1) |
| 9 | `src/agent.tsx` | keep | 692 | 7 | keep | String offsets and slicing (9); Regex features the `regex` crate lacks (2) |
| 10 | `src/deepai-area.tsx` | keep | 409 | 71 | keep | Async and promises (6); Dynamic typing (4) |
| 10 | `src/zai-generator.tsx` | keep | 891 | 32 | keep | String offsets and slicing (3); Regex features the `regex` crate lacks (2) |
| 11 | `src/zai-area.tsx` | keep | 132 | 87 | keep | Callback-shaped APIs (6); Dynamic typing (1) |
| 12 | `src/App.tsx` | keep | 229 | 41 | keep | Regex features the `regex` crate lacks (5); String offsets and slicing (4) |
| 13 | `src/main.tsx` | keep | 23 | 85 | keep | Class inheritance (1) |

### 2. mail-worker (`resources/mail-worker`, portable, 0 test files)

| Wave | Unit | Status | Lines | Readiness | Bridge | Main risks |
| ---: | --- | --- | ---: | ---: | --- | --- |
| 0 | `resources/mail-worker/src/index.js` | caution | 155 | 50 | wasm-bindgen | String offsets and slicing (7); Regex features the `regex` crate lacks (5) |

### 3. opencode-free-bridge (`vendor/bridge`, node, 0 test files)

| Wave | Unit | Status | Lines | Readiness | Bridge | Main risks |
| ---: | --- | --- | ---: | ---: | --- | --- |
| 0 | `vendor/bridge/panel.js` | ready | 269 | 92 | napi-rs | - |
| 0 | `vendor/bridge/transport-fingerprint.js` | ready | 130 | 80 | napi-rs | String offsets and slicing (2); Async and promises (3) |
| 0 | `vendor/bridge/proxy.js` | ready | 200 | 79 | napi-rs | State outside the arguments (globals, environment) (11); Async and promises (6) |
| 1 | `vendor/bridge/identity.js` | caution | 2006 | 0 | napi-rs | Regex features the `regex` crate lacks (86); String offsets and slicing (66) |
| 2 | `vendor/bridge/token-budget.js` | ready | 55 | 94 | napi-rs | Reflection and prototypes (1); Exceptions (2) |
| 3 | `vendor/bridge/server.js` | blocked | 2691 | 0 | napi-rs | String offsets and slicing (29); Regex features the `regex` crate lacks (20) |

### 4. zcode-captcha-mint (`vendor/captcha-mint`, node, 0 test files)

| Wave | Unit | Status | Lines | Readiness | Bridge | Main risks |
| ---: | --- | --- | ---: | ---: | --- | --- |
| 0 | `vendor/captcha-mint/captcha-cookies.ts` | caution | 13 | 90 | napi-rs | URL and encoding APIs (2); Clock and random numbers (1) |
| 0 | `vendor/captcha-mint/captcha-token.ts` | ready | 21 | 90 | napi-rs | Regex features the `regex` crate lacks (2); Exceptions (1) |
| 0 | `vendor/captcha-mint/captcha-sync-worker.ts` | caution | 75 | 78 | napi-rs | Regex features the `regex` crate lacks (1); Async and promises (3) |
| 0 | `vendor/captcha-mint/captcha-transport.ts` | ready | 69 | 71 | napi-rs | Regex features the `regex` crate lacks (1); Async and promises (3) |
| 0 | `vendor/captcha-mint/captcha-cpu-governor.ts` | caution | 189 | 69 | napi-rs | String offsets and slicing (1); Regex features the `regex` crate lacks (1) |
| 1 | `vendor/captcha-mint/captcha-deadline.ts` | caution | 66 | 74 | napi-rs | Async and promises (9); Callback-shaped APIs (3) |
| 2 | `vendor/captcha-mint/captcha-lease.ts` | caution | 33 | 88 | napi-rs | Async and promises (3); Callback-shaped APIs (2) |
| 3 | `vendor/captcha-mint/captcha-happy.ts` | blocked | 1982 | 0 | napi-rs | String offsets and slicing (20); Regex features the `regex` crate lacks (15) |
| 4 | `vendor/captcha-mint/captcha-worker-dispatch.ts` | caution | 171 | 70 | napi-rs | Async and promises (14); State outside the arguments (globals, environment) (10) |
| 5 | `vendor/captcha-mint/captcha-solver.ts` | ready | 13 | 89 | napi-rs | State outside the arguments (globals, environment) (2); Async and promises (1) |
| 6 | `vendor/captcha-mint/mint.ts` | caution | 55 | 80 | napi-rs | Regex features the `regex` crate lacks (1); Async and promises (7) |
| 6 | `vendor/captcha-mint/captcha-pool.ts` | ready | 549 | 51 | napi-rs | String offsets and slicing (1); Async and promises (24) |
| 7 | `vendor/captcha-mint/captcha.ts` | ready | 66 | 81 | napi-rs | Async and promises (10); State outside the arguments (globals, environment) (6) |

## npm dependencies

| Package | Units | Rust | Fit | Note |
| --- | ---: | --- | --- | --- |
| `@playwright/test` | 2 | ? | unknown |  |
| `happy-dom` | 2 | ? | unknown |  |
| `electron` | 1 | ? | unknown |  |
| `original-fs` | 1 | ? | unknown |  |
| `undici` | 1 | reqwest | good |  |

## Blocked

- `vendor/bridge/server.js`: Uses dynamic code (eval, code built at runtime or computed imports).
- `vendor/captcha-mint/captcha-happy.ts`: Uses dynamic code (eval, code built at runtime or computed imports).

## Risk guide

- **String offsets and slicing** (High): Rust slices strings at UTF-8 byte offsets that fall on character boundaries. Convert offsets from the source's indexing units as needed and test with non-ASCII text.
- **Regex features the `regex` crate lacks** (High): Lookaround, backreferences and the `y` flag are not in the `regex` crate. Use `fancy-regex` for those patterns, or rewrite them, and test them on non-ASCII text: `\w`, `\b` and case-insensitive matching differ between engines even where a pattern compiles. JS `/i` without `u` never matches a non-ASCII letter to an ASCII one, Rust `(?i)` does (`ſ` matches `s`, the Kelvin sign `K` matches `k`): write `(?i-u)` or compare with `eq_ignore_ascii_case`.
- **Regexes built at runtime** (High): Patterns come from data or config, in the original language's regex syntax. Rust regex syntax differs, so user-visible behavior can change. Pin it with tests on real patterns.
- **Dynamic code (eval, code built at runtime, computed import)** (High): eval, code built and run at runtime, and computed imports have no Rust equivalent. Keep this part in the original language or replace it with an explicit registry.
- **Dynamic typing** (Medium): Values whose shape is checked at runtime need an explicit Rust enum or `serde_json::Value`.
- **Insertion-ordered maps and object keys** (Medium): JS Map, Set and object keys keep insertion order. `HashMap` does not: use `indexmap` wherever order reaches output. With serde_json's `preserve_order`, `Map::remove` swaps the last key into the hole: use `shift_remove` for JS `delete`. Sort with `js::sort` when a comparator can return NaN: the order then depends on V8's algorithm.
- **Exceptions** (Low): Represent source exceptions with `Result`. Preserve the original exception type and message when errors cross the bridge.
- **Async and promises** (Medium): Promises become futures. Bridge with napi-rs `async fn` or `wasm-bindgen-futures`, or keep the async shell in JS and port the sync core.
- **Generators** (Medium): Lazy generators become iterators, or return a collected Vec across the bridge.
- **Class inheritance** (Medium): Class hierarchies become traits plus composition; `instanceof` checks become enums.
- **Reflection and prototypes** (Medium): Proxy, Reflect, Symbol and prototype tricks need a redesign, not a translation.
- **Callback-shaped APIs** (Medium): Function-typed parameters and methods cross the bridge on every call. Keep boundaries coarse: pass data in, get data out.
- **Number semantics** (Low): JS numbers are f64; bitwise ops truncate to i32; parseInt is lenient. Pick Rust integer types deliberately. Printing differs: `${n}` gives `1e+21`, `1e-7` and `0` for -0 where Rust's `{}` does not, so use `js::number_to_string`. `Math.round` rounds halves up (-2.5 gives -2), Rust's `round` away from zero: use `js::math_round`. `toFixed` rounds exact halves up ((2.5).toFixed(0) is "3"), Rust's `{:.0}` to even.
- **JSON round-trips** (Low): JSON.stringify key order and number formatting must match `serde_json` output if the result is user-visible.
- **Clock and random numbers** (Low): Results that depend on the time or on random numbers differ on every run, so a plain recording cannot pin them down. Record with `record --pin-clock` (TS/JS with the napi bridge, Python): `Date.now()`, `new Date()` and `Math.random` (`time.time`, `datetime.now` and `random`) then return fixed values during record, diff and gate, and the port reads the same ones from `src/port/pinned.rs` (`now_ms()`, `random()`, a documented mulberry32). Or pass the time and the seed in as parameters.
- **Intl and locale-aware strings** (High): `Intl.Segmenter`, `Intl.Collator`, `normalize` and the `toLocale*` methods run on the engine's ICU data. ICU4X (`icu_segmenter`, `icu_collator`, `icu_normalizer`) covers them, but engines still differ at the edges: V8 splits a katakana compound such as "ドラゴンクエスト" with its CJK dictionary where ICU4X keeps it whole. Record CJK, Thai and accented inputs, and list a difference you accept in `known-diffs.jsonl`.
- **Date parsing** (High): `Date.parse` and `new Date(string)` accept implementation-defined formats: V8 takes `Wed, 25 Nov 2026 10:00:00 GMT`, `May 1, 21` and `Wed Sep 1 2021 08:43:51 (Coordinated Universal Time)`, rolls `2026-02-30` over to 2 March, and reads a date-time without a zone in local time. No crate parses the same set. Port the formats the data really holds, and test them with a generator of date strings, not only the recorded cases: dates inside other encodings rarely come out of `record` or `fuzz`.
- **URL and encoding APIs** (Medium): `new URL` and `URLSearchParams` follow the WHATWG URL standard: the `url` crate does too (`host` with a default port dropped, IDNA to Punycode, `query_pairs` for `searchParams`). `atob` validates its input before decoding, `TextDecoder` replaces bad UTF-8 and drops a leading BOM, `btoa` takes Latin-1: port each exactly, and record malformed inputs.
- **State outside the arguments (globals, environment)** (Medium): A function that reads or changes a module, package or global variable, or reads the environment, does not depend on its arguments alone: a port owns a second copy of the variable (other code of the source module no longer sees its changes) and a recording holds this machine's value. `bridge` keeps such an export in the source language; port it together with the state, or pass the state in as a parameter.

## Whole app

Shape: **server**.

| Entry point | Kind | Found from |
| --- | --- | --- |
| `backend/agent-engine.ts` | server | `createServer(` at backend/agent-engine.ts:463 |
| `backend/deepai-auth.ts` | server | `createServer(` at backend/deepai-auth.ts:312 |
| `backend/socks-bridge.ts` | server | `createServer(` at backend/socks-bridge.ts:136 |
| `backend/warp.ts` | server | `createServer(` at backend/warp.ts:23 |
| `scripts/ui-scenarios.mjs` | server | `createServer(` at scripts/ui-scenarios.mjs:8 |
| `scripts/verify-pool.ts` | server | `createServer(` at scripts/verify-pool.ts:25 |
| `scripts/verify-ui.mjs` | server | `createServer(` at scripts/verify-ui.mjs:13 |
| `vendor/bridge/server.js` | server | `createServer(` at vendor/bridge/server.js:3302 |
| `vendor/bridge/transport-fingerprint.js` | server | `createServer(` at vendor/bridge/transport-fingerprint.js:77 |
| `vendor/protocols/adapters.mjs` | cli | `#!/usr/bin/env node` at vendor/protocols/adapters.mjs:1 |

### Every dependency

| Dependency | Declared | Used by | Rust | Fit | Note |
| --- | --- | --- | --- | --- | --- |
| `lucide-react` | no | 46 | ? | unknown |  |
| `@playwright/test` | no | 2 | ? | unknown |  |
| `happy-dom` | yes | 2 | ? | unknown |  |
| `@fontsource/barlow` | no | 1 | ? | unknown |  |
| `@fontsource/barlow-condensed` | no | 1 | ? | unknown |  |
| `@fontsource/doto` | no | 1 | ? | unknown |  |
| `electron` | no | 1 | ? | unknown |  |
| `original-fs` | no | 1 | ? | unknown |  |
| `react-dom` | no | 1 | ? | unknown |  |
| `undici` | yes | 1 | reqwest | good |  |

### Pieces, in port order

- wave 0: `assets/banners/launch-2026/` (58 lines)
- wave 0: `desktop/` (500 lines)
- wave 0: `public/` (30 lines)
- wave 0: `relays/` (162 lines)
- wave 0: `relays/vercel-bun/api/` (61 lines)
- wave 0: `resources/mail-worker/src/index.js` (155 lines)
- wave 0: `src/api.ts` (21 lines)
- wave 0: `src/appearance.ts` (71 lines)
- wave 0: `src/mini-logic.ts` (134 lines)
- wave 0: `vendor/bridge/panel.js` (269 lines)
- wave 0: `vendor/bridge/proxy.js` (200 lines)
- wave 0: `vendor/bridge/transport-fingerprint.js` (130 lines)
- wave 0: `vendor/captcha-mint/captcha-cookies.ts` (13 lines)
- wave 0: `vendor/captcha-mint/captcha-cpu-governor.ts` (189 lines)
- wave 0: `vendor/captcha-mint/captcha-sync-worker.ts` (75 lines)
- wave 0: `vendor/captcha-mint/captcha-token.ts` (21 lines)
- wave 0: `vendor/captcha-mint/captcha-transport.ts` (69 lines)
- wave 0: `vendor/protocols/` (3110 lines)
- wave 1: `vendor/bridge/identity.js` (2006 lines)
- wave 1: `vendor/captcha-mint/captcha-deadline.ts` (66 lines)
- wave 2: `vendor/bridge/token-budget.js` (55 lines)
- wave 2: `vendor/captcha-mint/captcha-lease.ts` (33 lines)
- wave 3: `vendor/bridge/server.js` (2691 lines)
- wave 3: `vendor/captcha-mint/captcha-happy.ts` (1982 lines)
- wave 4: `backend/` (21163 lines)
- wave 4: `vendor/captcha-mint/captcha-worker-dispatch.ts` (171 lines)
- wave 5: `scripts/` (697 lines)
- wave 5: `src/agent-logic.ts` (376 lines)
- wave 5: `vendor/captcha-mint/captcha-solver.ts` (13 lines)
- wave 6: `vendor/captcha-mint/captcha-pool.ts` (549 lines)
- wave 6: `vendor/captcha-mint/mint.ts` (55 lines)
- wave 7: `vendor/captcha-mint/captcha.ts` (66 lines)

### Decisions for the user

**D1** (shape): The app is a server, entered through backend/agent-engine.ts, backend/deepai-auth.ts, backend/socks-bridge.ts, backend/warp.ts, scripts/ui-scenarios.mjs, scripts/verify-pool.ts, scripts/verify-ui.mjs, vendor/bridge/server.js, vendor/bridge/transport-fingerprint.js, vendor/protocols/adapters.mjs. Port every entry point, in that shape?

> Yes: an axum front door (`app front-door`) takes the server over first

**D2** (error text): `app replay` compares the original's error messages (error bodies) byte for byte. Is their exact wording part of the contract (scripts or users match on it)?

> Keep it exact (the default) when anything reads the messages; otherwise record with `--error-bodies status-only`, so a case that fails with the original's exit code or status passes on other wording

**D3** (desktop shell): This is an Electron app. Its main process is Node code that can move to Rust; its windows are web pages. Port the main-process logic and keep the web UI?

> Yes: port the main process piece by piece and keep the renderer as it is. Whether the UI later moves to Tauri (the same web UI on a Rust backend) is a separate choice, made once the logic is Rust

**D4** (keep src/App.tsx): src/App.tsx stays in the source language (UI code: keep in the original language). What replaces it in the Rust app, or does it stay outside?

> Keep it outside the Rust app, behind the front door, and decide its replacement once the rest is Rust

**D5** (keep src/agent-children.tsx): src/agent-children.tsx stays in the source language (UI code: keep in the original language). What replaces it in the Rust app, or does it stay outside?

> Keep it outside the Rust app, behind the front door, and decide its replacement once the rest is Rust

**D6** (keep src/agent-diff.tsx): src/agent-diff.tsx stays in the source language (UI code: keep in the original language). What replaces it in the Rust app, or does it stay outside?

> Keep it outside the Rust app, behind the front door, and decide its replacement once the rest is Rust

**D7** (keep src/agent-forms.tsx): src/agent-forms.tsx stays in the source language (UI code: keep in the original language). What replaces it in the Rust app, or does it stay outside?

> Keep it outside the Rust app, behind the front door, and decide its replacement once the rest is Rust

**D8** (keep src/agent-library.tsx): src/agent-library.tsx stays in the source language (UI code: keep in the original language). What replaces it in the Rust app, or does it stay outside?

> Keep it outside the Rust app, behind the front door, and decide its replacement once the rest is Rust

**D9** (keep src/agent-project.tsx): src/agent-project.tsx stays in the source language (UI code: keep in the original language). What replaces it in the Rust app, or does it stay outside?

> Keep it outside the Rust app, behind the front door, and decide its replacement once the rest is Rust

**D10** (keep src/agent-skills.tsx): src/agent-skills.tsx stays in the source language (UI code: keep in the original language). What replaces it in the Rust app, or does it stay outside?

> Keep it outside the Rust app, behind the front door, and decide its replacement once the rest is Rust

**D11** (keep src/agent-workspace.tsx): src/agent-workspace.tsx stays in the source language (UI code: keep in the original language). What replaces it in the Rust app, or does it stay outside?

> Keep it outside the Rust app, behind the front door, and decide its replacement once the rest is Rust

**D12** (keep src/agent.tsx): src/agent.tsx stays in the source language (UI code: keep in the original language). What replaces it in the Rust app, or does it stay outside?

> Keep it outside the Rust app, behind the front door, and decide its replacement once the rest is Rust

**D13** (keep src/appearance-panel.tsx): src/appearance-panel.tsx stays in the source language (UI code: keep in the original language). What replaces it in the Rust app, or does it stay outside?

> Keep it outside the Rust app, behind the front door, and decide its replacement once the rest is Rust

**D14** (keep src/backup.tsx): src/backup.tsx stays in the source language (UI code: keep in the original language). What replaces it in the Rust app, or does it stay outside?

> Keep it outside the Rust app, behind the front door, and decide its replacement once the rest is Rust

**D15** (keep src/chains.tsx): src/chains.tsx stays in the source language (UI code: keep in the original language). What replaces it in the Rust app, or does it stay outside?

> Keep it outside the Rust app, behind the front door, and decide its replacement once the rest is Rust

**D16** (keep src/confirm.tsx): src/confirm.tsx stays in the source language (UI code: keep in the original language). What replaces it in the Rust app, or does it stay outside?

> Keep it outside the Rust app, behind the front door, and decide its replacement once the rest is Rust

**D17** (keep src/daypass.tsx): src/daypass.tsx stays in the source language (UI code: keep in the original language). What replaces it in the Rust app, or does it stay outside?

> Keep it outside the Rust app, behind the front door, and decide its replacement once the rest is Rust

**D18** (keep src/deepai-accounts.tsx): src/deepai-accounts.tsx stays in the source language (UI code: keep in the original language). What replaces it in the Rust app, or does it stay outside?

> Keep it outside the Rust app, behind the front door, and decide its replacement once the rest is Rust

**D19** (keep src/deepai-area.tsx): src/deepai-area.tsx stays in the source language (UI code: keep in the original language). What replaces it in the Rust app, or does it stay outside?

> Keep it outside the Rust app, behind the front door, and decide its replacement once the rest is Rust

**D20** (keep src/desktop.tsx): src/desktop.tsx stays in the source language (UI code: keep in the original language). What replaces it in the Rust app, or does it stay outside?

> Keep it outside the Rust app, behind the front door, and decide its replacement once the rest is Rust

**D21** (keep src/doctor.tsx): src/doctor.tsx stays in the source language (UI code: keep in the original language). What replaces it in the Rust app, or does it stay outside?

> Keep it outside the Rust app, behind the front door, and decide its replacement once the rest is Rust

**D22** (keep src/guide.tsx): src/guide.tsx stays in the source language (UI code: keep in the original language). What replaces it in the Rust app, or does it stay outside?

> Keep it outside the Rust app, behind the front door, and decide its replacement once the rest is Rust

**D23** (keep src/key-dialog.tsx): src/key-dialog.tsx stays in the source language (UI code: keep in the original language). What replaces it in the Rust app, or does it stay outside?

> Keep it outside the Rust app, behind the front door, and decide its replacement once the rest is Rust

**D24** (keep src/logs.tsx): src/logs.tsx stays in the source language (UI code: keep in the original language). What replaces it in the Rust app, or does it stay outside?

> Keep it outside the Rust app, behind the front door, and decide its replacement once the rest is Rust

**D25** (keep src/main.tsx): src/main.tsx stays in the source language (UI code: keep in the original language). What replaces it in the Rust app, or does it stay outside?

> Keep it outside the Rust app, behind the front door, and decide its replacement once the rest is Rust

**D26** (keep src/markdown.tsx): src/markdown.tsx stays in the source language (UI code: keep in the original language). What replaces it in the Rust app, or does it stay outside?

> Keep it outside the Rust app, behind the front door, and decide its replacement once the rest is Rust

**D27** (keep src/mini.tsx): src/mini.tsx stays in the source language (UI code: keep in the original language). What replaces it in the Rust app, or does it stay outside?

> Keep it outside the Rust app, behind the front door, and decide its replacement once the rest is Rust

**D28** (keep src/model-checks.tsx): src/model-checks.tsx stays in the source language (UI code: keep in the original language). What replaces it in the Rust app, or does it stay outside?

> Keep it outside the Rust app, behind the front door, and decide its replacement once the rest is Rust

**D29** (keep src/model-pick.tsx): src/model-pick.tsx stays in the source language (UI code: keep in the original language). What replaces it in the Rust app, or does it stay outside?

> Keep it outside the Rust app, behind the front door, and decide its replacement once the rest is Rust

**D30** (keep src/overview-parts.tsx): src/overview-parts.tsx stays in the source language (UI code: keep in the original language). What replaces it in the Rust app, or does it stay outside?

> Keep it outside the Rust app, behind the front door, and decide its replacement once the rest is Rust

**D31** (keep src/panels.tsx): src/panels.tsx stays in the source language (UI code: keep in the original language). What replaces it in the Rust app, or does it stay outside?

> Keep it outside the Rust app, behind the front door, and decide its replacement once the rest is Rust

**D32** (keep src/playground.tsx): src/playground.tsx stays in the source language (UI code: keep in the original language). What replaces it in the Rust app, or does it stay outside?

> Keep it outside the Rust app, behind the front door, and decide its replacement once the rest is Rust

**D33** (keep src/provider-edit.tsx): src/provider-edit.tsx stays in the source language (UI code: keep in the original language). What replaces it in the Rust app, or does it stay outside?

> Keep it outside the Rust app, behind the front door, and decide its replacement once the rest is Rust

**D34** (keep src/provider-routes.tsx): src/provider-routes.tsx stays in the source language (UI code: keep in the original language). What replaces it in the Rust app, or does it stay outside?

> Keep it outside the Rust app, behind the front door, and decide its replacement once the rest is Rust

**D35** (keep src/proxy-lists.tsx): src/proxy-lists.tsx stays in the source language (UI code: keep in the original language). What replaces it in the Rust app, or does it stay outside?

> Keep it outside the Rust app, behind the front door, and decide its replacement once the rest is Rust

**D36** (keep src/psiphon.tsx): src/psiphon.tsx stays in the source language (UI code: keep in the original language). What replaces it in the Rust app, or does it stay outside?

> Keep it outside the Rust app, behind the front door, and decide its replacement once the rest is Rust

**D37** (keep src/recovery.tsx): src/recovery.tsx stays in the source language (UI code: keep in the original language). What replaces it in the Rust app, or does it stay outside?

> Keep it outside the Rust app, behind the front door, and decide its replacement once the rest is Rust

**D38** (keep src/relay-deploy.tsx): src/relay-deploy.tsx stays in the source language (UI code: keep in the original language). What replaces it in the Rust app, or does it stay outside?

> Keep it outside the Rust app, behind the front door, and decide its replacement once the rest is Rust

**D39** (keep src/relay-manage.tsx): src/relay-manage.tsx stays in the source language (UI code: keep in the original language). What replaces it in the Rust app, or does it stay outside?

> Keep it outside the Rust app, behind the front door, and decide its replacement once the rest is Rust

**D40** (keep src/route-preview.tsx): src/route-preview.tsx stays in the source language (UI code: keep in the original language). What replaces it in the Rust app, or does it stay outside?

> Keep it outside the Rust app, behind the front door, and decide its replacement once the rest is Rust

**D41** (keep src/route-test.tsx): src/route-test.tsx stays in the source language (UI code: keep in the original language). What replaces it in the Rust app, or does it stay outside?

> Keep it outside the Rust app, behind the front door, and decide its replacement once the rest is Rust

**D42** (keep src/routing-map.tsx): src/routing-map.tsx stays in the source language (UI code: keep in the original language). What replaces it in the Rust app, or does it stay outside?

> Keep it outside the Rust app, behind the front door, and decide its replacement once the rest is Rust

**D43** (keep src/routing-policy.tsx): src/routing-policy.tsx stays in the source language (UI code: keep in the original language). What replaces it in the Rust app, or does it stay outside?

> Keep it outside the Rust app, behind the front door, and decide its replacement once the rest is Rust

**D44** (keep src/surfshark.tsx): src/surfshark.tsx stays in the source language (UI code: keep in the original language). What replaces it in the Rust app, or does it stay outside?

> Keep it outside the Rust app, behind the front door, and decide its replacement once the rest is Rust

**D45** (keep src/ui.tsx): src/ui.tsx stays in the source language (UI code: keep in the original language). What replaces it in the Rust app, or does it stay outside?

> Keep it outside the Rust app, behind the front door, and decide its replacement once the rest is Rust

**D46** (keep src/updates.tsx): src/updates.tsx stays in the source language (UI code: keep in the original language). What replaces it in the Rust app, or does it stay outside?

> Keep it outside the Rust app, behind the front door, and decide its replacement once the rest is Rust

**D47** (keep src/usage.tsx): src/usage.tsx stays in the source language (UI code: keep in the original language). What replaces it in the Rust app, or does it stay outside?

> Keep it outside the Rust app, behind the front door, and decide its replacement once the rest is Rust

**D48** (keep src/zai-accounts.tsx): src/zai-accounts.tsx stays in the source language (UI code: keep in the original language). What replaces it in the Rust app, or does it stay outside?

> Keep it outside the Rust app, behind the front door, and decide its replacement once the rest is Rust

**D49** (keep src/zai-area.tsx): src/zai-area.tsx stays in the source language (UI code: keep in the original language). What replaces it in the Rust app, or does it stay outside?

> Keep it outside the Rust app, behind the front door, and decide its replacement once the rest is Rust

**D50** (keep src/zai-captcha-cards.tsx): src/zai-captcha-cards.tsx stays in the source language (UI code: keep in the original language). What replaces it in the Rust app, or does it stay outside?

> Keep it outside the Rust app, behind the front door, and decide its replacement once the rest is Rust

**D51** (keep src/zai-claims.tsx): src/zai-claims.tsx stays in the source language (UI code: keep in the original language). What replaces it in the Rust app, or does it stay outside?

> Keep it outside the Rust app, behind the front door, and decide its replacement once the rest is Rust

**D52** (keep src/zai-generator.tsx): src/zai-generator.tsx stays in the source language (UI code: keep in the original language). What replaces it in the Rust app, or does it stay outside?

> Keep it outside the Rust app, behind the front door, and decide its replacement once the rest is Rust

**D53** (keep src/zai-mail.tsx): src/zai-mail.tsx stays in the source language (UI code: keep in the original language). What replaces it in the Rust app, or does it stay outside?

> Keep it outside the Rust app, behind the front door, and decide its replacement once the rest is Rust

**D54** (keep src/zai-reasoning.tsx): src/zai-reasoning.tsx stays in the source language (UI code: keep in the original language). What replaces it in the Rust app, or does it stay outside?

> Keep it outside the Rust app, behind the front door, and decide its replacement once the rest is Rust

**D55** (blocked vendor/bridge/server.js): vendor/bridge/server.js is blocked: Uses dynamic code (eval, code built at runtime or computed imports). Rework that part in Rust, or keep the unit outside?

> Research the blocker first; then port it with the piece that uses it

**D56** (blocked vendor/captcha-mint/captcha-happy.ts): vendor/captcha-mint/captcha-happy.ts is blocked: Uses dynamic code (eval, code built at runtime or computed imports). Rework that part in Rust, or keep the unit outside?

> Research the blocker first; then port it with the piece that uses it

**D57** (dependency lucide-react): Which crate replaces lucide-react (used by 46 units)?

> Research it against primary sources into rust/research/lucide-react.md before porting what uses it

**D58** (dependency @playwright/test): Which crate replaces @playwright/test (used by 2 units)?

> Research it against primary sources into rust/research/@playwright-test.md before porting what uses it

**D59** (dependency happy-dom): Which crate replaces happy-dom (used by 2 units)?

> Research it against primary sources into rust/research/happy-dom.md before porting what uses it

**D60** (dependency @fontsource/barlow): Which crate replaces @fontsource/barlow (used by 1 unit)?

> Research it against primary sources into rust/research/@fontsource-barlow.md before porting what uses it

**D61** (dependency @fontsource/barlow-condensed): Which crate replaces @fontsource/barlow-condensed (used by 1 unit)?

> Research it against primary sources into rust/research/@fontsource-barlow-condensed.md before porting what uses it

**D62** (dependency @fontsource/doto): Which crate replaces @fontsource/doto (used by 1 unit)?

> Research it against primary sources into rust/research/@fontsource-doto.md before porting what uses it

**D63** (dependency electron): Which crate replaces electron (used by 1 unit)?

> Research it against primary sources into rust/research/electron.md before porting what uses it

**D64** (dependency original-fs): Which crate replaces original-fs (used by 1 unit)?

> Research it against primary sources into rust/research/original-fs.md before porting what uses it

**D65** (dependency react-dom): Which crate replaces react-dom (used by 1 unit)?

> Research it against primary sources into rust/research/react-dom.md before porting what uses it

