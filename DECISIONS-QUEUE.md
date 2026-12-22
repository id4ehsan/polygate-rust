# Polygate Rust/Tauri — decisions queue for Bob

Prepared 2026-12-13. Nothing here is assumed; the port currently
behaves as the "today" line in each section. Answer in one pass by
replying with the option letters (e.g. `1A 2B 3C 4A 5A 6B 7A`), or
override any recommendation. Estimates are from `rust/research/*.md`
and HANDOFF checkpoints; effort is engineering time, not elapsed
calendar time, and excludes live-test time in LIVE-TEST-PLAN.md.

---

## 1. Captcha backend (blocks captcha solve/mint)

**Resolved 2026-12-19 (ADR-021):** Bob chose chromiumoxide
(option 1A variant: runtime-downloaded pinned Chrome-for-Testing,
not bundled — no redistribution grant) after both spikes;
turbo-dom no-go primary, happy-dom sidecar rejected. Live solve
B1 remains mandatory. Historical options below.

| Option | What it means | Effort / cost | Risk |
| --- | --- | --- | --- |
| **1A. Bundle/find Chromium + CDP backend** | Ship or locate Chromium (~150–300 MB per platform), drive via chromiumoxide/CDP behind the existing `CaptchaBackend` trait | Spike + integration: ~2–4 wk; +150–300 MB download per platform; live solve test mandatory | Fingerprint may differ from happy-dom path; solve rate unproven until live test |
| 1B. Fund JS-engine + DOM build | Embed a JS engine (e.g. rquickjs-class) and build the DOM/network surface captcha-happy uses | Months; effectively a mini-browser | Highest fidelity risk; research explicitly advised against hand-rolling |
| 1C. Keep happy-dom JS sidecar | Permanent exception to ADR-016 for this unit; Rust supervises the JS solver as today | Days to wire/supervise properly; keeps Bun/Node dependency for this feature | Contradicts port-everything; sidecar must be packaged/updated |
| 1D. Drop captcha-dependent features | Claims/mint features that need solves stay 501 permanently | Zero | Feature loss vs original |

**Recommended default: 1A**, time-boxed spike first (prove one live
solve in real Chromium before committing to bundling). If the spike
fails, fall back to 1C rather than 1B.

## 2. Updater signing key + flavour (blocks update install, Windows portable)

Today: update *check* works; install is `canInstall:false` always.
Windows portable exe + PowerShell swap has no Tauri equivalent.
Research: `research/tauri-sidecars-updater.md` (tauri-plugin-updater
2.14.1, Ed25519, AppImage self-update on Linux, tarball
check-only/manual).

| Option | What it means | Effort / cost | Risk |
| --- | --- | --- | --- |
| **2A. tauri-plugin-updater + Ed25519, Bob holds key** | Generate keypair, Bob custodies private key (offline/password manager), public key in app, signed GitHub-Releases-style JSON endpoint; Linux AppImage self-updates, tarball manual; Windows NSIS/MSI installer replaces portable swap | ~1 wk incl. release pipeline; key ceremony is Bob's time | Lost key = no future updates for installed base; must decide before first public release |
| 2B. Same, but key held in CI secrets | Faster releases | ~1 wk | CI compromise = signed malicious update |
| 2C. No auto-update | Check-only + manual download forever; keep portable-style zip | Days | Users strand on old versions; security fixes slow |
| 2D. Keep PowerShell swap on Windows only | Custom updater outside Tauri plugin | ~1–2 wk + ongoing | Two update systems to maintain/test |

**Recommended default: 2A.** Also confirm: GitHub Releases as the
update endpoint, and NSIS vs MSI for Windows (NSIS is the usual
Tauri default).

Windows exe signing (2026-12-13): Bob asked to sign and suggested
letsencrypt.org. LE cannot be used — it issues TLS server
certificates (serverAuth EKU) for domains, not code-signing
certificates (codeSigning EKU); Windows/SmartScreen will not accept
an LE cert for .exe signing. Interim: all Windows exe/NSIS setup
are self-signed Authenticode + DigiCert timestamp (verify ok vs
shipped `release/Polygate-self-signed-codesign.cer`; private key in
`rust/release-signing/`, not in artifacts). Self-signed is NOT
CA-trusted; SmartScreen still warns. Real options, no purchase
without Bob: OV CA cert (identity validation, token/HSM,
reputation builds), EV cert (stricter, immediate SmartScreen
reputation, pricier), Microsoft Azure Trusted Signing
(subscription + identity validation, cloud signing), SignPath
Foundation (free for qualifying OSS, application/approval).
Re-signing with a real credential replaces the self-signed
signature; updater install decision above is unchanged.

Eligibility checked 2026-12-13 (SignPath terms,
https://signpath.org/terms.html; Microsoft Artifact Signing docs):
- **SignPath Foundation (free): possible but not a sure thing.**
  Polygate passes the easy gates (AGPL-3.0-only is OSI-approved,
  actively developed, already released). The hard gates: (1) the
  signing team must own the source repository and sign only
  artifacts built verifiably from that source in CI — the Rust
  port would need to live in the public repo with a CI release
  workflow, not be built locally; (2) no proprietary components
  in the signed package (system libraries excepted) — bundled
  third-party binaries (Psiphon/WARP helpers, WebView2Loader)
  would need auditing/exclusion; (3) "no hacking tools" — no
  features designed to circumvent security measures. Polygate's
  captcha minting, pooled-account routing and Psiphon/WARP exits
  could be read that way by a reviewer, and acceptance is
  discretionary with a "verifiable reputation" requirement.
  Also required: MFA for all team members, author/reviewer/
  approver roles, manual approval per release, and a "Code
  signing policy" + privacy statement on the project page.
  Publisher name shown would be "SignPath Foundation".
- **Azure Artifact Signing (ex-Trusted Signing, ~$9.99/mo):**
  publicly trusted certs only for organizations in US/CA/EU/UK/
  AU/NZ/JP/KR/SG/CH/NO/IL, and individual developers in US/CA
  only, with paid Azure subscription + identity validation.
  If neither applies, this route is closed.
- **OV/EV CA cert:** the remaining generally-available route;
  paid, identity validation, token/HSM for the key, SmartScreen
  reputation builds over downloads (EV faster).
- **Keep self-signed:** fine for Bob's own machines (import the
  .cer) + published SHA256SUMS; SmartScreen warns everyone else.

## 3. Sidecar exceptions vs funding (Psiphon / OpenCode / WARP)

**Resolved 2026-12-19:** Bob chose sidecar exceptions for all
three — Psiphon ADR-018, OpenCode ADR-019, WARP via Aether
ADR-020 (replacing usque; `research/aether.md`). Live tests
B2/B3/B4 remain mandatory. Historical options below.

### 3a. Psiphon
| Option | Effort | Risk |
| --- | --- | --- |
| **3a-A. Keep official Psiphon sidecar (ADR-016 exception)** | Days (packaging/supervision) | i686 Windows binary, no Linux arm64; GPL-3.0 obligations on distribution |
| 3a-B. Drop the Psiphon route | Days (UI/docs removal) | Feature loss where Psiphon matters most |
| 3a-C. Fund SSH-only subset | 6–12 wk | Likely blocked exactly where Psiphon is needed; forked TLS/QUIC fingerprinting not reproduced; parity is person-years |

**Recommended: 3a-A.** Reimplementation verdict was
do-not-reimplement with evidence; ADR-016 is unsatisfiable for
Psiphon as scoped.

### 3b. OpenCode agent core
| Option | Effort | Risk |
| --- | --- | --- |
| **3b-A. Keep pinned OpenCode 2.3.0 sidecar (exception), native later if funded** | Days; ~250 MB runtime download as today | External dependency, version pinning |
| 3b-B. Fund native agent core to parity | 4–8 months | Prompt/tool-text licensing, session migration, behaviour drift |
| 3b-C. Drop agent features | Days | Major feature loss |

**Recommended: 3b-A** now; revisit 3b-B only with a dedicated budget.

### 3c. WARP / usque MASQUE data plane
| Option | Effort | Risk |
| --- | --- | --- |
| **3c-A. 2–3 day rama-masque spike, then decide** | 2–3 days | Spike may prove dialect infeasible — that's the point |
| 3c-B. Fund full implementation blind | 6–11 wk | Cloudflare dialect (`cf-connect-ip`, mTLS, SPKI pinning) unverified live; patched usque ≠ stock |
| 3c-C. Keep Go usque helper as data plane (exception) | Days | External binary remains |

**Recommended: 3c-A**, then 3c-B or 3c-C with spike evidence.

## 4. gotatun licence (wireproxy alternative)

Today: boringtun 0.7.1 (BSD-3) + smoltcp netstack implemented and
offline-tested; gotatun not adopted. Live Surfshark test still
mandatory either way (LIVE-TEST-PLAN A14).

| Option | Effort | Risk |
| --- | --- | --- |
| **4A. Stay on boringtun (BSD-3)** | Zero; already done | None known; performance adequate for proxy use |
| 4B. Switch to gotatun (MPL-2.0) | Days–1 wk re-integration + retest | MPL-2.0 file-level copyleft obligations in an AGPL-3.0 app; legal review is Bob's call |

**Recommended: 4A.** No functional need to switch before live test
results exist.

## 5. [[size]] gate approvals (paperwork, code already runs)

Today: gates fail size-only; no waiver written by agents for these.
Precedent: proxy 6.2x and api.ts 5.9x approved by Bob under ADR-015.

| Unit | Size | Why large |
| --- | --- | --- |
| identity-rs | 3.5x | 45/45 exports incl. cutover network/CSPRNG code |
| token-budget-rs | 4.6x | Includes identity dependency |
| agent-logic-rs | 7.7x | 47 adapter exports, wasm+napi sharing |

| Option | Effort | Risk |
| --- | --- | --- |
| **5A. Approve all three [[size]] allowances** (record in obligations-decisions.toml citing this decision) | Minutes | None functional; size gate is a bloat guard, diffs are exact (1092/1092, 386/386, 4,893 cases) |
| 5B. Approve identity/token-budget only; shrink agent-logic | Days–weeks of golfing | Risks behaviour drift for no user benefit |
| 5C. Reject; shrink all | Weeks | Same, larger |

**Recommended: 5A.**

## 6. MCP transport strictness

Today: own axum router preserving original batch/lax-session
behaviour; rmcp 3.13.0 hand-written `ServerHandler`; legacy SSE
hand-rolled. Research: `research/mcp.md`.

| Option | Effort | Risk |
| --- | --- | --- |
| **6A. Keep batch/lax (original parity)** | Zero | Non-strict vs MCP spec; strict clients might still work — test in A5/A21 |
| 6B. Switch to strict `StreamableHttpService` | ~1 wk + client retest | Breaks clients relying on lax/batch behaviour; diverges from original |

**Recommended: 6A** unless a real client fails A5/A21.

## 7. Obligations: 2,778 uncovered (1,380 exports, 164 env vars, 1,234 error paths)

Today: uncovered and not waived. Replay covers the 136-case recorded
surface; unit diffs cover ported units. Obligations are the long
tail with no recorded case.

| Option | Effort | Risk |
| --- | --- | --- |
| 7A. Item-by-item review with Bob (original instruction) | Many sessions; slowest | Lowest risk; blocks any "fully verified" claim meanwhile |
| **7B. Risk-tiered triage: review exports + env vars fully, sample error paths, waive rest in writing** | ~2–4 sessions | Residual unverified tail, explicitly accepted |
| 7C. Blanket-waive all | Minutes | Unverified behaviour ships silently — not recommended |
| 7D. Record more cases to cover them mechanically | Weeks of harness work | Generated cases may not reflect real usage |

**Recommended: 7B**, with the waived set listed in
obligations-decisions.toml so the acceptance is auditable. Until
then, no "port complete / fully verified" claim should be made.

## 8. Smaller documented gaps (confirm priority, no decision needed to proceed)

Deep pool tests, socket peer IP/ConnectInfo, free-provider true
incremental SSE (server-rs streaming core), relay request-cancel
cleanup, xtask docker/UI webdriver executors (~1 wk), localeCompare
UCA approximation in agent-logic. Default: fix in that order after
live-test results, unless Bob reprioritises.

---

### One-pass answer template

```
1: A (spike first)   2: A (I hold key, GitHub Releases, NSIS)
3a: A   3b: A   3c: A (spike)
4: A    5: A    6: A    7: B
Notes/overrides:
```

## 9. 0.8.0-beta.3 follow-ups (2026-12-19, no decision assumed)

- Generation-accounting settlement for WorkBuddy/QwenWork/Freebuff:
  no Rust gateway hook yet (usage = pool lastUsed/status only).
  Port `accounting.before/failed` settlement or accept reduced
  per-account usage accuracy for the new providers?
- Windows startup toggle: implemented, unproven on Windows
  (LIVE-TEST-PLAN A29). MSI: not produced (NSIS only); existing
  MSI installs need manual uninstall — accept or fund MSI bundle?
- Upstream is a beta (0.8.0-beta.3, ea0ef58); tracking further
  upstream betas vs freezing until 0.8.0 stable is Bob's call.
- Issues #13/#15/#16 fixes are folded in as deliberate deviations
  (ADR-022, Bob-approved 2026-12-19). No decision needed unless
  live tests (A26–A29) show the reported fingerprints are wrong;
  other #15 items (machine-id guard, gpt-oss-120b filter) folded
  in 2026-12-20; broader Z.ai header alignment folded in
  2026-12-20 (later, ADR-022 amendment) — live evidence still
  needed (A30/A31), no decision pending.
