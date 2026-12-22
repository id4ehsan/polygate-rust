# happy-dom replacement — companion note

Checked 2026-12-12. The full analysis lives in
`blocked-units.md` (§2 and §3); this file exists because the task asked for a
short companion if the happy-dom question needed its own treatment. It does:
the answer ("no Rust equivalent exists") is a load-bearing claim for ADR-008
and deserves to stand alone.

## What happy-dom is

happy-dom is "a JavaScript implementation of a web browser without its
graphical user interface", whose goal is "to emulate enough of a web browser
to be useful for testing, scraping web sites and server-side rendering".
Source: https://github.com/capricorn86/happy-dom (README).
Polygate uses `happy-dom@^20.11.6` (`vendor/captcha-mint/package.json`) and
specifically the `GlobalWindow` class, which "evaluates document scripts in
the global scope rather than in a Node.js VM context"
(source: https://github.com/capricorn86/happy-dom/wiki/GlobalWindow).
Since v20, JavaScript evaluation is **disabled by default** and must be
enabled explicitly with `settings: { enableJavaScriptEvaluation: true }`
(verified against happy-dom@20.14.0, 2026-09-07:
https://pmcp.build/skills/happy-dom/20/).

So "happy-dom" in this codebase means three things at once: a JS engine, a
DOM implementation, and browser networking/events (fetch/XHR, timers, cookies,
`document.write`, synthetic events). The solver (`captcha-happy.ts`, 2,471
lines) needs all three simultaneously, because its job is to run Aliyun's
remote SDK + rotating `pe.*`/FeiLin bundles and convince their risk engine a
real browser is present.

## Why there is no Rust equivalent

No Rust crate provides JS engine + DOM + browser networking/events together:

- **JS engine only:** `rquickjs-core` 0.8.1 — "high level bindings [to] the
  QuickJS JavaScript engine … supports the *ES2020* specification"
  (https://docs.rs/crate/rquickjs-core/0.8.1). No DOM, no fetch, no timers.
  Pure-Rust `quickjs` 0.16.0 is slower (0.04×–0.18× the C reference) and a
  bare `Context` has no `setTimeout`
  (https://docs.rs/quickjs-pure/latest/quickjs/).
- **HTML parsing only:** `html5ever` parses HTML into a tree. It does not run
  scripts. As the Rust users forum puts it: "To get DOM with JavaScript
  support … you need a full web browser"
  (https://users.rust-lang.org/t/getting-a-web-pages-final-html-with-rust/19309/2).
- **Real browser only:** `chromiumoxide` 0.8.0 drives Chromium over CDP
  ("drive/launch a Chromium or Chrome (potentially headless) browser",
  https://docs.rs/crate/chromiumoxide/0.8.0/source/README.md). That is a
  whole browser binary, not an embeddable DOM library — and it changes the
  fingerprint the risk engine sees, which is unverified against Aliyun.

Rebuilding the missing two legs on top of `rquickjs` + `html5ever` is
re-implementing happy-dom, with an adversarial third-party risk engine as the
conformance test. That is a project, not a port.

## Recommendation (same as `blocked-units.md` §4)

1. **Keep happy-dom as a JS sidecar** (Bun/Node process beside the Tauri
   binary) for Wave 3; port only the explicit registries around it.
2. **Time-boxed spike of headless Chromium via `chromiumoxide`** to test
   whether Aliyun solves succeed in a real browser; if it fails, the sidecar
   is the answer.
3. Do not start a hand-rolled Rust DOM + JS-engine rebuild without a separate
   explicit decision.

## Sources

See `blocked-units.md` § "Sources" for the full list; the primary sources
for this note are the happy-dom repo README and `GlobalWindow` wiki page,
the `chromiumoxide` 0.8.0 docs.rs README, `rquickjs-core` 0.8.1 docs.rs, the
pure-Rust `quickjs` docs.rs page, and the Rust users forum thread on
`html5ever` linked above — all checked 2026-12-12.
