# axum SSE / streaming / backpressure — Polygate Rust+Tauri port

Scope: ADR-006 (accepted 2026-12-12, `rust/DECISIONS.md`): tokio + axum + reqwest;
SSE via axum streaming bodies; disconnect cancellation via `tokio::select!` on the
request's abort signal, mirroring `backend/serve.ts` over `Bun.serve`. The `Bun.serve`
adapter itself is deleted, not ported — but its observable behaviour is a recorded case.

Sources checked 2026-12-12. Original code is the reference copy at
`~/workspace/polygate-port/original/` (v0.7.2). Crate claims cite the crate's own docs
(docs.rs / tokio.rs). Anything not verified from a primary source is marked
**UNVERIFIED** in §5.

## 1. What Bun does today (the behaviour to reproduce)

### 1.1 The server adapter — `backend/serve.ts` (64 lines, the whole file)

- `Bun.serve({ port, hostname, idleTimeout: 0, … })` with a `fetch(request, bun)`
  handler. `idleTimeout: 0` disables Bun's idle timeout — long SSE streams are never
  cut off by the server.
- Disconnect is observed **only** through `request.signal` (the Fetch `AbortSignal`):
  the file's header comment states "Bun's node:http server never emits 'close' when a
  client disconnects, so cancelled requests kept running upstream. Bun.serve reports
  disconnects through request.signal". On abort: `destroy(undefined, true)` closes the
  response stream, emits `'close'` on the fake `ServerResponse`, and calls
  `req.destroy()`.
- Response streaming is a `ReadableStream<Uint8Array>` with
  `new ByteLengthQueuingStrategy({ highWaterMark: 64 * 1024 })` — i.e. a **64 KiB**
  downstream buffer. `res.write()` enqueues and returns `desiredSize > 0`; when the
  queue is full it sets `writableNeedDrain = true` and returns `false`, and the
  stream's `pull()` callback emits `'drain'` when `desiredSize > 0` again.
  `res.end()` enqueues a final chunk and closes the controller.

### 1.2 Disconnect → upstream cancel — `backend/gateway.ts` (`inference()`)

- A per-request `AbortController` (`controller`) is created; `(req as any).signal =
  controller.signal` is installed so downstream code sees it.
- `res.on('close', cancel)` where `cancel` aborts the controller with
  `GatewayError('Client disconnected', 499, 'client_closed_request')` — but only
  `if (!res.writableEnded)`, so a normal finish is not reported as a cancel.
- The controller's signal is passed to **every** upstream call (`providerChat(…,
  controller.signal, …)`), so a disconnect aborts the in-flight `fetch` to the
  provider. There are two further timers on the same controller: a first-byte deadline
  (`settings.timeoutMs`, default 120 000 ms) and, once streaming starts, an idle timer
  (same duration, re-armed on every chunk) plus a 1-hour absolute ceiling.
- After the upstream answer starts, the pipe is:
  `lfBody(upstream).body.pipeThrough(TransformStream)` → `source.pipeTo(observer.writable,
  { signal: pipeController.signal })`, and `observer.readable` is piped through a
  transform that throws `controller.signal.reason` if aborted. In the `finally` block,
  `pipeController.abort()` runs — and the comment is explicit: "A relay may stop
  reading before the source closes. Never hold admission waiting for that abandoned
  source." If the pipe finished, the code awaits it; otherwise it aborts it.
- The request is recorded with status 499 when cancelled (`gateway.ts` catch/finally).

### 1.3 Backpressure — `vendor/protocols/adapters.mjs` (`relayFlow`, `relayStream`)

`backend/protocols.ts:62` `stream()` delegates to `adapters.relayStream` (chat),
`relayAnthropicStream` / `relayChatAsResponsesStream` (other protocols). The shared
pump is `relayFlow(req, res, cancel, options)`:

- **One pump owns all writes.** `write(chunk)` returns a promise that resolves only
  when the chunk is accepted *or* the socket drains (`res.write()` returning `false`
  waits for `'drain'`). While waiting it calls `options.onBackpressure?.(true)`; on
  drain it calls `onBackpressure?.(false)`.
- The gateway wires that callback to pause its idle timer
  (`gateway.ts`: `onBackpressure(waiting) { backpressured = waiting; if (waiting)
  clearTimeout(idle); else if (firstAt) armIdle(); }`) — a slow client must not be
  mistaken for a stalled upstream.
- **Stall wall:** `read(next)` races the upstream read against a `timeoutMs` timer
  (default `settings.timeoutMs`); on expiry it aborts with "upstream stalled past the
  relay wall". A write that cannot drain within `timeoutMs` (1 000 ms for the terminal
  error chunk) fails with "Downstream stopped reading" and aborts the source.
- **Cancel propagation:** `res` `'close'`/`'finish'`/`'error'` and `req.signal`
  `'abort'` all call `stop()`, which aborts the internal controller and calls
  `cancel()` — the upstream `reader.cancel()`. The pump's `finally` always disposes
  listeners and cancels the source.
- **Mid-cut rule:** if the upstream closes without a finish chunk or `[DONE]`,
  `relayStream` throws "upstream stream ended mid-reply" and sends an in-band error
  event (`data: {"error": …}\n\ndata: [DONE]\n\n`) before ending — a truncated answer
  is never presented as a successful empty turn. `gateway.ts` enforces the same rule
  independently (`!ended` → 502 "Upstream stream ended before a terminal event").

### 1.4 SSE framing — `backend/protocols.ts` + `backend/gateway.ts`

- `observeSse`: splits the byte stream on `\n\n` (after normalising `\r\n` → `\n`),
  takes only lines starting with `data:`, strips one leading space, joins multi-line
  `data:` payloads with `\n`; an unterminated final event is flushed at end of stream.
  `[DONE]` sets `done`/`ended`. Per-choice `finish_reason` tracking decides
  completeness when `n > 1`.
- `lfBody`: if `content-type` is `text/event-stream`, pipes the body through an
  LF-framing transform that converts CRLF → LF (including a CR held across chunk
  boundaries) — downstream parsers only ever see `\n`.
- `relayStream` writes headers `content-type: <upstream's, or text/event-stream>`,
  `cache-control: no-cache`, `connection: keep-alive`, status 200.
- `jsonAsStream` (`gateway.ts`): a non-streaming upstream JSON answer is re-framed as
  SSE — one `data: {…chunk…}\n\n` per choice (+ a usage frame), then
  `data: [DONE]\n\n` iff every choice finished.
- Tests that pin this behaviour: `tests/sse-framing.test.ts`,
  `tests/stream-backpressure.test.ts` (backpressure + close/error/abort while
  backpressured cancels the source and settles), `tests/stream-timeout-error.test.ts`,
  `tests/stream-idle-wall.test.ts`.

## 2. What axum / tokio / reqwest provide (primary sources)

| Need | Source (checked 2026-12-12) | What it establishes |
|---|---|---|
| SSE response type | axum 0.8.3, `axum::response::sse` — https://docs.rs/crate/axum/0.8.3/source/src/response/sse.rs | `Sse::new(stream)` where the stream yields `Result<Event, E>`; `Sse::keep_alive(KeepAlive)`. `IntoResponse` sets `content-type: text/event-stream` and `cache-control: no-cache`. (It does **not** set `connection: keep-alive` — see trap T5.) |
| SSE event format | axum 0.8.3, `Event` — https://docs.rs/axum/0.8.3/axum/response/sse/struct.Event.html | `Event::data()` writes `data: <content>`; "Newlines in `data` will automatically be broken across `data: ` fields"; **panics if `data` contains any carriage returns**; `data`/`json_data` may each be called only once per event; `event()`, `id()`, `retry()`, `comment()` set the other fields. `json_data()` serialises as unformatted JSON. |
| Backpressure model | axum 0.8.3 `SseBody` impl in the same `sse.rs` source | The body is polled by hyper: `poll_frame` polls the inner stream (`poll_next`) and only then yields bytes. The stream is **not** polled while hyper is not asking — that is the backpressure mechanism: a slow client stalls `poll_next`, which stalls the upstream `Stream`. There is no separate drain callback; backpressure is implicit in `Poll::Pending`. |
| Streaming body | axum 0.8.3, `axum::body::Body` — https://docs.rs/axum/0.8.3/axum/body/struct.Body.html | "The body type used in axum requests and responses", with `http_body_util::BodyExt` (`frame()`, `collect()`, `into_data_stream()`). **UNVERIFIED** here: `Body::from_stream` was not visible on the page opened — confirm its exact path/signature at implementation time before relying on it for non-SSE streaming (see §5). |
| Cancellation by dropping | tokio tutorial, "Select" — https://tokio.rs/tokio/tutorial/select | "Cancellation is performed by dropping a future… If the future is dropped, the operation cannot proceed"; `tokio::select!` "returns when a single computation completes" and "the branch that does not complete is dropped". Losing branches are cancelled at their current `.await`. |
| Upstream streaming | reqwest `Response` — https://docs.rs/reqwest/0.11.12/reqwest/struct.Response.html (representative; pin current version at build time) | `bytes_stream()` "Convert[s] the response into a `Stream` of `Bytes` from the body" (requires the `stream` feature); `chunk()` streams one chunk at a time, returning `None` at end of body. Dropping the `Response`/stream cancels the underlying connection. |
| Idle / no timeout | — | **UNVERIFIED**: no axum/hyper idle-timeout default was verified from a primary source in this session. The original sets `idleTimeout: 0`; the port must check `axum::serve` / hyper defaults at build time and set an explicit equivalent if one exists. |

## 3. Recommended pattern

Do **not** use `axum::response::Sse<Event>` for the gateway's proxy path. `Sse`
re-frames every event (and panics on `\r`), while Polygate must forward upstream
bytes **verbatim** (LF-normalised only) — including the providers' exact chunk
boundaries, `[DONE]`, and in-band error events. Use `Sse` only for endpoints that
originate events server-side (if any); use a raw streaming `Body` for proxying.

Recommended shape for one proxied inference request:

1. **One `CancellationToken` (or `AbortController`-equivalent) per request**, created
   in the handler. Clone it into the upstream reqwest call (reqwest accepts an
   `AbortSignal`-style cancellation only via dropping the future — so race the
   upstream stream against the token with `tokio::select!`, and drop the upstream
   future on the cancel branch).
2. **Drive the pipe as a single `async` task, not a spawned task:** loop
   `tokio::select! { biased; _ = token.cancelled() => break/cancel, chunk =
   upstream.next() => { … } }`. `biased;` matters — without it `select!` polls
   branches in random order (tokio tutorial, §"Syntax"), so a ready chunk could win
   over a pending cancel and emit one more event after disconnect.
3. **Backpressure = don't poll upstream until downstream asks.** Yield each chunk
   from the response `Stream` only when hyper polls it; never `collect()` the body,
   never push chunks into an unbounded `mpsc` channel, never `tokio::spawn` a pump
   that reads ahead of the client. The `SseBody` poll model (§2) already does this
   for `Sse`; for a raw `Body`, the same invariant must hold by construction (the
   response stream's `poll_next` is only called from hyper's `poll_frame`).
   Reproduce the original's `onBackpressure` hook by observing when the stream is
   stalled: while the downstream is not polling, the idle timer must be paused
   (gateway.ts behaviour) — implement this as "arm the idle timeout only around the
   `upstream.next().await`, not around the downstream yield".
4. **Framing as a byte transform in the stream, not a re-serialisation:**
   CRLF→LF normalisation (stateful, holding a trailing CR across chunks, exactly as
   `lfBody` does), plus an SSE event splitter that only *observes* `data:` payloads
   for usage/finish tracking and forwards the original bytes untouched. The observer
   must handle a split `\n\n` across chunks and an unterminated final event
   (`observeSse` semantics).
5. **Termination rules (from §1.3–1.4, all must be kept):** upstream close without
   `[DONE]` / all choices finished → in-band error event + `[DONE]`, then end, and
   record 502; client disconnect → abort upstream (drop its future / cancel token),
   record 499, do **not** await the abandoned upstream body; terminal error chunk
   gets a short drain deadline, not the full idle timeout.
6. **Timeouts:** first-byte deadline = `settings.timeoutMs` (default 120 s); once
   streaming, an idle timer of the same length re-armed on every upstream chunk;
   absolute 1-hour ceiling. All three race the pipe via `tokio::select!` branches
   (or `tokio::time::timeout` / `sleep` futures), each aborting through the same token.

Sketch (illustrative only — not ported code):

```rust
// response stream: polled by hyper; each poll_next pulls at most one upstream chunk
let stream = async_stream::stream! {
    loop {
        tokio::select! {
            biased;
            _ = cancel.cancelled() => break,          // client gone: stop pulling upstream
            _ = idle_deadline.tick() => { /* abort upstream, yield terminal error, break */ }
            chunk = upstream.next() => match chunk {
                Some(Ok(bytes)) => { idle_deadline.reset(); yield Ok(frame(bytes)); }
                Some(Err(e)) => { /* yield in-band error event, break */ }
                None => { /* upstream closed: if !ended, yield error event; break */ }
            },
        }
    }
};
```

## 4. Semantic traps

- **T1 — There is no axum `request.signal`.** Nothing verified in this session shows
  axum exposing a disconnect `AbortSignal` on the request. The disconnect signal must
  be *synthesised*: the response stream future is dropped when hyper stops polling /
  the connection breaks (tokio cancellation-by-dropping, §2), so the cancel token
  must be tripped from the stream's `Drop` (or from a guard) — **not** from a handler
  parameter. **UNVERIFIED**: whether hyper reliably drops the body on disconnect in
  the axum 0.8/hyper 1 stack — a test that disconnects mid-stream and asserts the
  upstream request is aborted is mandatory before cutover.
- **T2 — `Sse<Event>` re-frames and can panic.** `Event::data` panics on `\r` and
  splits newlines into multiple `data:` lines. Upstream bytes forwarded through it
  would change chunk boundaries and could crash the handler on a CR. Only forward
  raw bytes through a raw `Body`; reserve `Sse<Event>` for server-originated events.
- **T3 — `select!` without `biased;` is non-deterministic.** Tokio polls branches in
  random order by default; a cancel and a chunk becoming ready in the same poll can
  resolve either way. The cancel branch must be first with `biased;`.
- **T4 — Dropping a `JoinHandle` does not cancel a spawned task.** If the pump is
  `tokio::spawn`ed, dropping its handle merely detaches it — the upstream fetch keeps
  running (tokio tutorial: cancellation is by dropping the *future*, and a spawned
  task is owned by the runtime). Either keep the pump in the handler future, or hold
  the `JoinHandle` and call `.abort()`, or use a `CancellationToken` the spawned task
  selects on. The original's "never hold admission waiting for that abandoned source"
  also means: on disconnect, abort the pipe *without* awaiting it.
- **T5 — Header parity is not automatic.** axum's `Sse` sets `content-type:
  text/event-stream` and `cache-control: no-cache` (§2). The original also sends
  `connection: keep-alive` and preserves the *upstream's* content-type when present
  (`relayStream`). A raw-`Body` response must set all three headers explicitly, and
  must preserve the upstream status (the gateway currently forces 200 for streams —
  verify against `gateway.ts` per protocol at port time).
- **T6 — `tokio::select!` cancellation is not cleanup.** Dropping the losing branch
  runs destructors but no `finally` block. Anything that must happen on cancel
  (releasing the admission-queue slot, settling token reservations, recording the
  499) must live in an explicit `Drop` guard or in code after the `select!`, not
  inside the cancelled branch.
- **T7 — Idle timer vs. backpressure.** In the original, a backpressured downstream
  pauses the idle timer; a stalled upstream does not. If the Rust port arms one
  timeout around the whole pipe, a slow client looks like a stalled upstream and gets
  cut off at `timeoutMs`. The idle deadline must be re-armed only on upstream
  progress, and suspended while the downstream is not consuming.
- **T8 — `reqwest::bytes_stream` chunk boundaries are transport boundaries.** They
  are not SSE events: one `data:` event may span chunks and one chunk may hold many
  events. The event splitter must be a streaming parser with a carry-over buffer
  (`observeSse` semantics), never `chunk → event` 1:1.
- **T9 — Keep-alive behaviour.** `Sse::keep_alive` sends periodic `:` comments.
  The original sends no keep-alive comments. Do not enable it for proxied streams
  unless a replay case requires it — a comment byte changes the wire bytes.
- **T10 — The 1-hour ceiling and the first-byte deadline are different timers.**
  The first-byte timer is cancelled when streaming starts; the ceiling is not. A
  single `timeout(timeoutMs)` around the handler would cut off long legitimate
  streams.

## 5. What could NOT be verified from a primary source (do not assume)

1. No axum/hyper documentation was found in this session for a request-abort signal
   or for hyper dropping the response body on client disconnect (trap T1). The
   recommended Drop-guard/token design rests on tokio's documented
   cancellation-by-dropping, not on an axum API — confirm with a disconnect test.
2. `axum::body::Body::from_stream` — existence/signature not confirmed from the
   `Body` docs page opened (§2). Confirm before using; the fallback is returning the
   stream via `Sse` (wrong framing — see T2) or via `http_body_util::StreamBody`,
   whose docs also need checking.
3. axum/hyper default idle/timeout behaviour for `axum::serve` (the original sets
   Bun `idleTimeout: 0`). No primary source checked.
4. reqwest version to pin, and whether its `stream` feature is default-off in that
   version — the docs page used was for 0.11.12 as returned by search; pin the
   current 0.12 line at build time and re-verify `bytes_stream`.
5. Whether hyper 1 propagates backpressure from `poll_frame` to the TCP
   `WINDOW_UPDATE` for HTTP/2 (relevant only if the gateway ever serves HTTP/2;
   today it is HTTP/1.1 on loopback — the original's `connection: keep-alive`
   header implies HTTP/1.1).

## 6. Sources

- Original (read-only reference): `backend/serve.ts` (whole file — disconnect via
  `request.signal`, 64 KiB `ByteLengthQueuingStrategy`); `backend/gateway.ts`
  (`inference()`: controller, 499 cancel, timers, `pipeTo`/`pipeController`,
  `jsonAsStream`); `backend/protocols.ts` (`observeSse`, `lfBody`, `stream()`);
  `backend/cancel.ts` (dashboard-request cancel signal, `AbortSignal.any`);
  `vendor/protocols/adapters.mjs` (`relayFlow`, `relayStream`, `collectChatCompletion`);
  `tests/stream-backpressure.test.ts`, `tests/sse-framing.test.ts`,
  `tests/stream-idle-wall.test.ts`, `tests/stream-timeout-error.test.ts`.
  Polygate v0.7.2.
- axum 0.8.3, `response::sse` source: https://docs.rs/crate/axum/0.8.3/source/src/response/sse.rs
- axum 0.8.3, `Event`: https://docs.rs/axum/0.8.3/axum/response/sse/struct.Event.html
- axum 0.8.3, `body::Body`: https://docs.rs/axum/0.8.3/axum/body/struct.Body.html
- tokio tutorial, "Select" (cancellation by dropping; `select!` drops losing
  branches; random poll order): https://tokio.rs/tokio/tutorial/select
- reqwest `Response::bytes_stream` / `chunk` (stream feature):
  https://docs.rs/reqwest/0.11.12/reqwest/struct.Response.html

## 7. Recommendation

**Proxy SSE as a raw streaming `Body`, not `axum::response::Sse<Event>`.** Drive one
in-handler pump loop with `tokio::select! { biased; }` over (a) a per-request
cancellation token tripped when the response stream is dropped, (b) the first-byte /
idle / 1-hour timers, and (c) `reqwest::Response::bytes_stream()`. Forward upstream
bytes verbatim after stateful CRLF→LF normalisation; observe (never re-serialise)
`data:` events for usage/finish tracking; keep the original's termination rules
(truncated stream → in-band error + `[DONE]` + 502; disconnect → abort upstream +
499, never await the abandoned source). Before cutover, add the disconnect test
(T1) and the backpressure test from `tests/stream-backpressure.test.ts` as replay
cases — those two behaviours are the ones axum does not hand you for free.
