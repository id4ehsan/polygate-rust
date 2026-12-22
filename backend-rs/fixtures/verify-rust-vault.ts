// Reverse-direction check: the ORIGINAL Bun code opens a vault written by
// the Rust crate. Run with POLYGATE_STATE pointing at the Rust-written dir
// (see examples/write_fixture_state.rs) and POLYGATE_READ_ONLY_STATE=1 so
// nothing is rewritten. Prints the fixture marker; throws if unreadable.
const state = await import('../../../original/backend/state.ts');
console.log(JSON.stringify({
  fixtureMarker: (state.settings as any).fixtureMarker,
  timeoutMs: state.settings.timeoutMs,
  providerIds: state.settings.providers.map((p: any) => p.id),
  keyIds: state.settings.keys.map((k: any) => k.id),
}));
