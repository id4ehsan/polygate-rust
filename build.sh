#!/bin/sh
# Build Polygate from source (Linux x86_64) - layout like shipped tarball.
# Produces ./out/ backend-rs, polygate-desktop, ui/, psiphon/,
# agent/2.7.0/ (OpenCode), aether/linux-x86_64/ (+pt/). Unsigned.
# Prerequisites: Rust (rustup), Bun or Node, WebKitGTK dev libs
# (libwebkit2gtk-4.1-dev libgtk-3-dev libayatana-appindicator3-dev),
# curl, tar, sha256sum.
set -eu
cd "$(dirname "$0")"
export PATH="$HOME/.cargo/bin:$PATH"
command -v cargo >/dev/null || { echo "cargo not found: install Rust via https://rustup.rs" >&2; exit 1; }
command -v rustup >/dev/null || { echo "rustup not found: install Rust via https://rustup.rs (rustup is required so this script can auto-install the host target)" >&2; exit 1; }
host_target=$(rustc -vV | sed -n 's/^host: //p')
[ -n "$host_target" ] || { echo "could not determine host target from rustc -vV; install a toolchain first: rustup toolchain install stable" >&2; exit 1; }
echo "==> rustup target add $host_target"
rustup target add "$host_target"
check() { # file sha256
  [ -f "$1" ] || { echo "Missing sidecar: $1 (source incomplete? re-download)" >&2; exit 1; }
  echo "$2  $1" | sha256sum -c - >/dev/null || { echo "Sidecar hash mismatch: $1" >&2; exit 1; }
}
check resources/psiphon/psiphon-tunnel-core-linux-amd64 1bc1bffba94284562e3387e45be184ccfc9edbd753da6f9d058d4c9c167e3cfb
check resources/aether/linux-x86_64/aether 058932ef581521a6b0db6c27afa8d1a57619eecfde760e02000638adc8b3b6e3
check resources/aether/linux-x86_64/pt/psiphon-tunnel-core 7973b51833d142f1a2fb53b0c6ca9fa6dfa18b745580c7deac6d21203cac7b1b
check resources/aether/linux-x86_64/pt/lyrebird 87a5fd8939e3a66899c1ae20640928da55ab8a6931f79e420bc72374ed781fcf
OC=resources/opencode/2.7.0-linux-x64/opencode
if [ ! -f "$OC" ]; then
  echo "==> downloading OpenCode 2.7.0 (pinned npm package)"
  tmp=$(mktemp -d)
  curl -fsSL https://registry.npmjs.org/@opencode/cli-linux-x64/-/cli-linux-x64-2.7.0.tgz -o "$tmp/oc.tgz"
  tar -xzf "$tmp/oc.tgz" -C "$tmp"
  cp "$tmp/package/bin/opencode" "$OC"; chmod +x "$OC"; rm -rf "$tmp"
fi
check "$OC" bf3ddd8cf109662af4653847461b6e557dc3cf5b1595af72bfea8dbc837f9f6a
for w in desktop-tauri/frontend/src/api-wasm/api_rs_bg.wasm desktop-tauri/frontend/src/agent-logic-wasm/agent_logic_rs_bg.wasm; do
  [ -f "$w" ] || { echo "Missing $w - see README-BUILD.md wasm regen" >&2; exit 1; }
done
cd desktop-tauri/frontend
if command -v bun >/dev/null; then bun install; bun run build;
elif command -v npm >/dev/null; then npm install; npm run build;
else echo "Neither bun nor npm found" >&2; exit 1; fi
cd ../..
[ -f desktop-tauri/frontend/dist/index.html ] || { echo "no frontend dist" >&2; exit 1; }
cargo build --release --locked --manifest-path backend-rs/Cargo.toml
cargo build --release --locked --manifest-path desktop-tauri/src-tauri/Cargo.toml
rm -rf out; mkdir -p out/psiphon out/agent/2.7.0 out/aether/linux-x86_64/pt out/aether/LICENSES/linux-x86_64
cp backend-rs/target/release/backend-rs out/
cp desktop-tauri/src-tauri/target/release/polygate-desktop out/
cp -r desktop-tauri/frontend/dist out/ui
cp resources/psiphon/psiphon-tunnel-core-linux-amd64 resources/psiphon/psiphon.json resources/psiphon/server-list.dat resources/psiphon/LICENSE resources/psiphon/README.md resources/psiphon/sha256.txt out/psiphon/
cp "$OC" resources/opencode/2.7.0-linux-x64/manifest.json resources/opencode/2.7.0-linux-x64/package.json out/agent/2.7.0/
cp resources/opencode/LICENSE resources/opencode/README.md resources/opencode/sha256.txt out/agent/
cp resources/aether/linux-x86_64/aether resources/psiphon/psiphon.json resources/psiphon/server-list.dat out/aether/linux-x86_64/
cp resources/aether/linux-x86_64/pt/psiphon-tunnel-core resources/aether/linux-x86_64/pt/lyrebird out/aether/linux-x86_64/pt/
cp resources/aether/LICENSE resources/aether/README.md resources/aether/sha256.txt out/aether/
cp resources/aether/LICENSES/linux-x86_64/* out/aether/LICENSES/linux-x86_64/
chmod +x out/backend-rs out/polygate-desktop out/agent/2.7.0/opencode out/psiphon/psiphon-tunnel-core-linux-amd64 out/aether/linux-x86_64/aether out/aether/linux-x86_64/pt/*
echo "Done (unsigned). Run: ./out/polygate-desktop"
ls out
