#!/usr/bin/env sh
# Regenerate the two frontend WebAssembly modules from Rust source.
# They are build artifacts and are intentionally not committed to git,
# so a fresh clone must run this once before building the frontend.
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
TARGET_DIR=${CARGO_TARGET_DIR:-"$ROOT/target-wasm"}

command -v cargo >/dev/null 2>&1 || {
  echo "cargo not found; install Rust via rustup first" >&2; exit 1; }
command -v wasm-bindgen >/dev/null 2>&1 || {
  echo "wasm-bindgen CLI not found; install it with:" >&2
  echo "  cargo install wasm-bindgen-cli --version 0.2.130" >&2; exit 1; }

if command -v rustup >/dev/null 2>&1; then
  rustup target add wasm32-unknown-unknown >/dev/null
fi

build_one() {
  crate_dir=$1
  out_dir=$2
  out_name=$3
  echo "==> $out_name"
  CARGO_TARGET_DIR="$TARGET_DIR" cargo build --release \
    --target wasm32-unknown-unknown \
    --manifest-path "$ROOT/$crate_dir/Cargo.toml"
  mkdir -p "$ROOT/$out_dir"
  wasm-bindgen --target web \
    --out-dir "$ROOT/$out_dir" \
    --out-name "$out_name" \
    "$TARGET_DIR/wasm32-unknown-unknown/release/$out_name.wasm"
}

build_one api-rs desktop-tauri/frontend/src/api-wasm api_rs
build_one agent-logic-rs desktop-tauri/frontend/src/agent-logic-wasm agent_logic_rs

echo "Done. Now build the frontend:"
echo "  cd desktop-tauri/frontend && bun install && bun run build"
