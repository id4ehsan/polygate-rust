#!/bin/bash
# Build Polygate from source on macOS (double-clickable in Finder).
# Thin wrapper around ./build.sh, then ad-hoc codesigns the outputs.
#
# Prerequisites: Xcode Command Line Tools (xcode-select --install),
# Rust (https://rustup.rs), Bun (https://bun.sh) or Node.js LTS.
# No WebKitGTK needed on macOS (system WKWebView via Tauri).
#
# Signing note: outputs are ad-hoc signed only
# (codesign --force --sign -). That is NOT Developer ID signing and
# NOT notarization: Gatekeeper will still warn/block if the built
# files are copied to another Mac or carry a quarantine attribute
# (clear it yourself with: xattr -dr com.apple.quarantine out).
# Locally built binaries normally run without that step.
#
# Known gap: build.sh still collects the Linux x86_64 sidecars
# (Psiphon/Aether/OpenCode) into out/ - there are no pinned macOS
# Aether/Psiphon sidecars in this source yet, so those tunnel/agent
# helpers will not execute on macOS. The desktop + backend binaries
# themselves are built natively for this Mac.
set -euo pipefail
cd "$(dirname "$0")"
export PATH="$HOME/.cargo/bin:$PATH"

if [ "$(uname -s)" != "Darwin" ]; then
  echo "build.command is the macOS wrapper; on Linux run ./build.sh," >&2
  echo "on Windows run: powershell -ExecutionPolicy Bypass -File .\\build.ps1" >&2
  exit 1
fi
command -v cargo >/dev/null || { echo "cargo not found: install Rust via https://rustup.rs" >&2; exit 1; }
command -v xcode-select >/dev/null && xcode-select -p >/dev/null 2>&1 || {
  echo "Xcode Command Line Tools not found: run xcode-select --install" >&2; exit 1; }

# build.sh expects GNU sha256sum; macOS ships shasum instead.
if ! command -v sha256sum >/dev/null; then
  SHIM="$(mktemp -d)"
  trap 'rm -rf "$SHIM"' EXIT
  printf '#!/bin/sh\nexec shasum -a 256 "$@"\n' > "$SHIM/sha256sum"
  chmod +x "$SHIM/sha256sum"
  PATH="$SHIM:$PATH"
  export PATH
fi

sh ./build.sh "$@"

# Ad-hoc codesign the native outputs (see signing note above).
if command -v codesign >/dev/null; then
  for f in out/polygate-desktop out/backend-rs; do
    if [ -f "$f" ]; then
      echo "==> ad-hoc codesign $f"
      codesign --force --sign - "$f"
      codesign --verify --verbose=2 "$f"
    fi
  done
else
  echo "codesign not found; outputs left unsigned (ad-hoc signing skipped)" >&2
fi

echo "Done (ad-hoc signed, not notarized). Run: ./out/polygate-desktop"
echo "Note: out/ sidecars are the Linux builds from build.sh and will not"
echo "run on macOS yet (no pinned macOS Aether/Psiphon sidecars in source)."
