#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
work=$(mktemp -d "$HOME/.omgs-desktop.XXXXXXXX")
trap 'rm -rf "$work"' EXIT
export OMGS_HOME="$work/data"
mkdir -m 700 "$OMGS_HOME"
export CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-2}"
export OMGS_SHOTS="${OMGS_SHOTS:-$work/shots}"
(
  cd src-tauri
  cargo test --locked
  cargo clippy --all-targets --locked -- -D warnings
  cargo fmt --check
  cargo build --locked
)
if [ ! -x node_modules/.bin/playwright ]; then
  npm ci
fi
if ! node -e "require('node:fs').accessSync(require('playwright').chromium.executablePath())" 2>/dev/null; then
  npx playwright install chromium
fi
npm test -- --output "$work/results"
if [ "$(uname)" = Darwin ]; then
  sh tests/app.macos.sh
  sh tests/quit.macos.sh
fi
if [ "$(uname)" = Linux ] && command -v xvfb-run >/dev/null &&
   command -v dbus-run-session >/dev/null && command -v tauri-driver >/dev/null && command -v WebKitWebDriver >/dev/null; then
  xvfb-run -a node tests/app.e2e.js
else
  echo 'Skipped native WebDriver test. Requires Linux, xvfb-run, dbus-run-session, tauri-driver and WebKitWebDriver.'
fi
cd ..
cargo clippy --all-targets --locked -- -D warnings
cargo fmt --check
# Older Cargo layouts keep the macOS test harness in debug/deps.
if [ -n "${OMGS_ROOT_TOOLCHAIN:-}" ]; then
  RUSTUP_TOOLCHAIN="$OMGS_ROOT_TOOLCHAIN" cargo test --locked
else
  cargo test --locked
fi
