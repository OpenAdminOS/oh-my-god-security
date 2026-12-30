#!/bin/sh
# Populate tauri-bundler 2.11.1's x86_64 cache before it can fetch unchecked tools.
# Recheck filenames and digests on CLI upgrades. Plugin release 1-alpha-20250213-1.
set -eu
cache="${XDG_CACHE_HOME:-$HOME/.cache}/tauri"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
fetch() {
  gh api -H 'Accept: application/octet-stream' "repos/$1/releases/assets/$2" > "$work/tool"
  echo "$3  $work/tool" | shasum -a 256 -c -
  mkdir -p "$cache/$(dirname "$4")"
  install -m 755 "$work/tool" "$cache/$4"
}
fetch tauri-apps/binary-releases 274691722 \
  f30140a43a0a59e46db21bdefdf749b9e9f2c6946e92afabbacf98b8ae73fb4f \
  AppRun-x86_64
fetch tauri-apps/binary-releases 576945544 \
  36a2d7e274d12e1050d0e9ecfe11d339ed54720b2bec464c286d53f8b07f5c62 \
  linuxdeploy-07333c6-x86_64/linuxdeploy-07333c6-x86_64.AppImage
fetch linuxdeploy/linuxdeploy-plugin-appimage 228937581 \
  992d502a248e14ab185448ddf6f6e7d25558cb84d4623c354c3af350c25fccb3 \
  linuxdeploy-plugin-appimage-x86_64/linuxdeploy-plugin-appimage.AppImage
fetch AppImage/type2-runtime 657374641 \
  617aa77314d57c8b8e4fae9c3f0b35af7b30d5529cb69e98f64f92510ed98a46 \
  runtime-x86_64
echo "LDAI_RUNTIME_FILE=$cache/runtime-x86_64" >> "$GITHUB_ENV"
