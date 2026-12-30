#!/bin/sh
# Populate tauri-bundler 2.11.1's x86_64 cache before it can fetch unchecked tools.
# Recheck filenames and digests on CLI upgrades. The continuous plugin can be replaced upstream.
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
fetch linuxdeploy/linuxdeploy-plugin-appimage 817812036 \
  31e9f25d8f6169cd27cf443facf36232f95a47dd890b007adcda375cacc1b098 \
  linuxdeploy-plugin-appimage-x86_64/linuxdeploy-plugin-appimage.AppImage
