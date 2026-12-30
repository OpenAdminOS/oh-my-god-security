#!/bin/sh
# Drive a private copy of the bundled page in the native WebView.
set -eu
cd "$(dirname "$0")/.."
export OMGS_HOME="$(mktemp -d "$HOME/.omgs-webview.XXXXXXXX")"
cleanup() {
  if [ -n "${pid:-}" ]; then
    kill "$pid" 2>/dev/null || true
    wait "$pid" 2>/dev/null || true
  fi
  rm -rf "$OMGS_HOME"
  # Restore the normal embedded assets, even if an assertion fails.
  cargo build --manifest-path src-tauri/Cargo.toml --locked
}
trap cleanup EXIT
node --input-type=module -e 'import {fixture} from "./tests/fixture.js"; fixture(process.env.OMGS_HOME,8)'
cp -R ui "$OMGS_HOME/ui"
sed -i '' 's|</body>|<script type="module" src="driver.js"></script></body>|' "$OMGS_HOME/ui/index.html"
cat > "$OMGS_HOME/ui/driver.js" <<'JS'
const wait=async fn=>{while(!fn())await new Promise(r=>setTimeout(r,25));return fn()}
const click=async text=>(await wait(()=>[...document.querySelectorAll('button')].find(b=>!b.disabled&&b.textContent.includes(text)))).click()
const report=await wait(()=>document.querySelector('#runs option:nth-child(2)'))
const [run,target]=document.querySelectorAll('input')
run.value=report.value
target.value=report.value.replace(/report$/,'paper')
run.dispatchEvent(new Event('input'))
await click('Load report')
await wait(()=>!document.querySelector('#stop').hidden)
await click('Stop')
await wait(()=>document.querySelector('#message').textContent.includes('Stopped'))
await click('Load report')
await click('Update note0')
await click('Apply locally')
await click('Apply 1 fix')
JS
config=$(node -p 'JSON.stringify({build:{frontendDist:process.env.OMGS_HOME+"/ui"}})')
TAURI_CONFIG="$config" cargo build --locked --manifest-path src-tauri/Cargo.toml
"${CARGO_TARGET_DIR:-src-tauri/target}/debug/omgs-desktop" &
pid=$!
i=0
while [ "$i" -lt 200 ]; do
  if grep -q '^new$' "$OMGS_HOME/paper/note0" && grep -q '^old$' "$OMGS_HOME/paper/note1"; then
    echo 'macOS WebView stopped a job, reloaded the report and applied the selected patch.'
    exit 0
  fi
  kill -0 "$pid"
  sleep 0.1
  i=$((i+1))
done
echo 'The native app did not apply the selected patch.' >&2
exit 1
