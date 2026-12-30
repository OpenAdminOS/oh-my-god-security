#!/bin/sh
# Exercise the real Quit item and application termination during a Git child
# and between two file writes, without automation permissions or global events.
set -eu
cd "$(dirname "$0")/.."
OMGS_HOME="$(mktemp -d "$HOME/.omgs-quit.XXXXXXXX")"
export OMGS_HOME
cleanup() {
  if [ -n "${pid:-}" ]; then
    kill "$pid" 2>/dev/null || true
    wait "$pid" 2>/dev/null || true
  fi
  rm -rf "$OMGS_HOME"
  cargo build --manifest-path src-tauri/Cargo.toml --locked
}
trap cleanup EXIT
node --input-type=module <<'JS'
import {fixture} from './tests/fixture.js'
import {appendFileSync,readFileSync,writeFileSync} from 'node:fs'
import {execFileSync} from 'node:child_process'
import {createHash} from 'node:crypto'
const home=process.env.OMGS_HOME
const {run,target}=fixture(home,2)
const ids=['omgs-0000000000000000','omgs-0000000000000001']
// Reading and replacing the larger second file gives the main loop a chance
// to observe the first atomic write without adding delays to the application.
appendFileSync(target+'/note1','context\n'+'x'.repeat(8<<20)+'\n')
execFileSync('git',['-c','core.hooksPath=/dev/null','-c','user.name=Paper','-c','user.email=test@example.invalid','commit','-am','context'],{cwd:target})
const file=run+'/fixes/'+ids[1]+'.patch'
writeFileSync(file,readFileSync(file,'utf8').replace('-1 +1','-1,2 +1,2')+' context\n')
const sha256s=ids.map(id=>createHash('sha256').update(readFileSync(run+'/fixes/'+id+'.patch')).digest('hex'))
const input={action:'apply_patch',confirmed:true,run,target,ids,sha256s}
writeFileSync(home+'/ui-driver.js',`window.__TAURI__.core.invoke('request',{input:${JSON.stringify(input)}})`)
JS
cp -R ui "$OMGS_HOME/ui"
cp "$OMGS_HOME/ui-driver.js" "$OMGS_HOME/ui/driver.js"
sed -i '' 's|<script .*app.js.*|<script type="module" src="driver.js"></script>|' "$OMGS_HOME/ui/index.html"
mkdir "$OMGS_HOME/bin"
cat > "$OMGS_HOME/bin/git" <<'GIT'
#!/bin/sh
if [ "$WHEN" = helper ]; then
  sleep 30 &
  echo "$$ $!" > "$OMGS_HOME/children"
  touch "$OMGS_HOME/started"
  wait
else
  exec /usr/bin/git "$@"
fi
GIT
chmod +x "$OMGS_HOME/bin/git"
clang -fobjc-arc -c tests/quit.m -o "$OMGS_HOME/quit.o"
config=$(node -p 'JSON.stringify({build:{frontendDist:process.env.OMGS_HOME+"/ui"}})')
TAURI_CONFIG="$config" cargo rustc --manifest-path src-tauri/Cargo.toml --locked --bin omgs-desktop -- -C "link-arg=$OMGS_HOME/quit.o"
for quit in menu terminate; do
  for when in helper write; do
    echo "Testing $quit during $when"
    rm -f "$OMGS_HOME/started" "$OMGS_HOME/children" "$OMGS_HOME/quitting"
    git -C "$OMGS_HOME/paper" restore note0 note1
    PATH="$OMGS_HOME/bin:$PATH" QUIT="$quit" WHEN="$when" "${CARGO_TARGET_DIR:-src-tauri/target}/debug/omgs-desktop" &
    pid=$!
    i=0
    while kill -0 "$pid" 2>/dev/null; do
      i=$((i+1))
      [ "$i" -lt 300 ] || exit 1
      sleep 0.05
    done
    wait "$pid"
    pid=
    test -f "$OMGS_HOME/quitting"
    if [ "$when" = helper ]; then
      read -r leader child < "$OMGS_HOME/children"
      if kill -0 "$leader" 2>/dev/null || kill -0 "$child" 2>/dev/null; then
        echo 'A Git process survived quit.' >&2
        exit 1
      fi
    fi
    test "$(head -n1 "$OMGS_HOME/paper/note0")" = "$(head -n1 "$OMGS_HOME/paper/note1")"
  done
done
