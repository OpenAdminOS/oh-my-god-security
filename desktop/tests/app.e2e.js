import { spawn } from 'node:child_process'
import { existsSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { createServer } from 'node:net'
import { once } from 'node:events'
import { setTimeout as delay } from 'node:timers/promises'
import assert from 'node:assert/strict'
import { fixture } from './fixture.js'

async function port() {
  const server = createServer().listen(0, '127.0.0.1')
  await once(server, 'listening')
  const value = server.address().port
  await new Promise((done) => server.close(done))
  return value
}
const root = mkdtempSync(join(tmpdir(), 'omgs-app-'))
const web = await port()
let native = await port()
while (native === web) native = await port()
// Give GTK a session bus tied to this Xvfb display, independent of the host desktop.
const args = ['--port', String(web), '--native-port', String(native)]
const driver = spawn('dbus-run-session', ['--', 'tauri-driver', ...args], {
  detached: true,
  stdio: 'inherit',
  env: {
    ...process.env,
    PATH: root + ':' + process.env.PATH,
    OMGS_HOME: root,
    XDG_DATA_HOME: root,
    XDG_CONFIG_HOME: root,
    XDG_CACHE_HOME: root,
  },
})
let step = 'wait for driver'
let command
let session
async function call(path, body, method = 'POST') {
  command = method + ' ' + path + (body?.script ? ' ' + body.script : '')
  const response = await fetch('http://127.0.0.1:' + web + path, {
    method,
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
    signal: AbortSignal.timeout(15000),
  })
  const { value } = await response.json()
  if (!response.ok) throw Error(value.message)
  return value
}
async function waitFor(fn) {
  for (let i = 0; i < 150; i++) {
    if (await fn()) return
    await delay(100)
  }
  throw Error('The expected app state did not appear.')
}
const js = (script, ...args) => call('/session/' + session + '/execute/sync', { script, args })
try {
  const { target, run } = fixture(root, 24)
  await waitFor(() =>
    call('/status', undefined, 'GET').then(
      () => true,
      () => false,
    ),
  )
  const application = resolve(process.env.CARGO_TARGET_DIR || 'src-tauri/target', 'debug/omgs-desktop')
  step = 'create session'
  session = (await call('/session', { capabilities: { alwaysMatch: { 'tauri:options': { application } } } }))
    .sessionId
  step = 'list reports'
  await waitFor(() => js('return document.querySelectorAll("option").length > 1'))
  step = 'load report'
  await js(
    `const fields=document.querySelectorAll('input')
    fields[0].value=arguments[0]; fields[1].value=arguments[1]
    fields[0].dispatchEvent(new Event('input'))
    document.querySelector('.primary').click()`,
    run,
    target,
  )
  await waitFor(() => js('return !document.querySelector("#stop").hidden'))
  step = 'stop loading'
  await js('document.querySelector("#stop").click()')
  await waitFor(() => js('return document.querySelector("#message").textContent.includes("Stopped")'))
  step = 'reload report'
  await js('document.querySelector(".primary").click()')
  await waitFor(() => js('return !!document.querySelector(".row button")'))
  step = 'review patch'
  await js('document.querySelector(".row button").click()')
  await js('document.querySelector("aside .primary").click()')
  assert.equal(await js('return document.activeElement.textContent'), 'Cancel')
  step = 'apply patch'
  await js('document.querySelector("dialog .primary").click()')
  await waitFor(() => js('return document.querySelector("#message").textContent.includes("Applied locally")'))
  assert.equal(readFileSync(join(target, 'note0'), 'utf8'), 'new\n')
  assert.equal(readFileSync(join(target, 'note1'), 'utf8'), 'old\n')
  step = 'terminate during Git'
  const marker = join(root, 'git-child')
  writeFileSync(join(root, 'git'), '#!/bin/sh\necho "$PPID $$" > "$OMGS_HOME/git-child"\nexec sleep 30\n', {
    mode: 0o700,
  })
  await js(`window.__TAURI__.core.invoke('request', {
    input: {action:'load_run', run:arguments[0], target:arguments[1]}
  }).catch(() => {})`, run, target)
  await waitFor(() => existsSync(marker) && readFileSync(marker, 'utf8').includes(' '))
  const [app, child] = readFileSync(marker, 'utf8').trim().split(' ').map(Number)
  assert.equal(realpathSync('/proc/' + app + '/exe'), realpathSync(application))
  process.kill(app, 'SIGTERM')
  await waitFor(() => !existsSync('/proc/' + app + '/exe'))
  assert.ok(!existsSync('/proc/' + child), 'Git survived SIGTERM')
} catch (cause) {
  throw new Error(`${step} (${command}) failed`, { cause })
} finally {
  if (session)
    await call('/session/' + session, undefined, 'DELETE').catch((err) =>
      console.error('Close session failed', command, err),
    )
  if (driver.pid)
    try {
      process.kill(-driver.pid, 'SIGTERM')
    } catch {}
  rmSync(root, { recursive: true, force: true })
}
