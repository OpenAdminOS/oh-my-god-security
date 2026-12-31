import { execFileSync } from 'node:child_process'
import { mkdirSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'

export function fixture(root, count = 1) {
  const target = join(root, 'paper')
  const run = join(root, 'report')
  mkdirSync(target)
  mkdirSync(join(run, 'fixes'), { recursive: true })
  const git = (...args) =>
    execFileSync('git', ['-c', 'core.hooksPath=/dev/null', '-c', 'core.fsmonitor=false', ...args], {
      cwd: target,
      timeout: 10000,
      stdio: 'ignore',
      env: { ...process.env, GIT_TERMINAL_PROMPT: '0', GIT_CONFIG_GLOBAL: '/dev/null' },
    })
  git('init', '--template=')
  const findings = []
  for (let n = 0; n < count; n++) {
    const name = 'note' + n
    const fingerprint = 'omgs-' + n.toString(16).padStart(16, '0')
    writeFileSync(join(target, name), 'old\n')
    findings.push({
      title: 'Update ' + name,
      fingerprint,
      verdict: 'needs_validation',
      attack_class: 'display',
      entry_point: name,
      sink: 'summary',
      boundary: 'format',
      location: { path: name, line: 1 },
      proof_tier: 'traced',
      evidence: 'The summary still uses the previous label.',
    })
    writeFileSync(
      join(run, 'fixes', fingerprint + '.patch'),
      [
        'diff --git a/' + name + ' b/' + name,
        '--- a/' + name,
        '+++ b/' + name,
        '@@ -1 +1 @@',
        '-old',
        '+new',
        '',
      ].join('\n'),
      { mode: 0o600 },
    )
  }
  writeFileSync(join(run, 'findings.json'), JSON.stringify({ findings }), { mode: 0o600 })
  git('add', '.')
  git('-c', 'user.name=Paper', '-c', 'user.email=paper@example.invalid', 'commit', '-m', 'initial')
  return { run, target }
}
