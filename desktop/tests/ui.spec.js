import { test, expect } from '@playwright/test'
import { readFile } from 'node:fs/promises'
import path from 'node:path'

const files = ['index.html', 'app.js', 'style.css', 'font.woff2']
const shots = process.env.OMGS_SHOTS || '/tmp/omgs-e/shots'
const shot = async (page, name) => {
  await page.evaluate(() => document.fonts.ready)
  await page.screenshot({ path: path.join(shots, name + '.png') })
}
function fixture() {
  const gate = [
    ['passed', 'The data path is recorded.'],
    ['passed', 'A matching test is on file.'],
    ['passed', 'The evaluator confirmed the replay.'],
    ['not available', 'No retest is recorded.'],
  ]
  const patch = {
    sha: 'f456de92291d820d',
    files: ['src/reports.ts'],
    changes: 2,
    hunks: 1,
    lines: [
      'diff --git a/src/reports.ts b/src/reports.ts',
      '--- a/src/reports.ts',
      '+++ b/src/reports.ts',
      '@@ -22,3 +22,3 @@',
      ' function summary(items) {',
      '-  return items.map(fullRecord)',
      '+  return items.map(publicFields)',
      ' }',
    ],
  }
  const row = {
    id: 'omgs-0123456789abcdef',
    bucket: 'safe',
    gate,
    title: 'Limit summary fields',
    location: { path: 'src/reports.ts', line: 23 },
    severity: 'medium',
    patch,
    evidence: 'The summary includes internal notes that are absent from the published field list.',
    trace: [
      { location: { path: 'src/reports.ts', line: 23 }, note: 'The summary returns the entire record.' },
    ],
    steps: [],
    reasons: [],
  }
  const review = {
    ...row,
    id: 'omgs-1000000000000000',
    bucket: 'review',
    title: 'Restrict account exports',
    severity: 'high',
    reasons: ['Severity is high, critical or unknown.'],
  }
  const guided = {
    ...row,
    id: 'omgs-2000000000000000',
    bucket: 'guided',
    title: 'Confirm archive retention',
    location: { path: 'src/archive.ts', line: 56 },
    severity: null,
    patch: null,
    gate: [gate[0], ['pending', 'No proof recorded.'], ['pending', 'No evaluation recorded.'], gate[3]],
    evidence: 'Archived notes remain in the index after a project closes.',
    trace: [],
    steps: [
      'Confirm how long closed projects must stay searchable.',
      'Record the decision in the retention policy.',
    ],
  }
  return {
    run: '/Reports/May',
    target: '/Projects/Paper',
    origin: 'https://github.com/paper-example/notes',
    state: 'incomplete',
    reasons: ['One retention decision is open.'],
    rows: [row, review, guided],
    reviewed: true,
    confirmed: 2,
    needs: 1,
    counts: { medium: 1, high: 1, low: 0, critical: 0, informational: 0 },
    signals: [{ tool: 'Package inventory', rule: 'Check package version', file: 'package.json', line: 4 }],
  }
}
const errors = []
test.beforeEach(async ({ page }) => {
  errors.length = 0
  page.on('pageerror', (e) => errors.push(e.message))
  page.on('console', (m) => {
    if (m.type() === 'error') errors.push(m.text())
  })
  await page.route('**/*', async (route) => {
    const url = new URL(route.request().url()),
      name = url.pathname.slice(1)
    if (url.origin !== 'http://localhost' || !files.includes(name)) {
      errors.push(url.href)
      await route.abort()
      return
    }
    const headers =
      name === 'index.html'
        ? {
            'Content-Security-Policy':
              "default-src 'self'; connect-src ipc: http://ipc.localhost; object-src 'none'; base-uri 'none'",
          }
        : {}
    await route.fulfill({
      headers,
      body: await readFile('ui/' + name),
      contentType: { html: 'text/html', css: 'text/css', js: 'application/javascript', woff2: 'font/woff2' }[
        name.split('.').pop()
      ],
    })
  })
  await page.addInitScript((report) => {
    let event, finish
    window.calls = []
    window.report = report
    window.__TAURI__ = {
      event: { listen: async (_, fn) => (event = fn) },
      core: {
        invoke: async (cmd, { input } = {}) => {
          if (cmd === 'plugin:dialog|open') return '/Exports'
          if (cmd === 'stop_job') {
            if (window.failStop) {
              window.failStop = false
              const line = 'Could not confirm the job stopped.'
              event({ payload: { state: 'stop_failed', line, start: Date.now() } })
              throw line
            }
            event({ payload: { state: 'stopped' } })
            finish('Stopped.')
            return
          }
          window.calls.push(input)
          if (input.action === 'draft_base') return { base: 'main', tip: 'abc12345' }
          if (input.action === 'apply_patch') window.report.rows[0].patch.applied = true
          if (input.action === 'list_runs') return [report.run]
          if (input.action === 'load_run') return structuredClone(window.report)
          if (window.waitForStop) {
            event({ payload: { state: 'running', line: 'Applying fixes', start: Date.now() } })
            return new Promise((_, reject) => {
              finish = reject
            })
          }
          return {
            apply_patch: 'Applied locally.',
            open_pull_request: 'Draft opened.',
            export_patch: 'Exported.',
            handoff_prompt: 'Review retention.',
          }[input.action]
        },
      },
    }
  }, fixture())
  await page.goto('http://localhost/index.html')
  await expect(page.locator('#runs option')).toHaveCount(2)
})
test.afterEach(() => expect(errors).toEqual([]))
const click = (page, name) => page.getByRole('button', { name, exact: true }).click()
const load = (page) => page.locator('#runs').selectOption('/Reports/May')
const open = (page) => page.getByRole('button', { name: /Limit summary fields/ }).click()
test('report, detail, approvals and export', async ({ page }) => {
  await shot(page, 'open-report')
  await page.getByLabel('Report folder').fill('/Reports/May')
  await click(page, 'Load report')
  await expect(page.getByText('2 confirmed problems, 1 needs your answer')).toBeVisible()
  await expect(page.getByText('Confirm archive retention', { exact: true })).toBeInViewport()
  await shot(page, 'dashboard-light')
  await open(page)
  await expect(page.locator('.diff .add')).toContainText('publicFields')
  await shot(page, 'detail-light')
  await click(page, 'Apply locally')
  await expect(page.getByText('Cancel')).toBeFocused()
  await shot(page, 'apply')
  await page.keyboard.press('Escape')
  expect(await page.evaluate(() => calls.some((c) => c.action === 'apply_patch'))).toBe(false)
  await click(page, 'Open GitHub PR')
  await expect(page.locator('dialog')).toContainText('against main')
  await shot(page, 'pull-request')
  await click(page, 'Cancel')
  await click(page, 'Open GitHub PR')
  await page.getByLabel('Title').fill('Review fields')
  await click(page, 'Open draft PR')
  await expect(page.getByRole('alert')).toHaveText('Draft opened.')
  expect(await page.evaluate(() => calls.at(-1).title)).toBe('Review fields')
  await click(page, 'Export patch')
  await expect(page.getByRole('alert')).toHaveText('Exported.')
  await click(page, 'Apply locally')
  await click(page, 'Apply 1 fix')
  await expect(page.getByRole('alert')).toHaveText('Applied locally.')
  await expect(page.locator('.row').first()).toContainText('uncommitted and not re-tested')
  await click(page, 'View checklist')
  await shot(page, 'guided')
  await click(page, 'Copy handoff prompt')
  await expect(page.getByRole('alert')).toContainText(/copied|copy shortcut/)
  await page.keyboard.press('Escape')
  await page.getByRole('checkbox').check()
  await click(page, 'Review 1 fix')
  await click(page, 'Cancel')
})
test('dark mode and narrow layout', async ({ page }) => {
  await page.emulateMedia({ colorScheme: 'dark' })
  await load(page)
  await shot(page, 'dashboard-dark')
  await open(page)
  await shot(page, 'detail-dark')
  await click(page, 'Close')
  await page.emulateMedia({ colorScheme: 'light' })
  await page.setViewportSize({ width: 960, height: 640 })
  await shot(page, 'dashboard-minimum')
  await open(page)
  expect(
    await page.evaluate(() =>
      [document.body, document.querySelector('main'), document.querySelector('aside')].every(
        (e) => e.scrollWidth <= e.clientWidth,
      ),
    ),
  ).toBe(true)
})
test('stop a running job', async ({ page }) => {
  await load(page)
  await open(page)
  await page.evaluate(() => (window.waitForStop = true))
  await click(page, 'Apply locally')
  await click(page, 'Apply 1 fix')
  await expect(page.locator('#stop')).toBeVisible()
  await shot(page, 'job-running')
  await page.evaluate(() => (window.failStop = true))
  await click(page, 'Stop')
  await expect(page.getByRole('alert')).toHaveText('Could not confirm the job stopped.')
  await expect(page.locator('#open')).toBeDisabled()
  await expect(page.locator('#stop')).toBeEnabled()
  await click(page, 'Stop')
  await expect(page.getByRole('alert')).toHaveText('Stopped.')
})
test('unreviewed and empty reports', async ({ page }) => {
  await page.evaluate(() =>
    Object.assign(report, {
      reviewed: false,
      scan: 'done',
      tools_run: ['Package inventory'],
      confirmed: 0,
      needs: 0,
      rows: [],
      reasons: [],
      state: null,
    }),
  )
  await load(page)
  await expect(page.getByText(/No findings were reviewed/)).toBeVisible()
  await shot(page, 'scan-only')
  await click(page, 'Open report')
  await page.evaluate(() =>
    Object.assign(report, { reviewed: true, counts: {}, signals: [], reasons: ['Data <img> incomplete'] }),
  )
  await load(page)
  await expect(page.locator('.review-state p')).toContainText('Data <img> incomplete')
  await expect(page.locator('img')).toHaveCount(0)
})
test('disclosures are visible as text separately from open work', async ({ page }) => {
  await page.evaluate(() =>
    Object.assign(report, {
      reviewed: true, reasons: [], state: null, tools_unavailable: ['tool'],
      gaps: ['tool: missing'], disclosedLimits: ['Boundary <img> omitted', 'Scanner unavailable: tool: missing'],
    }),
  )
  await load(page)
  await expect(page.getByText('Complete with disclosed limits')).toBeVisible()
  await expect(page.getByText('Boundary <img> omitted')).toBeVisible()
  await expect(page.getByText(/tool: missing/)).toHaveCount(1)
  await expect(page.getByText(/Scanner unavailable: tool/)).toBeVisible()
  await expect(page.locator('img')).toHaveCount(0)
  await expect(page.getByText(/Review incomplete/)).toHaveCount(0)
})
test('partial scan paths remain visible alongside ledger and disclosed limits', async ({ page }) => {
  const gap = 'semgrep: partial results; unparsed <sample>.rs'
  await page.evaluate((gap) => Object.assign(report, {
    reviewed: true, reasons: ['blocked unit inventory:sensor-partial:semgrep:abc'],
    gaps: [gap, gap, 'tool: failed'], disclosedLimits: ['Scanner limit: tool: failed'],
  }), gap)
  await load(page)
  await expect(page.getByText(gap, { exact: true })).toBeVisible()
  await expect(page.getByText(/tool: failed/)).toHaveCount(1)
  await expect(page.locator('.review-state p')).toContainText('inventory:sensor-partial:semgrep:abc')
})
test('shows why a draft is unavailable', async ({ page }) => {
  await page.evaluate(() => (report.prError = 'Install gh to continue.'))
  await load(page)
  await open(page)
  await expect(page.getByText('Install gh to continue.')).toBeVisible()
  await expect(page.getByRole('button', { name: 'Open GitHub PR' })).toBeDisabled()
})

test('same file selection stays outside approval', async ({ page }) => {
  await page.evaluate(() => (report.rows[1].bucket = 'safe'))
  await load(page)
  await expect(page.getByText('Select fixes to review')).toBeVisible()
  for (const checkbox of await page.getByRole('checkbox').all()) await checkbox.check()
  await click(page, 'Review 2 fixes')
  await expect(page.getByRole('alert')).toContainText('Two selected fixes change the same file.')
  await expect(page.locator('dialog')).not.toBeVisible()
})

for (const [name, fields, headline] of [
  ['pipeline only', { scan: 'absent' }, 'No scan results are recorded.'],
  ['empty tools', { scan: 'incomplete' }, 'No scanner ran.'],
  [
    'missing tools',
    {
      scan: 'incomplete',
      tools_unavailable: ['Package inventory', 'Source check'],
      gaps: ['No scanner output was recorded.'],
    },
    '2 scanners did not run.',
  ],
  [
    'partial coverage',
    { scan: 'incomplete', tools_run: ['Inventory'], gaps: ['One source folder was omitted.'] },
    'Coverage gaps were recorded.',
  ],
  [
    'mixed scanners',
    { scan: 'incomplete', tools_run: ['Inventory'], tools_unavailable: ['Source check'] },
    '1 scanner did not run.',
  ],
  ['invalid findings', { findingsError: 'Invalid document.' }, 'The findings could not be read.'],
  ['unreadable findings', { findingsError: 'Read refused.' }, 'The findings could not be read.'],
])
  test(name, async ({ page }) => {
    await page.evaluate(
      (fields) =>
        Object.assign(
          report,
          { reviewed: false, confirmed: 0, needs: 0, rows: [], signals: [], reasons: [], state: null },
          fields,
        ),
      fields,
    )
    await load(page)
    await expect(page.locator('h1')).toContainText(headline)
    await expect(page.locator('.overview')).toHaveCount(0)
    for (const text of [
      ...(fields.tools_run || []),
      ...(fields.tools_unavailable || []),
      ...(fields.gaps || []),
      fields.findingsError,
    ].filter(Boolean))
      await expect(page.getByText(text, { exact: false }).first()).toBeVisible()
    if (name === 'missing tools') {
      const summary = await page.locator('summary').filter({ hasText: 'open items' }).boundingBox()
      expect(summary.x).toBe((await page.locator('h1').boundingBox()).x)
      await shot(page, 'incomplete-scan')
    }
  })

test('opaque rule note appears once without increasing the signal count', async ({ page }) => {
  const message = '1 Semgrep rule name(s) could not be made relative. Check the Semgrep version (tested with 1.190.0).'
  await page.evaluate((opaqueSemgrepNote) => Object.assign(report, {
    reviewed: false, opaqueSemgrepNote,
    signals: [1, 2].map((line) => ({ tool: 'semgrep', rule: 'opaque:abc', file: 'a.rs', line })),
  }), message)
  await load(page)
  const scanner = page.locator('details').filter({ hasText: 'Scanner signals (not verified) · 2' })
  await expect(scanner.getByText(message, { exact: true })).toBeVisible()
  await expect(scanner.locator('li')).toHaveCount(2)
})

test('dependency groups count every advisory and keep markup inert', async ({ page }) => {
  await page.evaluate(() => Object.assign(report, {
    reviewed: false,
    dependencies: [[['lock'], ['pkg'], ['1.0.0'], ['1.2.0'], ['HIGH <img>', 'LOW <script>']]],
    dependencyUnits: ['deferred: OSV match · demo 1.0 · <img>, note: build only'],
    dependencyHeaders: ['File', 'Package', 'Installed', 'Fix', 'Advisories'],
    dependencyWarning: 'A dependency match is not a confirmed vulnerability.',
  }))
  await load(page)
  await expect(page.getByText('Scanner signals (not verified) · 3')).toBeVisible()
  await expect(page.locator('.dependencies tbody tr')).toHaveCount(1)
  await expect(page.locator('.dependencies')).toContainText('HIGH <img>')
  await expect(page.locator('.dependencies img, .dependencies script')).toHaveCount(0)
  await page.locator('summary').filter({ hasText: 'Dependency coverage' }).click()
  await expect(page.getByText('deferred: OSV match · demo 1.0 · <img>, note: build only')).toBeVisible()
  await expect(page.locator('details img')).toHaveCount(0)
})

test('partial dependency scans separate scanner details, limits and blocked decisions', async ({ page }) => {
  const blocked = 'blocked: demo 1.0.0 · TEST-1, note: Awaiting compatibility evidence'
  const gap = 'osv-scanner: partial dependency coverage; omitted fixture manifest'
  await page.evaluate(({ blocked, gap }) => Object.assign(report, {
    reviewed: false, scan: 'incomplete', tools_run: ['osv-scanner'], reasons: [blocked], gaps: [gap], disclosedLimits: ['External service omitted'],
    dependencyUnits: [blocked, 'covered: other 1.0.0 · TEST-2'],
    dependencies: [[['lock'], ['demo'], ['1.0.0'], ['not stated'], ['HIGH · withdrawn · TEST-1']]],
    dependencyHeaders: ['File', 'Package', 'Installed', 'Fix', 'Advisories'],
  }), { blocked, gap })
  await load(page)
  await expect(page.getByText('External service omitted')).toBeVisible()
  await expect(page.getByText(gap, { exact: true })).toBeVisible()
  await expect(page.getByText(blocked, { exact: true })).toHaveCount(1)
  await expect(page.locator('.dependencies')).toContainText('HIGH · withdrawn · TEST-1')
  await page.locator('summary').filter({ hasText: 'Dependency coverage' }).click()
  await expect(page.getByText('covered: other 1.0.0 · TEST-2')).toBeVisible()
})

test('Semgrep gaps appear once beside separate size and availability limits', async ({ page }) => {
  const gap = 'semgrep: partial results; batch count limit'
  const size = "semgrep: 1 input files exceed Semgrep's 1000000 byte target limit"
  const absent = 'other: not present on PATH'
  await page.evaluate(({ gap, size, absent }) => Object.assign(report, {
    reviewed: false, scan: 'incomplete', tools_run: ['semgrep'], tools_unavailable: ['other'],
    gaps: [gap, gap, size, absent],
    reasons: ['blocked: inventory:sensor-partial:semgrep:abc, note: ' + gap, 'blocked: inventory:sensor-partial:semgrep:def, note: reviewer note'],
    disclosedLimits: ['Scanner limit: ' + size, 'Scanner unavailable: ' + absent],
  }), { gap, size, absent })
  await load(page)
  const details = page.locator('details').filter({ has: page.locator('summary').filter({ hasText: /^Scanner details/ }) })
  await expect(details.getByText(gap, { exact: true })).toBeVisible()
  await expect(page.getByText('reviewer note')).toBeVisible()
  for (const text of [gap, size, absent]) await expect(page.getByText(text)).toHaveCount(1)
})
