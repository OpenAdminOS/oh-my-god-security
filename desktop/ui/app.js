const $ = (selector) => document.querySelector(selector)
const main = $('main'),
  panel = $('aside'),
  dialog = $('dialog'),
  runs = $('#runs')
const { invoke } = window.__TAURI__.core
const labels = ['Traced', 'Test proven', 'Independently checked', 'Fix re-tested']
const applied = 'In the checkout, uncommitted and not re-tested.'
const rules = {
  safe: 'Small, confirmed fixes that apply cleanly and stay in the reported files.',
  review: 'Review these changes individually before applying them.',
  guided: 'No usable patch is available. Follow the checklist to decide what to change.',
}
const levels = ['critical', 'high', 'medium', 'low', 'informational']
const groups = { safe: 'Safe batch-fix', review: 'Review-first patch', guided: 'Guided checklist' }
const basename = (path) => path.split(/[\\/]/).pop()
const cap = (s) => s[0].toUpperCase() + s.slice(1)
const locationOf = (l) => (l ? l.path + (l.line ? ':' + l.line : '') : '')
const plural = (n, word) => n + ' ' + word + (n === 1 ? '' : 's')
let report, active, returnFocus
function el(tag, text, cls, ...children) {
  const node = document.createElement(tag)
  if (text != null) node.textContent = text
  if (cls) node.className = cls
  node.append(...children)
  return node
}
const box = (cls, ...children) => el('div', null, cls, ...children)
const note = (text) => el('p', text, 'muted')
const message = (text) => ($('#message').textContent = String(text))
function action(text, fn, cls = '', disabled = false) {
  const button = el('button', text, cls)
  button.disabled = !!disabled
  button.onclick = () => Promise.resolve().then(fn).catch(message)
  return button
}
const choose = () => invoke('plugin:dialog|open', { options: { directory: true, multiple: false } })
const request = (action, fields = {}) => invoke('request', { input: { action, ...fields } })
function stop() {
  if (!active) return
  $('#stop').disabled = true
  $('#stop').textContent = 'Stopping…'
  invoke('stop_job').catch(message)
}
$('#stop').onclick = stop
function status() {
  if (!active) {
    $('#status').textContent = 'Offline'
    return
  }
  const elapsed = Math.max(0, Math.floor((Date.now() - active.start) / 1000))
  $('#status').textContent =
    active.line + ' · ' + Math.floor(elapsed / 60) + ':' + String(elapsed % 60).padStart(2, '0')
}
setInterval(status, 1000)
document.addEventListener('keydown', (event) => {
  if ((event.metaKey || event.ctrlKey) && event.key === '.') {
    event.preventDefault()
    stop()
  }
  if (event.key === 'Escape' && !dialog.open) closePanel()
})
function closePanel() {
  panel.hidden = true
  panel.replaceChildren()
  returnFocus?.focus()
}
function picker(label, value, placeholder) {
  const input = el('input')
  input.value = value
  input.placeholder = placeholder
  input.setAttribute('aria-label', label)
  const button = action('Choose', async () => {
    const path = await choose()
    if (path) {
      input.value = path
      input.dispatchEvent(new Event('input'))
    }
  })
  return { input, node: box('', el('label', label), box('line', input, button)) }
}
function home() {
  message('')
  closePanel()
  runs.value = ''
  const run = picker('Report folder', report?.run || '', 'Path to an existing run')
  const target = picker('Git checkout (optional)', '', 'Path to the matching repository')
  const submit = action('Load report', () => load(run.input.value, target.input.value), 'primary')
  const reason = note('')
  run.input.oninput = () => {
    submit.disabled = !run.input.value.trim()
    reason.textContent = submit.disabled ? 'Choose a report folder first.' : ''
  }
  run.input.oninput()
  const steps = [
    [
      'Open an existing report',
      'Read the recorded decisions and supporting evidence. The report stays unchanged.',
    ],
    ['Review the findings', 'Compare confirmed problems and questions that still need an answer.'],
    ['Choose a fix', 'Review the diff before applying, exporting or opening a draft pull request.'],
  ]
  main.replaceChildren(
    box(
      'welcome',
      box(
        '',
        ...steps.map(([title, text], i) =>
          box('step', el('span', i + 1), box('', el('h3', title), note(text))),
        ),
      ),
      el(
        'section',
        null,
        '',
        el('h1', 'Open a report'),
        run.node,
        target.node,
        note('A checkout is only needed for patch actions.'),
        box('actions', submit, reason),
      ),
    ),
  )
}
$('#open').onclick = home
runs.onchange = () => (runs.value ? load(runs.value, '').catch(message) : home())
async function load(run, target) {
  message('')
  const result = await request('load_run', { run, target }).catch((error) => {
    runs.value = main.querySelector('.content') ? report.run : ''
    throw error
  })
  report = result
  if (!Array.from(runs.options).some((o) => o.value === result.run))
    runs.add(new Option(result.run, result.run))
  runs.value = result.run
  runs.selectedOptions[0].textContent = basename(result.target || result.run) + '  /  ' + basename(result.run)
  runs.title = result.run
  closePanel()
  dashboard()
  main.scrollTop = 0
}
function rail(row, large = false) {
  const bar = box(large ? 'gates' : 'rail')
  bar.setAttribute('aria-label', 'Verification gate')
  row.gate.forEach(([state, evidence], i) => {
    const segment = el(large ? 'section' : 'span', large ? labels[i] : null, state)
    segment.title = labels[i] + ' · ' + state + ' · ' + evidence
    segment.setAttribute('aria-label', segment.title)
    if (large) segment.replaceChildren(el('span', labels[i]), el('small', cap(state)), el('small', evidence))
    bar.append(segment)
  })
  return bar
}
function breakdown() {
  const bar = box('bar'),
    legend = box('legend')
  const tip = el('small', 'Confirmed findings only')
  for (const key of levels) {
    const count = report.counts[key] ?? 0,
      text = cap(key) + ' ' + count
    const label = el('span', text, 'label ' + key)
    legend.append(label)
    if (!count) continue
    const segment = el('span', null, key)
    segment.style.flexGrow = String(count)
    segment.tabIndex = 0
    segment.title = text
    segment.setAttribute('aria-label', text)
    segment.onfocus = segment.onmouseenter = () => (tip.textContent = text + ' · confirmed findings only')
    segment.onblur = segment.onmouseleave = () => (tip.textContent = 'Confirmed findings only')
    bar.append(segment)
  }
  return box('overview', tip, bar, legend)
}
function disclosure(title, items) {
  return el(
    'details',
    null,
    '',
    el('summary', title + '  ·  ' + items.length),
    el('ul', null, '', ...items.map((t) => el('li', t))),
  )
}
const severity = (row) =>
  el(
    'span',
    row.severity ? cap(row.severity) : row.id === 'tests' ? 'Tests' : 'Needs an answer',
    'label ' + (row.severity || 'note'),
  )
function dashboard() {
  const {
    rows,
    confirmed,
    needs,
    state,
    reviewed,
    signals,
    dependencies = [],
    dependencyUnits = [],
    dependencyHeaders,
    dependencyWarning,
    findingsError,
    scan,
    tools_run = [],
    tools_unavailable = [],
    gaps = [],
  } = report
  // Older exports have no classified disclosures.
  const originals = new Set(gaps)
  const reasons = report.disclosedLimits
    ? report.reasons.map((line) => {
        const marker = line.indexOf(', note: ')
        return line.startsWith('blocked: inventory:sensor-') && marker >= 0 && originals.has(line.slice(marker + 8))
          ? line.slice(0, marker) + ', see Scanner details'
          : line
      })
    : [...new Set([...tools_unavailable.map((t) => t + ' did not run.'), ...gaps, ...report.reasons])]
  const content = box('content')
  main.replaceChildren(content)
  const title = findingsError
    ? 'The findings could not be read.'
    : reviewed
      ? plural(confirmed, 'confirmed problem') +
        ', ' +
        needs +
        (needs === 1 ? ' needs' : ' need') +
        ' your answer'
      : scan === 'done'
        ? 'The scan is done. No findings were reviewed yet.'
        : scan === 'incomplete'
          ? 'The scan is incomplete. ' +
            (tools_unavailable.length
              ? plural(tools_unavailable.length, 'scanner') + ' did not run.'
              : tools_run.length
                ? 'Coverage gaps were recorded.'
                : 'No scanner ran.')
          : 'No scan results are recorded.'
  content.append(el('h1', title))
  if (findingsError) content.append(note(findingsError))
  if (tools_run.length) content.append(note('Scanners run: ' + tools_run.join(', ')))
  if (report.disclosedLimits?.length) {
    const limits = disclosure('Disclosed limits', report.disclosedLimits)
    limits.open = true
    content.append(limits)
  }
  if (report.disclosedLimits) {
    const listed = new Set(report.disclosedLimits.map((line) => line.replace(/^Scanner (?:limit|unavailable): /, '')))
    const details = [...new Set(gaps)].filter((gap) => !listed.has(gap) && !reasons.includes(gap))
    if (details.length) {
      const scanner = disclosure('Scanner details', details)
      scanner.open = true
      content.append(scanner)
    }
  }
  if (reasons.length) {
    const first = reasons[0].replace(/^One /, 'one ').replace(/\.$/, '')
    const details = disclosure('Open items', reasons)
    details.querySelector('summary').textContent = plural(reasons.length, 'open item')
    details.open = !reviewed
    content.append(reviewed ? box('review-state', note('Review incomplete: ' + first), details) : details)
  } else if (reviewed && !state && report.disclosedLimits?.length) {
    content.append(note(cap(report.stateLabel || 'complete with disclosed limits')))
  } else if (state) content.append(note(cap(state.replaceAll('_', ' '))))
  if (reviewed && !findingsError) content.append(breakdown())
  const next = el('ol')
  const step = (text, verb, fn) => next.append(el('li', text, '', action(verb, fn, 'link')))
  if (!report.target && rows.some((r) => r.patch))
    step('Connect a checkout to check the patches.', 'Choose checkout', async () => {
      const path = await choose()
      if (path) await load(report.run, path)
    })
  const sections = []
  for (const [key, name] of Object.entries(groups)) {
    const list = rows.filter((r) => r.bucket === key)
    const heading = box('line', el('h3', name, '', el('span', list.length)))
    const section = box('group', heading, note(rules[key]))
    if (list.length && next.children.length < 3) {
      const descriptions = {
        safe: 'Review changes that qualify for batch apply.',
        review: 'Inspect the patch and its review notes.',
        guided: 'Work through the remaining questions.',
      }
      step(
        descriptions[key],
        { safe: 'Review fixes', review: 'View patch', guided: 'View checklist' }[key],
        () => detail(list[0]),
      )
    }
    const selected = new Set()
    const hint = el('small', 'Select fixes to review')
    const batch = action('', () => approve([...selected], false))
    batch.hidden = true
    if (key === 'safe' && list.length) heading.append(hint, batch)
    for (const row of list) {
      const wrap = box('row')
      if (key === 'safe') {
        const check = el('input')
        check.type = 'checkbox'
        check.setAttribute('aria-label', 'Select ' + row.title)
        check.onchange = () => {
          if (check.checked) selected.add(row)
          else selected.delete(row)
          hint.hidden = !!selected.size
          batch.hidden = !selected.size
          batch.textContent = 'Review ' + plural(selected.size, 'fix').replace('fixs', 'fixes')
        }
        wrap.append(check)
      }
      const button = action('', () => detail(row))
      button.append(
        severity(row),
        el('span', row.title, '', ...(row.patch?.applied ? [el('small', applied)] : [])),
        el('span', locationOf(row.location), 'path'),
        rail(row),
      )
      wrap.append(button)
      section.append(wrap)
    }
    sections.push(section)
  }
  if (next.children.length) content.append(box('next', el('h3', 'Next steps'), next))
  if (reviewed || rows.length) content.append(...sections)
  const scanner = disclosure(
    'Scanner signals (not verified)',
    signals.map((h) => h.tool + ' · ' + h.rule + ' · ' + locationOf({ path: h.file, line: h.line })),
  )
  if (report.opaqueSemgrepNote) scanner.querySelector('summary').after(note(report.opaqueSemgrepNote))
  if (dependencies.length) {
    const count = dependencies.reduce((n, row) => n + row[4].length, signals.length)
    scanner.querySelector('summary').textContent = 'Scanner signals (not verified)  ·  ' + count
    const table = el('table', null, 'dependencies')
    const header = table.createTHead().insertRow()
    for (const title of dependencyHeaders) header.append(el('th', title))
    const body = table.createTBody()
    for (const cells of dependencies) {
      const row = body.insertRow()
      for (const lines of cells) {
        const cell = row.insertCell()
        for (const line of lines) cell.append(el('div', line))
      }
    }
    scanner.append(el('h3', 'Dependency matches'), el('p', dependencyWarning), table)
  }
  scanner.open = !reviewed
  content.append(scanner)
  const openItems = new Set(reasons)
  const decisions = dependencyUnits.filter((unit) => !openItems.has(unit))
  if (decisions.length) content.append(disclosure('Dependency coverage', decisions))
  if (reviewed)
    content.append(
      disclosure(
        'Rejected',
        rows.filter((r) => r.bucket === 'rejected').map((r) => r.title),
      ),
    )
}
function diff(patch) {
  const pre = el('pre', null, 'diff')
  pre.tabIndex = 0
  let old = 0,
    current = 0,
    inHunk = false
  let file, path, added, removed
  for (const text of patch.lines) {
    if (text.startsWith('diff --git')) {
      inHunk = false
      path = text.replace(/^diff --git "?a\//, '').split(/"? "?b\//)[0]
      added = removed = 0
      file = el('div', path, 'file')
      pre.append(file)
      continue
    }
    const hunk = text.match(/^@@ -(\d+)(?:,\d+)? \+(\d+)/)
    if (hunk) {
      old = Number(hunk[1])
      current = Number(hunk[2])
      inHunk = true
    }
    if (!inHunk) continue
    if (!inHunk || hunk || text.startsWith('\\')) {
      pre.append(el('div', text, 'file'))
      continue
    }
    const sign = text[0]
    if (sign === '+') added++
    if (sign === '-') removed++
    if (file) file.textContent = path + '   +' + added + '  −' + removed
    pre.append(
      box(
        sign === '+' ? 'add' : sign === '-' ? 'remove' : '',
        el('span', sign === '+' ? '' : old++),
        el('span', sign === '-' ? '' : current++),
        text,
      ),
    )
  }
  return pre
}
function payload(rows) {
  return {
    run: report.run,
    target: report.target,
    ids: rows.map((r) => r.id),
    sha256s: rows.map((r) => r.patch?.sha || ''),
    confirmed: true,
  }
}
function detail(row) {
  returnFocus = document.activeElement
  const p = row.patch
  panel.className = p ? 'wide' : ''
  panel.replaceChildren(
    box('line', severity(row), action('Close', closePanel, 'link')),
    el('h1', row.title),
    el('code', locationOf(row.location)),
  )
  if (row.gate.length) panel.append(rail(row, true))
  if (row.evidence) panel.append(el('h3', 'What is wrong'), el('p', row.evidence))
  if (row.trace.length)
    panel.append(
      el('h3', 'Trace'),
      el(
        'ol',
        null,
        '',
        ...row.trace.map((s) => el('li', s.note + ' ', '', el('code', locationOf(s.location)))),
      ),
    )
  panel.append(el('h3', groups[row.bucket]))
  if (p?.applied) panel.append(note(applied))
  for (const reason of row.reasons) if (!p?.applied || reason !== p.error) panel.append(note(reason))
  if (p) {
    panel.append(note(plural(p.files.length, 'file') + ' · ' + p.changes + ' changed lines'), diff(p))
    if (!p.applied && p.error && !row.reasons.includes(p.error)) panel.append(note(p.error))
    if (!report.origin) panel.append(note('A GitHub origin is required for a draft pull request.'))
    if (report.prError) panel.append(note(report.prError))
    if (!report.target) panel.append(note('Choose the checkout before exporting.'))
    panel.append(
      box(
        'actions',
        action('Apply locally', () => approve([row], false), 'primary', p.error),
        action('Open GitHub PR', () => approve([row], true), '', p.error || !report.origin || report.prError),
        action(
          'Export patch',
          async () => {
            const folder = await choose()
            if (folder) message(await request('export_patch', { ...payload([row]), folder }))
          },
          '',
          !report.target,
        ),
      ),
    )
  } else {
    const steps = row.steps.filter(Boolean)
    if (!steps.length) steps.push('Ask the maintainer to confirm the intended behavior before changing code.')
    for (const text of steps) {
      const input = el('input')
      input.type = 'checkbox'
      panel.append(el('label', null, 'step', input, text))
    }
    panel.append(
      box(
        'actions',
        action('Copy handoff prompt', async () => {
          const prompt = await request('handoff_prompt', payload([row]))
          try {
            await navigator.clipboard.writeText(prompt)
            message('Handoff copied.')
          } catch {
            const field = el('textarea')
            field.value = prompt
            field.readOnly = true
            panel.append(field)
            field.select()
            message('Use the copy shortcut to copy the selected handoff.')
          }
        }),
      ),
    )
  }
  panel.hidden = false
  panel.scrollTop = 0
  panel.querySelector('button').focus()
}
async function approve(rows, pr) {
  const paths = rows.flatMap((row) => row.patch.files.map((name) => name.toLowerCase()))
  if (new Set(paths).size !== paths.length)
    return message('Two selected fixes change the same file. Apply them one at a time.')
  const input = payload(rows)
  const remote = pr
    ? await request('draft_base', { run: input.run, target: input.target, origin: report.origin })
    : {}
  const branch = 'omgs/fix-' + input.sha256s[0].slice(0, 12)
  const verb = pr ? 'Open draft PR' : 'Apply ' + plural(rows.length, 'fix').replace('fixs', 'fixes')
  const heading = el('h2', pr ? 'Open a draft pull request' : verb + ' locally')
  heading.id = 'dialog-title'
  const cancel = action('Cancel', () => dialog.close())
  dialog.replaceChildren(
    heading,
    el(
      'p',
      pr
        ? 'Push ' +
            branch +
            ' to ' +
            report.origin +
            ' against ' +
            remote.base +
            ' (' +
            remote.tip.slice(0, 8) +
            '). Your checkout stays unchanged at ' +
            input.target +
            '.'
        : 'Change these files in ' + input.target + '. Nothing will be committed or pushed.',
    ),
  )
  for (const row of rows) {
    dialog.append(el('code', row.patch.files.join(', ')))
    if (rows.length > 1) dialog.append(el('details', null, '', el('summary', row.title), diff(row.patch)))
  }
  const title = el('input'),
    body = el('textarea')
  if (pr) {
    dialog.append(
      note('Git hooks and commit signing are skipped.'),
      el(
        'p',
        'Visibility is unknown. If this repository is public, the pull request will be visible to everyone.',
        'note',
      ),
    )
    title.value = 'Update project files'
    body.value = 'Please review these proposed changes.'
    dialog.append(el('label', 'Title', '', title), el('label', 'Body', '', body))
  }
  const confirm = action(
    verb,
    async () => {
      dialog.close()
      const result = await request(pr ? 'open_pull_request' : 'apply_patch', {
        ...input,
        ...remote,
        branch,
        origin: report.origin || '',
        title: title.value,
        body: body.value,
      })
      if (!pr) await load(input.run, input.target)
      message(result)
    },
    'primary',
  )
  title.oninput = () => (confirm.disabled = !title.value.trim())
  dialog.append(box('actions', cancel, confirm))
  dialog.showModal()
  cancel.focus()
}
async function start() {
  home()
  await window.__TAURI__.event.listen('job', ({ payload }) => {
    active = ['running', 'stopping', 'stop_failed'].includes(payload.state) ? payload : null
    if (active?.state === 'stop_failed') {
      message(active.line)
      active.line = 'Stop unconfirmed'
    }
    $('#stop').hidden = !active
    $('#stop').disabled = active?.state === 'stopping'
    $('#stop').textContent = $('#stop').disabled ? 'Stopping…' : 'Stop'
    main.inert = panel.inert = runs.disabled = $('#open').disabled = !!active
    status()
  })
  for (const path of await request('list_runs')) runs.add(new Option(path, path))
}
start().catch(message)
