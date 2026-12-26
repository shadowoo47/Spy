import { createGraph, mainOf, tint } from './graph.js'
import '@fontsource/chakra-petch/500.css'
import '@fontsource/chakra-petch/700.css'
import '@fontsource/ibm-plex-mono/400.css'
import './style.css'
import './jarvis.js'
import './uplink.js'

const $ = (id) => document.getElementById(id)
const COLORS = { EXPOSED: '#ff5470', PARTIAL: '#ffbe55', METADATA: '#52d6ff' }
let state = { events: [], levels: {}, top: [], bytes: 0 }
let filter = null, pinned = null, lastSeen = 0, packets = [], drawn = ''

const size = (n) => (n > 1048576 ? `${(n / 1048576).toFixed(1)} MB` : `${(n / 1024).toFixed(1)} KB`)
// textContent only: host names and paths come from the network and are untrusted.
const el = (tag, text = '', cls = '') => Object.assign(document.createElement(tag), { textContent: text, className: cls })

function detail() {
  const e = pinned || state.events.at(-1)
  $('d-target').textContent = e ? [e.target, e.app].filter(Boolean).join(' via ') : 'Waiting for traffic'
  $('d-sees').textContent = e?.sees ?? 'Open a website to see it here.'
  $('d-hidden').textContent = e?.hidden ?? ''
  $('d-can').textContent = e?.can ?? ''
  $('live').hidden = !pinned
}

function render() {
  for (const level in COLORS) $(level).textContent = state.levels[level] || 0
  $('bytes').textContent = size(state.bytes)
  detail()
  const rows = visible()
  const key = `${filter}${query}${Boolean(frozen)}${rows.length}${rows[0]?.when}`
  if (key !== drawn) {
    drawn = key
    const feed = $('feed'), items = rows.map(logRow), keep = new Set(items)
    for (const child of [...feed.children]) if (!keep.has(child)) child.remove()
    items.forEach((item, i) => { if (feed.children[i] !== item) feed.insertBefore(item, feed.children[i] || null) })
  }
  const max = state.top[0]?.[1] || 1
  $('top').replaceChildren(...state.top.map(([name, n]) => {
    const item = el('li'), bar = el('i')
    bar.style.width = `${(n / max) * 100}%`
    item.append(el('span', name), el('span', size(n)), bar)
    return item
  }))
}

document.querySelectorAll('[data-level]').forEach((button) => {
  button.setAttribute('aria-pressed', 'false')
  button.onclick = () => {
    filter = filter === button.dataset.level ? null : button.dataset.level
    document.querySelectorAll('[data-level]').forEach((b) => b.setAttribute('aria-pressed', b.dataset.level === filter))
    render()
  }
})
$('live').onclick = () => { pinned = null; detail() }

function status(text, error) {
  $('status').textContent = text
  $('fault').textContent = error || ''
  $('fault').hidden = !error
}

async function poll() {
  try {
    const response = await fetch('/api/state', { cache: 'no-store' })
    if (!response.ok) throw new Error()
    state = await response.json()
    const fresh = state.events.filter((e) => e.when > lastSeen)
    if (fresh.length) lastSeen = fresh.at(-1).when
    watched(fresh)
    graph.update(state)
    if (!document.hidden) graph.pulse(fresh.slice(-20))
    status(state.error ? 'Capture fault' : state.mode === 'demo' ? 'Demo traffic' : 'Live capture', state.error)
    render()
    insights()
    extras()
    dispatchEvent(new CustomEvent('spy', { detail: state }))
  } catch {
    status('Offline', 'The Python backend is not responding. Check the terminal.')
  }
  setTimeout(poll, 1000)
}

let provider = ''
const graph = createGraph($('map'), { inspect: (kind, key) => inspect(kind, key), provider: () => provider })
$('reset-view').onclick = graph.reset
$('full').onclick = () => $('map').requestFullscreen()
poll()

let frozen = null, query = '', previous = null
const rates = []
const visible = () => (frozen || state.events).filter((e) => (!filter || e.level === filter)
  && `${e.kind} ${e.target} ${e.sees} ${e.app}`.toLowerCase().includes(query)).reverse()

function entry(title, value, note, percent) {
  const item = el('li')
  item.append(el('span', title), el('span', value), el('small', note))
  if (percent !== undefined) {
    const bar = el('i')
    bar.style.width = `${percent}%`
    item.append(bar)
  }
  return item
}

function insights() {
  const score = state.score
  $('score').textContent = score ?? '--'
  $('ring').style.setProperty('--v', score ?? 0)
  $('ring').style.setProperty('--c', `var(--${score >= 70 ? 'METADATA' : score >= 40 ? 'PARTIAL' : 'EXPOSED'})`)
  if (score != null) scores.push(score)
  if (scores.length > 60) scores.shift()
  $('trend').firstElementChild.setAttribute('points', scores.map((v, i) => `${i},${100 - v}`).join(' '))

  $('verdict').textContent = state.verdict
  $('profile').replaceChildren(...state.profile.map((g) =>
    entry(g.name, `${g.share}%`, `${g.strength} evidence: ${g.sites.join(', ')}`, g.share)))
  $('fixes').replaceChildren(...state.fixes.map(([problem, fix]) => entry(problem, '', fix)))
  if (!state.profile.length) $('profile').append(entry('No recognised sites yet', '', 'Browse for a moment.'))
  if (!state.fixes.length) $('fixes').append(entry('No gaps seen yet', '', 'Findings appear as traffic arrives.'))

  if (previous !== null) rates.push(Math.max(0, state.bytes - previous))
  previous = state.bytes
  if (rates.length > 60) rates.shift()
  $('rate').textContent = `${size(rates.at(-1) || 0)}/s`
  const spark = $('spark'), g = spark.getContext('2d'), peak = Math.max(1, ...rates)
  g.clearRect(0, 0, spark.width, spark.height)
  g.fillStyle = getComputedStyle(spark).getPropertyValue('--METADATA')
  rates.forEach((r, i) => g.fillRect(i * 5, spark.height * (1 - r / peak), 4, spark.height * (r / peak)))
}

$('search').oninput = (event) => { query = event.target.value.trim().toLowerCase(); render() }
$('pause').onclick = () => {
  frozen = frozen ? null : state.events
  $('pause').textContent = frozen ? 'Resume log' : 'Pause log'
  render()
}
$('export').onclick = () => {
  // A leading quote stops spreadsheet apps treating network text as a formula.
  const cell = (v) => `"${String(v).replace(/^[=+\-@]/, "'$&").replaceAll('"', '""')}"`
  const lines = visible().map((e) =>
    [new Date(e.when * 1000).toISOString(), e.level, e.kind, e.target, e.sees, e.app].map(cell).join(','))
  const link = el('a')
  link.href = URL.createObjectURL(new Blob([['time,verdict,type,destination,isp_sees,program', ...lines].join('\n')], { type: 'text/csv' }))
  link.download = 'spy-log.csv'
  link.click()
  setTimeout(() => URL.revokeObjectURL(link.href), 1000)
}

const tag = (item, level) => Object.assign(item, { className: level })
const list = (id, items, empty) => $(id).replaceChildren(...(items.length ? items : [entry(empty, '', '')]))

function extras() {
  list('alerts', state.alerts.map(([level, text]) => tag(entry(text, '', ''), level)), 'No alerts')
  list('checks', state.checks.map(([name, ok, note]) =>
    tag(entry(name, ok ? 'Good' : 'Review', note), ok ? 'METADATA' : 'PARTIAL')), 'Waiting for traffic')
  list('apps', state.apps.map(([name, count, sites]) => entry(name, `${count} sites`, sites)), 'No programs identified yet')
  list('trackers', state.trackers.map(([host, n]) => entry(host, size(n), '')), 'No trackers seen')
  $('badge').textContent = state.alerts.length || ''
}

document.querySelectorAll('[data-view]').forEach((button) => {
  button.onclick = () => {
    document.querySelectorAll('[data-view]').forEach((b) => b.setAttribute('aria-pressed', b === button))
    document.querySelectorAll('[data-tab]').forEach((p) => { p.hidden = p.dataset.tab !== button.dataset.view })
  }
})

$('report').onclick = () => {
  const section = (title, lines = []) => `\n## ${title}\n${lines.join('\n') || 'None seen'}\n`
  const text = `# SPY report\n${new Date().toLocaleString()}\nPrivacy score: ${state.score ?? 'n/a'}\n${state.verdict ?? ''}\n`
    + section('Interests', state.profile?.map((g) => `- ${g.name} ${g.share}%: ${g.sites.join(', ')}`))
    + section('Alerts', state.alerts?.map((a) => `- ${a[1]}`))
    + section('Trackers', state.trackers?.map((t) => `- ${t[0]}`))
    + section('Fixes', state.fixes?.map((f) => `- ${f[0]}: ${f[1]}`))
  const link = el('a')
  link.href = URL.createObjectURL(new Blob([text], { type: 'text/markdown' }))
  link.download = 'spy-report.md'
  link.click()
  setTimeout(() => URL.revokeObjectURL(link.href), 1000)
}

let current = null
const solo = new URLSearchParams(location.search).has('kind')
const watch = new Set(JSON.parse(localStorage.getItem('spy-watch') || '[]'))
const told = {}

function toast(message) {
  $('toast').textContent = message
  $('toast').hidden = false
  setTimeout(() => { $('toast').hidden = true }, 5000)
}

function watched(events) {
  for (const e of events) {
    if (!watch.has(e.target) || Date.now() - (told[e.target] || 0) < 60000) continue
    told[e.target] = Date.now()
    toast(`Watched site active: ${e.target}`)
    if (window.Notification?.permission === 'granted') new Notification('SPY watchlist', { body: e.target })
  }
}

function card(title, lines, level = 'METADATA', open = false) {
  const box = el('details', '', level)
  box.open = open
  box.append(el('summary', title), ...lines.filter(Boolean).map((line) => el('p', line)))
  return box
}

async function inspect(kind, key) {
  if (kind === 'request') return request(key)
  current = { kind, key }
  let data
  try {
    data = await (await fetch(`/api/detail?${new URLSearchParams(current)}`)).json()
  } catch {
    return toast('Details are unavailable. Is the backend running?')
  }
  $('i-title').textContent = key
  $('i-watch').hidden = kind !== 'site'
  $('i-watch').textContent = watch.has(key) ? 'Stop watching' : 'Watch'
  $('i-review').hidden = kind !== 'site'
  $('i-review').textContent = graph.reviewed(key) ? 'Unmark reviewed' : 'Mark reviewed'
  $('i-body').replaceChildren(
    ...data.hosts.map((x) => card(x.host, [`Sent ${size(x.up)}, received ${size(x.total - x.up)}`,
      `Category: ${x.category || 'unknown'}`, `Addresses: ${x.ips.join(', ') || 'none recorded'}`], 'METADATA', data.hosts.length === 1)),
    ...data.events.map((e) => card(`${new Date(e.when * 1000).toLocaleTimeString()} ${e.kind} ${e.target}`,
      [`ISP sees: ${e.sees}`, `Hidden: ${e.hidden}`, `ISP could: ${e.can}`, e.app && `Program: ${e.app}`], e.level)))
  if (!data.events.length) $('i-body').append(el('p', 'No recent requests recorded for this item.'))
  if (!$('inspect').open) $('inspect').showModal()
}

const kinds = { top: 'site', trackers: 'site', apps: 'app', profile: 'category' }
function pick(event) {
  const item = event.target.closest?.('#top li, #trackers li, #apps li, #profile li')
  const key = item?.firstChild.textContent
  if (!key || key.startsWith('No ') || (event.type === 'keydown' && event.key !== 'Enter')) return
  inspect(kinds[item.parentElement.id], key)
}
document.addEventListener('pointerdown', pick)
document.addEventListener('keydown', pick)
new MutationObserver(() => document.querySelectorAll('#top li, #trackers li, #apps li, #profile li')
  .forEach((li) => { li.tabIndex = 0 })).observe(document.querySelector('main'), { childList: true, subtree: true })

document.querySelectorAll('.panel h2').forEach((heading) => {
  heading.tabIndex = 0
  heading.onclick = () => heading.parentElement.classList.toggle('closed')
  heading.onkeydown = (event) => { if (event.key === 'Enter') heading.onclick() }
})

$('open-event').onclick = () => { const e = pinned || state.events.at(-1); if (e) inspect('site', e.target) }
$('i-close').onclick = () => (solo ? window.close() : $('inspect').close())
$('i-pop').onclick = () => floatWindow()
$('i-watch').onclick = () => {
  if (!watch.delete(current.key)) watch.add(current.key)
  localStorage.setItem('spy-watch', JSON.stringify([...watch]))
  window.Notification?.requestPermission()
  $('i-watch').textContent = watch.has(current.key) ? 'Stop watching' : 'Watch'
}
$('whoami').onclick = async () => {
  try {
    const info = await (await fetch('https://ipinfo.io/json')).json()
    provider = info.org.replace(/^AS\d+ /, '')
    $('who').textContent = `${info.org}. Public IP ${info.ip} (${info.city}, ${info.country})`
  } catch {
    $('who').textContent = 'Lookup failed. Try again later.'
  }
}

if (solo) {
  document.body.classList.add('solo')
  const query = new URLSearchParams(location.search)
  inspect(query.get('kind'), query.get('key'))
}

const scores = []
const theme = (name) => {
  document.documentElement.dataset.theme = name
  $('theme').textContent = name === 'dark' ? '☀' : '☾'
  $('theme').ariaLabel = $('theme').title = `Switch to ${name === 'dark' ? 'light' : 'dark'} mode`
}
theme(localStorage.getItem('spy-theme') || (matchMedia('(prefers-color-scheme: light)').matches ? 'light' : 'dark'))
$('theme').onclick = () => {
  const next = document.documentElement.dataset.theme === 'dark' ? 'light' : 'dark'
  localStorage.setItem('spy-theme', next)
  theme(next)
}
$('private').onclick = () => $('private').setAttribute('aria-pressed', document.body.classList.toggle('private'))
$('risks').onclick = () => $('risks').setAttribute('aria-pressed', graph.risks())
$('block').onclick = () => {
  // Names come from the network, so keep only well-formed host names.
  const hosts = (state.trackers || []).map(([h]) => h).filter((h) => /^[a-z0-9.-]+$/i.test(h) && /[a-z]/i.test(h))
  if (!hosts.length) return toast('No trackers to block yet')
  const link = el('a')
  link.href = URL.createObjectURL(new Blob([hosts.map((h) => `0.0.0.0 ${h}\n`).join('')]))
  link.download = 'spy-blocklist-hosts.txt'
  link.click()
  setTimeout(() => URL.revokeObjectURL(link.href), 1000)
}
$('i-review').onclick = () => { $('i-review').textContent = graph.review(current.key) ? 'Unmark reviewed' : 'Mark reviewed' }

const cache = new Map()
// An in-page window: draggable, resizable, and several can stay open.
function floatWindow() {
  const win = el('section', '', 'win'), head = el('div', '', 'tools'), close = el('button', 'Close')
  head.append(el('h3', $('i-title').textContent), close)
  win.append(head, ...[...$('i-body').children].map((c) => c.cloneNode(true)))
  const offset = 40 + (document.querySelectorAll('.win').length % 8) * 28
  win.style.left = win.style.top = `${offset}px`
  close.onclick = () => win.remove()
  head.onpointerdown = (ev) => {
    if (ev.target === close) return
    const x = ev.clientX - win.offsetLeft, y = ev.clientY - win.offsetTop
    head.setPointerCapture(ev.pointerId)
    head.onpointermove = (move) => {
      if (!head.hasPointerCapture(move.pointerId)) return
      win.style.left = `${move.clientX - x}px`
      win.style.top = `${Math.max(0, move.clientY - y)}px`
    }
  }
  document.body.append(win)
  $('inspect').close()
}
const facts = (e) => [`ISP sees: ${e.sees}`, `Hidden: ${e.hidden}`, `ISP could: ${e.can}`, e.app && `Program: ${e.app}`, e.ip && `Address: ${e.ip}`].filter(Boolean)

function logRow(e) {
  const id = String(e.when)
  if (cache.has(id)) return cache.get(id)
  const box = el('details', '', e.level), row = el('summary', '', `row ${e.level}`), acts = el('div', '', 'tools')
  row.append(el('time', new Date(e.when * 1000).toLocaleTimeString([], { hour12: false })),
    el('b', e.level.toLowerCase()), el('span', e.kind), el('span', e.target), el('span', e.app ? `${e.app}: ${e.sees}` : e.sees))
  row.onclick = () => { pinned = e; detail() }
  const pop = el('button', 'Open in new window'), look = el('button', 'Inspect destination')
  pop.onclick = () => inspect('request', id)
  look.onclick = () => inspect('site', e.target)
  acts.append(pop, look)
  box.append(row, ...facts(e).map((t) => el('p', t)), acts)
  box.style.setProperty('--svc', tint(mainOf(e.target)))
  cache.set(id, box)
  if (cache.size > 400) cache.delete(cache.keys().next().value)
  return box
}

async function request(key) {
  current = { kind: 'request', key }
  const pickOne = (list) => list.find((x) => String(x.when) === key)
  const e = pickOne(state.events) || pickOne((await (await fetch('/api/state')).json()).events)
  if (!e) return toast('That request has left the recent log')
  $('i-title').textContent = e.target
  $('i-watch').hidden = $('i-review').hidden = true
  $('i-body').replaceChildren(card(`${new Date(e.when * 1000).toLocaleTimeString()} ${e.kind}`, facts(e), e.level, true))
  if (!$('inspect').open) $('inspect').showModal()
}

$('expand').onclick = () => {
  const open = $('expand').textContent === 'Expand all'
  $('feed').querySelectorAll('details').forEach((d) => { d.open = open })
  $('expand').textContent = open ? 'Collapse all' : 'Expand all'
}
