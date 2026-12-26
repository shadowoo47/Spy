import './plus.css'
const $ = (s) => document.querySelector(s)
const el = (tag, props = {}, ...kids) => { const x = Object.assign(document.createElement(tag), props); x.append(...kids); return x }
const btn = (text, onclick) => el('button', { textContent: text, onclick })
const load = (k, d) => { try { return JSON.parse(localStorage.getItem(k)) ?? d } catch { return d } }
const save = (k, v) => localStorage.setItem(k, JSON.stringify(v))
const toast = (t) => { const x = $('#toast'); x.textContent = t; x.hidden = false; setTimeout(() => { x.hidden = true }, 3500) }
const history = new Map()
let state, base, notify = false, tour, watch = load('spy-watch-terms', [])

// Clean toolbar: everyday controls stay, the rest fold away.
const tools = $('#map').nextElementSibling, help = $('#brands').nextElementSibling
const fold = (title, ...kids) => el('details', { className: 'px-fold' }, el('summary', { textContent: title }), ...kids)
const extra = el('div', { className: 'tools' }, ...['g-ips', 'g-color', 'g-freeze', 'g-3d', 'g-spin', 'g-trace', 'g-view', 'g-png'].map((id) => $('#' + id)))
const helpFold = fold('Controls help')
help.after(fold('View options', extra), helpFold)
helpFold.append(help)
$('#brands').classList.add('px-chips')

// Telemetry, directly below Intercept detail.
const tiles = el('div', { className: 'px-tiles' }), protocols = el('div')
$('#open-event').closest('aside').append(el('h2', { textContent: 'Live telemetry', className: 'px-title' }), tiles, protocols)

// Exposed feed fills the rest of the column.
const feed = el('div', { className: 'px-feed px-names' })
const side = $('#open-event').closest('aside')
side.classList.add('px-aside')
side.append(el('h3', { textContent: 'Latest exposed', className: 'px-title' }), feed)
const locate = (name) => { const f = $('#find'); f.value = name; f.dispatchEvent(new KeyboardEvent('keydown', { key: 'Enter' })) }

const heat = el('div', { className: 'px-heat' }), matrix = el('table', { className: 'px-names' })
const delta = el('p', { textContent: 'No baseline marked.' }), watched = el('p', { className: 'px-names' })
const card = (title, ...kids) => el('div', {}, el('h3', { textContent: title }), ...kids)
const term = el('input', { placeholder: 'Site or program, then Enter', ariaLabel: 'Add to watchlist' })
const showWatch = () => watched.replaceChildren(...watch.map((w) => btn(`${w} ✕`, () => { watch = watch.filter((x) => x !== w); save('spy-watch-terms', watch); showWatch() })))
term.onkeydown = (e) => { const v = term.value.trim().toLowerCase(); if (e.key !== 'Enter' || !v) return; watch = [...new Set([...watch, v])]; save('spy-watch-terms', watch); term.value = ''; showWatch() }
const counts = () => ({ requests: history.size, sites: new Set([...history.values()].map((e) => e.target)).size, exposed: [...history.values()].filter((e) => e.level === 'EXPOSED').length })
const safe = (v) => `"${String(v ?? '').replace(/^[=+\-@]/, "'$&").replaceAll('"', '""')}"`

const alertBtn = btn('Desktop alerts: off', async () => {
  notify = !notify && 'Notification' in window && (await Notification.requestPermission()) === 'granted'
  alertBtn.textContent = `Desktop alerts: ${notify ? 'on' : 'off'}`
})
const tourBtn = btn('Start spotlight tour', () => {
  if (tour) { clearInterval(tour.id); if (tour.on) tour.on.click(); tour = null }
  else {
    tour = { i: 0 }
    tour.id = setInterval(() => { const all = [...$('#brands').children]; if (!all.length) return; tour.on?.click(); tour.on = all[tour.i++ % all.length]; tour.on.click() }, 2200)
  }
  tourBtn.textContent = tour ? 'Stop spotlight tour' : 'Start spotlight tour'
})
const panel = el('section', { className: 'panel px-kit' }, el('h2', { textContent: 'Toolkit' }), el('div', { className: 'px-grid' },
  card('Last 5 minutes', heat), card('Programs by exposure', matrix), card('Watchlist', term, watched),
  card('Baseline', delta, btn('Mark baseline now', () => { base = counts(); draw() })),
  card('Actions', el('div', { className: 'tools' }, alertBtn, tourBtn,
    btn('Copy briefing', () => { const c = counts(); navigator.clipboard.writeText(`SPY: ${c.requests} requests, ${c.sites} sites, ${c.exposed} exposed, score ${state?.score ?? '--'}`).then(() => toast('Briefing copied'), () => toast('Copy blocked')) }),
    btn('Export session CSV', () => {
      const rows = [...history.values()].map((e) => [new Date(e.when * 1000).toISOString(), e.kind, e.level, e.app, e.target].map(safe).join(','))
      el('a', { href: 'data:text/csv,' + encodeURIComponent(['time,kind,level,program,site', ...rows].join('\n')), download: 'spy-session.csv' }).click()
    })), el('p', { textContent: 'Keys: 1 to 7 switch views, / searches the graph.' }))))
panel.dataset.tab = 'kit'
panel.hidden = true
$('main').append(panel)
showWatch()

// The app already folds panels; this remembers which ones.
const folded = new Set(load('spy-folded', []))
document.querySelectorAll('.panel h2').forEach((h) => {
  const box = h.parentElement, name = box.querySelector('h2').textContent
  if (folded.has(name)) box.classList.add('closed')
  const store = () => setTimeout(() => { box.classList.contains('closed') ? folded.add(name) : folded.delete(name); save('spy-folded', [...folded]) })
  h.addEventListener('click', store)
  h.addEventListener('keydown', (e) => { if (e.key === 'Enter') store() })
})
addEventListener('keydown', (e) => {
  if (e.ctrlKey || e.metaKey || e.altKey || e.target.matches('input, textarea')) return
  if (/^[1-7]$/.test(e.key)) document.querySelectorAll('.tabs [data-view]')[e.key - 1].click()
  if (e.key === '/') { e.preventDefault(); $('#find').focus() }
})

function draw() {
  if (!state) return
  const all = [...history.values()], now = Date.now() / 1000, recent = all.filter((e) => e.when > now - 60)
  const c = counts(), top = {}, kinds = {}, apps = {}
  for (const e of all) {
    top[e.target] = (top[e.target] || 0) + 1
    kinds[e.kind] = (kinds[e.kind] || 0) + 1
    const a = (apps[e.app || e.kind] ||= { EXPOSED: 0, PARTIAL: 0, METADATA: 0 })
    a[e.level]++
  }
  tiles.replaceChildren(...[['Requests a minute', recent.length], ['Exposed share', `${c.requests ? Math.round((100 * c.exposed) / c.requests) : 0}%`],
    ['Unique sites', c.sites], ['Server IPs', new Set(all.map((e) => e.ip).filter(Boolean)).size],
    ['Busiest site', Object.entries(top).sort((a, b) => b[1] - a[1])[0]?.[0] ?? '--'], ['Last seen', all.length ? `${Math.max(0, Math.round(now - Math.max(...all.map((e) => e.when))))}s ago` : '--']]
    .map(([name, v], i) => el('div', { className: i === 4 ? 'px-names' : '' }, el('b', { textContent: v, title: i === 4 ? '' : name }), name)))
  protocols.replaceChildren(...Object.entries(kinds).map(([k, n]) => el('label', {}, `${k} ${n}`, el('meter', { max: all.length, value: n }))))
  heat.replaceChildren(...Array.from({ length: 60 }, (_, i) => {
    const from = now - (60 - i) * 5, hit = all.filter((e) => e.when >= from && e.when < from + 5)
    const level = ['EXPOSED', 'PARTIAL', 'METADATA'].find((l) => hit.some((e) => e.level === l))
    return el('i', { className: level || '', title: `${hit.length} requests` })
  }))
  matrix.replaceChildren(...[['Program', 'Exposed', 'Partial', 'Metadata'], ...Object.entries(apps).slice(0, 6).map(([n, a]) => [n, a.EXPOSED, a.PARTIAL, a.METADATA])]
    .map((row) => el('tr', {}, ...row.map((v) => el('td', { textContent: v })))))
  const bad = all.filter((e) => e.level === 'EXPOSED').sort((a, b) => b.when - a.when).slice(0, 30)
  const stamp = `${bad.length}:${bad[0]?.when}`
  if (feed.dataset.stamp !== stamp) {
    feed.dataset.stamp = stamp
    feed.replaceChildren(...(bad.length ? bad.map((e) => el('button', { onclick: () => locate(e.target), title: 'Show on graph' },
      el('b', { textContent: e.target }), el('span', { textContent: `${new Date(e.when * 1000).toLocaleTimeString()}, ${e.app || e.kind}` }))) : [el('p', { textContent: 'Nothing exposed yet.' })]))
  }
  if (base) delta.textContent = `Since baseline: +${c.requests - base.requests} requests, +${c.sites - base.sites} sites, +${c.exposed - base.exposed} exposed.`
}
addEventListener('spy', ({ detail }) => {
  const first = !state
  state = detail
  for (const e of state.events) {
    const key = `${e.when}|${e.kind}|${e.target}|${e.path}`
    if (history.has(key)) continue
    history.set(key, e)
    if (history.size > 5000) history.delete(history.keys().next().value)
    if (first) continue
    const hit = watch.find((w) => `${e.target} ${e.app}`.toLowerCase().includes(w))
    if (hit) toast(`Watchlist: ${e.target}`)
    if (notify && (hit || e.level === 'EXPOSED')) new Notification('SPY', { body: `${e.level}: ${e.target}`, tag: e.target })
  }
  draw()
})
