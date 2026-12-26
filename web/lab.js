// Exposure river, time machine, what-if simulator and threat hunt.
const el = (tag, props = {}, ...kids) => { const x = Object.assign(document.createElement(tag), props); x.append(...kids); return x }
const svg = (tag, attrs, text = '') => { const x = document.createElementNS('http://www.w3.org/2000/svg', tag); for (const k in attrs) x.setAttribute(k, attrs[k]); x.textContent = text; return x }
const history = new Map(), on = new Set()
let state, cursor = null, timer
const FIXES = { dns: ['Encrypted DNS', (e) => (e.kind === 'DNS' ? 'METADATA' : e.level)], https: ['HTTPS only', (e) => (e.kind === 'HTTP' ? 'PARTIAL' : e.level)], vpn: ['VPN', () => 'METADATA'] }

const slider = el('input', { type: 'range', max: 1000, value: 1000, ariaLabel: 'Time machine' })
const stamp = el('span', { textContent: 'Live' })
const river = svg('svg', { viewBox: '0 -8 720 280', class: 'lab-river', role: 'img', 'aria-label': 'Programs to protocols to exposure' })
const bars = el('div'), hunt = el('ul', { className: 'px-names' })
const seek = (v) => {
  slider.value = v
  const t = [...history.values()].map((e) => e.when)
  cursor = +v >= 1000 ? null : Math.min(...t) + ((Math.max(...t) - Math.min(...t)) * v) / 1000
  draw()
}
slider.oninput = () => { clearInterval(timer); seek(slider.value) }
const replay = el('button', { textContent: 'Replay', onclick() { clearInterval(timer); let v = 0; timer = setInterval(() => { seek((v += 10)); if (v >= 1000) clearInterval(timer) }, 80) } })
const toggles = Object.entries(FIXES).map(([key, [label]]) => el('button', { textContent: label, ariaPressed: 'false', className: 'toggle', onclick() { on.delete(key) || on.add(key); this.ariaPressed = String(on.has(key)); draw() } }))

const card = (title, ...kids) => { const p = el('section', { className: 'panel lab' }, el('h2', { textContent: title }), ...kids); p.dataset.tab = 'live'; return p }


document.querySelector('#feed').closest('.panel').before(card('Exposure river', el('div', { className: 'tools' }, replay, slider, stamp), river),
  card('What if?', el('div', { className: 'tools' }, ...toggles), bars, el('p', { textContent: 'An estimate from the requests seen.' }), el('h2', { textContent: 'Threat hunt', className: 'px-title' }), hunt))

function flow(list) {
  river.replaceChildren()
  if (!list.length) return
  const cols = [(e) => e.app || 'unknown', (e) => e.kind, (e) => e.level], xs = [110, 360, 610]
  const counts = cols.map((f) => list.reduce((m, e) => m.set(f(e), (m.get(f(e)) || 0) + 1), new Map()))
  const scale = (260 - 10 * (Math.max(...counts.map((m) => m.size)) - 1)) / list.length
  const pos = counts.map((m) => { let y = 0; return new Map([...m].map(([k, n]) => { const p = { y, out: y, in: y, h: n * scale }; y += p.h + 10; return [k, p] })) })
  for (const c of [0, 1]) {
    const pairs = list.reduce((m, e) => { const k = JSON.stringify([cols[c](e), cols[c + 1](e), e.level]); return m.set(k, (m.get(k) || 0) + 1) }, new Map())
    for (const [k, n] of [...pairs].sort()) {
      const [a, b, level] = JSON.parse(k), w = n * scale, s = pos[c].get(a), t = pos[c + 1].get(b)
      const y1 = s.out + w / 2, y2 = t.in + w / 2
      s.out += w
      t.in += w
      river.append(svg('path', { d: `M${xs[c]} ${y1}C${xs[c] + 125} ${y1} ${xs[c + 1] - 125} ${y2} ${xs[c + 1]} ${y2}`, style: `stroke:var(--${level})`, 'stroke-width': w }))
    }
  }
  pos.forEach((m, c) => m.forEach((p, k) => river.append(svg('rect', { x: xs[c] - 3, y: p.y, width: 6, height: p.h }),
    svg('text', { x: xs[c] + [-10, 0, 10][c], y: p.y + p.h / 2 + 4, 'text-anchor': ['end', 'middle', 'start'][c] }, c === 2 ? k.toLowerCase() : k))))
}
const bar = (label, levels) => {
  const n = ['EXPOSED', 'PARTIAL', 'METADATA'].map((l) => [l, levels.filter((x) => x === l).length])
  return el('div', { className: 'lab-bar' }, `${label}: ${n[0][1]} exposed`, el('div', {}, ...n.map(([l, c]) => el('i', { title: `${c} ${l.toLowerCase()}`, style: `flex:${c};background:var(--${l})` }))))
}
function draw() {
  const list = [...history.values()].filter((e) => !cursor || e.when <= cursor)
  stamp.textContent = cursor ? new Date(cursor * 1000).toLocaleTimeString() : 'Live'
  flow(list)
  bars.replaceChildren(bar('Now', list.map((e) => e.level)), bar('With fixes', list.map((e) => [...on].reduce((x, k) => ({ ...x, level: FIXES[k][1](x) }), e).level)))
  const found = [...(state?.beacons || []).map((b) => `Beacon: ${b.app} calls ${b.target} every ${b.every}s (${b.hits} times)`), ...(state?.suspects || []).map((s) => `${s.target}: ${s.why}`)]
  hunt.replaceChildren(...(found.length ? found : ['Nothing suspicious yet.']).map((t) => el('li', { textContent: t, className: found.length ? 'EXPOSED' : '' })))
}
addEventListener('spy', ({ detail }) => {
  state = detail
  for (const e of state.events) history.set(`${e.when}|${e.kind}|${e.target}|${e.path}`, e)
  while (history.size > 2000) history.delete(history.keys().next().value)
  draw()
})
