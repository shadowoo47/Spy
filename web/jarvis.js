// HUD layer: reads the state main.js announces and leaves existing features alone.
import './jarvis.css'
import './lab.js'
import './intel.js'
import './plus.js'
import './guard.js'

const $ = (id) => document.getElementById(id)
const make = (tag, props = {}, ...kids) => { const x = Object.assign(document.createElement(tag), props); x.append(...kids); return x }
const still = matchMedia('(prefers-reduced-motion: reduce)').matches
const color = (name) => getComputedStyle(document.body).getPropertyValue(`--${name}`).trim()
const started = Date.now(), seen = new Set()
let state, last = 0, spoke = 0, voice = false, beep = false, audio, level = 'Standing by'

const canvas = (label, height = 420) => make('canvas', { width: 520, height, role: 'img', ariaLabel: label })
const card = (title, ...kids) => make('section', { className: 'jv-card' }, make('h2', { textContent: title }), ...kids)
const core = canvas('Threat level'), radar = canvas('Radar of destinations'), time = canvas('Activity in the last 60 seconds', 90)
const mix = make('div'), secure = make('p'), meter = make('meter', { min: 0, max: 100, low: 40, high: 70, optimum: 100 })
const fresh = make('ul', { id: 'jv-new' }), clock = make('p', { className: 'jv-clock' })
const tape = make('div', { className: 'jv-tape' }, make('span'))
const vitals = make('div', { className: 'jv-vitals' })
const note = (text) => { $('toast').textContent = text; $('toast').hidden = false; setTimeout(() => { $('toast').hidden = true }, 4000) }

// Liam is an online Microsoft voice made by the backend from fixed phrases (no site names).
const player = new Audio()
let actx, spec
function offline(text) {
  const voice = speechSynthesis.getVoices().find((v) => v.localService && v.lang.startsWith('en'))
  if (!voice) return note('No voice available')
  speechSynthesis.cancel()
  speechSynthesis.speak(Object.assign(new SpeechSynthesisUtterance(text), { voice }))
}
function say(kind, text) {
  if (!spec) {
    actx = new AudioContext()
    spec = actx.createAnalyser()
    spec.fftSize = 128
    actx.createMediaElementSource(player).connect(spec).connect(actx.destination)
  }
  actx.resume()
  player.src = `/api/tts?say=${kind}&t=${Date.now()}`
  player.play().catch(() => { note('Liam is unavailable, using the offline voice'); offline(text) })
}
function brief() {
  if (state) say('brief', `Threat level ${level}. Privacy score ${state.score ?? 'not ready'}.`)
}
function ping() {
  audio ||= new AudioContext()
  const tone = audio.createOscillator(), gain = audio.createGain(), end = audio.currentTime + 0.25
  tone.frequency.value = 880
  gain.gain.setValueAtTime(0.08, audio.currentTime)
  gain.gain.exponentialRampToValueAtTime(0.001, end)
  tone.connect(gain).connect(audio.destination)
  tone.start()
  tone.stop(end)
}
function snapshot() {
  const link = make('a', { download: 'spy-snapshot.json', href: URL.createObjectURL(new Blob([JSON.stringify(state, null, 2)])) })
  link.click()
  setTimeout(() => URL.revokeObjectURL(link.href), 1000)
}
const focus = () => document.body.classList.toggle('jv-focus')

const press = (id) => () => $(id).click()
const commands = { brief, snapshot, focus, theme: press('theme'), hide: press('private'), risks: press('risks'), spin: press('g-spin'), '3d': press('g-3d'), freeze: press('g-freeze'), reset: press('reset-view'), report: press('report'), csv: press('export'),
  find: (q) => { $('find').value = q; $('find').dispatchEvent(new KeyboardEvent('keydown', { key: 'Enter' })) } }
const input = make('input', { placeholder: 'Type a command, then press Enter', ariaLabel: 'Command' })
const box = make('dialog', { className: 'jv-console' }, input, make('p', { textContent: Object.keys(commands).join(', ') }))
const open = () => { if (!box.open) box.showModal() }
input.onkeydown = (e) => {
  if (e.key !== 'Enter') return
  e.preventDefault()
  const [name, ...rest] = input.value.trim().split(' ')
  const run = commands[name.toLowerCase()]
  if (!run) return note(`Unknown command: ${name}`)
  box.close()
  input.value = ''
  run(rest.join(' '))
}
addEventListener('keydown', (e) => { if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') { e.preventDefault(); open() } })

const button = (text, action, on) => {
  const b = make('button', { textContent: text, className: 'toggle' })
  if (on !== undefined) b.ariaPressed = String(on)
  b.onclick = () => { const result = action(); if (on !== undefined) b.ariaPressed = String(result) }
  return b
}
const bar = make('div', { className: 'tools' }, button('Brief me', brief), button('Voice alerts', () => (voice = !voice), false),
  button('Alert sound', () => { beep = !beep; if (beep) ping(); return beep }, false), button('Commands (Ctrl+K)', open),
  button('Focus graph', focus, false), button('Save snapshot', snapshot),
  button('Crimson armor', () => (document.documentElement.dataset.suit = document.documentElement.dataset.suit ? '' : 'red') === 'red', false), button('HUD', () => document.body.classList.toggle('hud'), true), clock)
document.querySelector('main').before(make('div', { id: 'jv' }, bar, Object.assign(make('div', { className: 'jv-grid' },
  card('Reactor core', core, vitals), card('Radar', radar), card('Signal', time, mix, secure, meter), card('New this session', fresh)), { id: 'jv-telemetry' })))
$('jv-telemetry').dataset.tab = 'live'
document.querySelector('.stats').dataset.tab = 'live'
document.body.append(tape, box)
document.body.classList.add('hud')
$('map').closest('.panel').classList.add('jv-graph')

addEventListener('spy', ({ detail: s }) => {
  state = s
  level = s.score == null ? 'Standing by' : s.score >= 70 ? 'Low risk' : s.score >= 40 ? 'Elevated' : 'High risk'
  const news = s.events.filter((e) => e.when > last)
  if (news.length) {
    const first = !last
    last = news.at(-1).when
    for (const e of news) {
      if (seen.has(e.target)) continue
      seen.add(e.target)
      fresh.prepend(make('li', { className: e.level }, make('span', { textContent: e.target }), make('span', { textContent: new Date(e.when * 1000).toLocaleTimeString() })))
    }
    while (fresh.children.length > 7) fresh.lastChild.remove()
    const bad = news.filter((e) => e.kind === 'HTTP')
    if (!first && bad.length && Date.now() - spoke > 8000) {
      spoke = Date.now()
      if (beep) ping()
      if (voice) bad.some((e) => e.tags?.length) ? say('attack', 'Warning. Attack pattern.') : say('http', 'Warning. Unencrypted web request.')
    }
    tape.firstChild.textContent = s.events.slice(-6).reverse().map((e) => `${e.level} ${e.kind} ${e.target}`).join('  ///  ')
  }
  vitals.replaceChildren(...[['Destinations', new Set(s.events.map((e) => e.target)).size], ['Programs', s.apps.length], ['Trackers', s.trackers.length], ['Alerts', s.alerts.length]]
    .map(([name, n]) => make('div', {}, make('b', { textContent: n }), name)))
  const total = Object.values(s.levels).reduce((a, b) => a + b, 0) || 1
  for (const l of ['EXPOSED', 'PARTIAL', 'METADATA']) $(l).parentElement.style.setProperty('--p', (100 * (s.levels[l] || 0)) / total)
  const kinds = {}
  for (const e of s.events) kinds[e.kind] = (kinds[e.kind] || 0) + 1
  mix.replaceChildren(...Object.entries(kinds).map(([kind, n]) => {
    const fill = make('i')
    fill.style.width = `${(n / s.events.length) * 100}%`
    return make('div', { className: 'jv-bar' }, `${kind} ${n}`, fill)
  }))
  const safe = s.events.length ? Math.round((100 * s.events.filter((e) => e.level !== 'EXPOSED').length) / s.events.length) : 0
  meter.value = safe
  secure.textContent = `${safe}% of recent requests not exposed`
  const g = time.getContext('2d'), now = Date.now() / 1000, stack = Array(60).fill(0)
  g.clearRect(0, 0, 520, 90)
  for (const e of s.events) {
    const i = 59 - Math.floor(now - e.when)
    if (i < 0 || i > 59) continue
    g.fillStyle = color(e.level)
    g.fillRect(i * 8.66, 84 - stack[i]++ * 7, 7, 5)
  }
})

function arc(g, r, a, b, width, style, alpha = 1) {
  g.beginPath()
  g.arc(0, 0, r, a, b)
  g.lineWidth = width
  g.strokeStyle = style
  g.globalAlpha = alpha
  g.stroke()
  g.globalAlpha = 1
}
function draw(now) {
  requestAnimationFrame(draw)
  const t = still ? 0 : now / 1000, hud = color('hud'), gold = color('gold')
  const tone = level === 'High risk' ? color('EXPOSED') : level === 'Elevated' ? color('PARTIAL') : hud
  let g = core.getContext('2d')
  g.clearRect(0, 0, 520, 420)
  g.save()
  g.translate(260, 210)
  for (let i = 0; i < 120; i++) { const a = (i * Math.PI) / 60 + t * 0.05; arc(g, 192, a, a + 0.01, i % 10 ? 8 : 20, i % 10 ? hud : gold, i % 10 ? 0.4 : 1) }
  for (const [r, w, speed, len] of [[172, 2, 0.5, 1.4], [162, 6, -0.35, 0.45], [104, 2, 1.1, 1.7]])
    for (let k = 0; k < 3; k++) arc(g, r, t * speed + k * 2.094, t * speed + k * 2.094 + len, w, hud, 0.85)
  g.shadowBlur = 22
  g.shadowColor = hud
  for (let i = 0; i < 10; i++) { const a = i * 0.628 - t * 0.25; arc(g, 136, a, a + 0.48, 30, hud, 0.22 + 0.2 * (1 + Math.sin(t * 3 - i * 0.63))) }
  g.shadowColor = tone
  arc(g, 114, -1.571, -1.571 + ((state?.score ?? 0) / 100) * 6.283, 7, tone)
  if (spec && !player.paused) {
    const data = new Uint8Array(64)
    spec.getByteFrequencyData(data)
    for (let i = 0; i < 96; i++) { const a = (i * Math.PI) / 48; arc(g, 82 + data[i % 48] / 10, a, a + 0.03, data[i % 48] / 9 + 2, gold) }
  }
  const glow = g.createRadialGradient(0, 0, 0, 0, 0, 96)
  glow.addColorStop(0, tone + 'aa')
  glow.addColorStop(1, tone + '00')
  g.fillStyle = glow
  g.fillRect(-96, -96, 192, 192)
  g.fillStyle = color('text')
  g.textAlign = 'center'
  g.font = "700 68px 'Chakra Petch'"
  g.fillText(state?.score ?? '--', 0, 16)
  g.font = "500 18px 'Chakra Petch'"
  g.fillText(level, 0, 46)
  g.restore()

  g = radar.getContext('2d')
  g.clearRect(0, 0, 520, 420)
  g.save()
  g.translate(260, 210)
  const sweep = t * 1.6, beam = g.createConicGradient(sweep, 0, 0)
  beam.addColorStop(0, hud + '00')
  beam.addColorStop(0.7, hud + '00')
  beam.addColorStop(1, hud + '99')
  g.fillStyle = beam
  g.beginPath()
  g.moveTo(0, 0)
  g.arc(0, 0, 188, 0, 7)
  g.fill()
  for (const r of [62, 124, 188]) arc(g, r, 0, 7, 1.5, hud, 0.55)
  for (let i = 0; i < 8; i++) { g.rotate(Math.PI / 4); g.fillStyle = hud + '44'; g.fillRect(14, 0, 174, 1) }
  let labels = 0
  for (const [name, risk] of new Map(state?.events.map((e) => [e.target, e.level]))) {
    let hash = 0
    for (const c of name) hash = (hash * 31 + c.charCodeAt(0)) % 628
    const r = { EXPOSED: 62, PARTIAL: 124, METADATA: 166 }[risk], x = r * Math.cos(hash / 100), y = r * Math.sin(hash / 100)
    g.fillStyle = g.shadowColor = color(risk)
    g.shadowBlur = 14
    g.beginPath()
    g.arc(x, y, 7, 0, 7)
    g.fill()
    if (labels++ < 5 && !document.body.classList.contains('private')) { g.font = "15px 'IBM Plex Mono'"; g.textAlign = x > 0 ? 'right' : 'left'; g.fillText(name, x + (x > 0 ? -12 : 12), y - 9) }
  }
  g.restore()
}
requestAnimationFrame(draw)
setInterval(() => {
  const up = Math.floor((Date.now() - started) / 1000)
  const rate = state?.events.filter((e) => e.when > Date.now() / 1000 - 60).length ?? 0
  clock.textContent = `${new Date().toLocaleTimeString()} | session ${Math.floor(up / 60)}m ${up % 60}s | ${rate} requests a minute`
}, 1000)

if (!still && !location.search.includes('kind')) {
  const boot = make('pre', { className: 'jv-boot', onclick() { this.remove() } })
  document.body.append(boot)
  ;['Starting SPY interface', 'Linking capture feed', 'Calibrating radar', 'All systems ready'].forEach((line, i) => setTimeout(() => boot.append(`> ${line}\n`), i * 450))
  setTimeout(() => boot.remove(), 2300)
}
