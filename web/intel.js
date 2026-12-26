// Intel tab: ISP dossier, clean streak, Geiger mode and the twelve reports.
const el = (tag, props = {}, ...kids) => { const x = Object.assign(document.createElement(tag), props); x.append(...kids); return x }
const tab = el('button', { textContent: 'Intel', ariaPressed: 'false' })
tab.dataset.view = 'intel'
document.querySelector('.tabs [data-view=uplink]').after(tab)
const log = el('div'), streak = el('span'), seen = new Set(), cards = new Map()
let audio, first = true
const geiger = el('button', { textContent: 'Geiger mode', className: 'toggle', ariaPressed: 'false', onclick() { if (audio) { audio.close(); audio = null } else audio = new AudioContext(); this.ariaPressed = String(!!audio) } })
const dossier = el('section', { className: 'jv-card in-dossier px-names' }, el('h2', { textContent: 'Your ISP’s file on you' }),
  el('div', { className: 'tools' }, geiger, streak), el('p', { textContent: 'Solid bars are what your provider can’t read.' }), log)
const wrap = el('div', { className: 'in-wrap', hidden: true }, dossier)
wrap.dataset.tab = 'intel'
document.querySelector('main').append(wrap)

function tick(level, i) {
  const o = audio.createOscillator(), g = audio.createGain(), t = audio.currentTime + i * 0.08
  o.frequency.value = { EXPOSED: 1200, PARTIAL: 600, METADATA: 300 }[level]
  g.gain.setValueAtTime(0.06, t)
  g.gain.exponentialRampToValueAtTime(0.001, t + 0.05)
  o.connect(g).connect(audio.destination)
  o.start(t)
  o.stop(t + 0.06)
}
addEventListener('spy', ({ detail: s }) => {
  s.events.slice(-9).filter((e) => !seen.has(`${e.when}|${e.target}|${e.kind}`)).forEach((e, i) => {
    seen.add(`${e.when}|${e.target}|${e.kind}`)
    const bare = e.hidden.startsWith('Nothing:')
    log.append(el('p', { className: e.level }, `${new Date(e.when * 1000).toLocaleTimeString()}  ${e.sees.replace(' (spy does not decode it)', '').slice(0, 90)}`,
      bare ? el('strong', { textContent: '  nothing hidden' }) : el('mark', { textContent: e.hidden, title: 'Hidden from your ISP' })))
    if (audio && !first) tick(e.level, i)
  })
  while (log.children.length > 9) log.firstChild.remove()
  const bad = s.events.filter((e) => e.level === 'EXPOSED').map((e) => e.when), now = Date.now() / 1000
  if (bad.length) {
    const clean = Math.max(0, Math.round(now - bad.at(-1)))
    const best = Math.max(Number(localStorage.getItem('spy-streak')) || 0, clean, ...bad.slice(1).map((t, i) => Math.round(t - bad[i])))
    localStorage.setItem('spy-streak', best)
    streak.textContent = `Clean streak: ${clean}s without an exposed request. Best: ${best}s.`
  }
  for (const [key, r] of Object.entries(s.intel || {})) {
    if (!cards.has(key)) {
      const card = el('section', { className: 'jv-card in-card px-names' }, el('h2', { textContent: r.title }), el('ul'))
      cards.set(key, card)
      wrap.append(card)
    }
    const card = cards.get(key)
    card.classList.toggle('hot', r.lines.length > 0)
    card.lastChild.replaceChildren(...(r.lines.length ? r.lines : ['All clear']).map((line) => {
      if (key === 'grades' && r.lines.length) return el('li', {}, el('b', { textContent: line[0], className: `in-grade g${line[0]}` }), line.slice(2))
      const li = el('li', { textContent: line }), pct = line.match(/: (\d+)%$/)
      if (pct) li.style.background = `linear-gradient(90deg, #4de8ff40 ${pct[1]}%, transparent ${pct[1]}%)`
      return li
    }))
  }
  first = false
})
