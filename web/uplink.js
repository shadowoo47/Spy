// AI uplink tab: the MCP switch, the live tool-call log and commands sent by an AI.
const $ = (id) => document.getElementById(id)
const post = (body) => fetch('/api/mcp', { method: 'POST', headers: { 'X-Spy': 'dashboard', 'Content-Type': 'application/json' }, body: JSON.stringify(body) })
let on = false, seen = null, latest = 0, config = ''
const press = (id) => () => $(id).click()
const view = (name) => () => document.querySelector(`[data-view=${name}]`).click()
const named = (text) => () => [...document.querySelectorAll('#jv button')].find((b) => b.textContent === text)?.click()
const hidden = () => document.body.classList.contains('private')
const actions = {
  show_live: view('live'), show_profile: view('profile'), show_shield: view('shield'), brief: named('Brief me'),
  armor: named('Crimson armor'), focus_graph: named('Focus graph'), risks_only: press('risks'), '3d': press('g-3d'),
  spin: press('g-spin'), reset_view: press('reset-view'), pause_log: press('pause'),
  hide_names: () => { if (!hidden()) $('private').click() },
  search_log: (v) => { view('live')(); $('search').value = v; $('search').dispatchEvent(new Event('input')) },
  find_in_graph: (v) => { view('live')(); $('find').value = v; $('find').dispatchEvent(new KeyboardEvent('keydown', { key: 'Enter' })) },
}
$('mcp-switch').onclick = () => post({ on: !on })
$('private').addEventListener('click', () => setTimeout(() => post({ masked: hidden() })))
$('mcp-copy').onclick = async () => { await navigator.clipboard.writeText(config); $('mcp-copy').textContent = 'Copied' }

addEventListener('spy', ({ detail: { mcp: m } }) => {
  if (!m) return
  on = m.on
  $('mcp-switch').setAttribute('aria-checked', on)
  $('mcp-state').textContent = !on ? 'Off. AI apps get nothing.' : m.masked ? 'On. Site names are hidden from AI apps.' : 'On. Connected AI apps can read and control SPY.'
  if (!m.masked && hidden()) post({ masked: true })
  if (seen === null || m.seq < seen) seen = m.seq // never replay old commands
  for (const c of m.commands) if (c.seq > seen) { seen = c.seq; actions[c.action]?.(c.value) }
  const newest = m.calls[0]?.when ?? 0
  if (latest && newest > latest) document.body.animate([{ boxShadow: 'inset 0 0 140px #5ff2ff' }, { boxShadow: 'inset 0 0 0 #5ff2ff00' }], 1100)
  latest = newest || latest || 1
  config = JSON.stringify(m.config, null, 2)
  $('mcp-config').textContent = config
  $('mcp-tools').textContent = m.tools.join('  ·  ')
  $('mcp-calls').replaceChildren(...m.calls.map((c) => {
    const item = Object.assign(document.createElement('li'), { className: c.ok ? 'METADATA' : 'EXPOSED' })
    for (const [tag, text] of [['span', c.tool], ['span', new Date(c.when * 1000).toLocaleTimeString()], ['small', `${c.ok ? '' : 'Refused. '}${c.args}`]])
      item.append(Object.assign(document.createElement(tag), { textContent: text }))
    return item
  }))
})
