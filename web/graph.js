// Force-directed graph: your PC -> programs -> sites, with badges for what is visible.
import { forceCollide, forceLink, forceManyBody, forceSimulation, forceX, forceY, forceZ } from 'd3-force-3d'

const COLOR = { EXPOSED: '#ff4f79', PARTIAL: '#ffc15a', METADATA: '#4de8ff' }
const RANK = { EXPOSED: 3, PARTIAL: 2, METADATA: 1 }
const FLAG = { DNS: 'DNS', HTTP: 'HTTP', TLS: 'Name seen', QUIC: 'Name seen' }
const FLAG_COLOR = { DNS: COLOR.EXPOSED, HTTP: COLOR.EXPOSED, Tracker: COLOR.EXPOSED, SQLi: COLOR.EXPOSED, XSS: COLOR.EXPOSED, RCE: COLOR.EXPOSED, 'Name seen': COLOR.PARTIAL }

const BRAND = { claude: '#d97757', anthropic: '#d97757', chatgpt: '#19c3a6', openai: '#19c3a6', spotify: '#1ed760', youtube: '#ff3d3d', github: '#a371f7', google: '#4285f4', facebook: '#1877f2', instagram: '#e1306c', discord: '#5865f2', reddit: '#ff6a2b', whatsapp: '#25d366', tiktok: '#ff4fa3' }
const hues = new Map()
export const mainOf = (host) => {
  if (/^[\d.]+$|:/.test(host)) return host
  const p = host.split('.')
  return p.slice(p.length > 2 && p.at(-1).length === 2 && p.at(-2).length <= 3 ? -3 : -2).join('.')
}
export const tint = (main) => {
  if (!hues.has(main)) hues.set(main, BRAND[main.split('.')[0]] || `hsl(${(hues.size * 137.5 + 200) % 360} 70% 62%)`)
  return hues.get(main)
}

export function createGraph(canvas, { inspect, provider }) {
  const ctx = canvas.getContext('2d')
  const still = matchMedia('(prefers-reduced-motion: reduce)').matches
  const root = { id: 'pc', type: 'root', label: 'Your PC', r: 26, x: 0, y: 0, z: 0, fx: 0, fy: 0, fz: 0, flags: new Set() }
  const nodes = new Map([[root.id, root]]), links = new Map()
  let visible = [root], edges = [], packets = [], hover = null, drag = null, touched = false
  let view = { x: 0, y: 0, k: 1 }, last = performance.now(), dirty = false
  const off = new Set(), marked = new Set(JSON.parse(localStorage.getItem('spy-reviewed') || '[]'))
  let deep = true, spin = false, trace = false, yaw = 0.4, pitch = 0.25, face = 0
  let only = false, ips = true, brand = true, still2 = false, spot = null, chips = ''
  const sim = forceSimulation(visible, 3)
    .force('charge', forceManyBody().strength(-320))
    .force('link', forceLink().distance((l) => (l.source === root ? 140 : l.source.type === 'site' ? 55 : 100)))
    .force('collide', forceCollide((n) => n.r + 24 + n.flags.size * 10))
    .force('x', forceX().strength(0.03))
    .force('y', forceY().strength(0.06))
    .force('z', forceZ().strength(0.06))
    .stop()

  function node(id, props, near) {
    if (!nodes.has(id)) {
      nodes.set(id, { id, level: 'METADATA', flags: new Set(), seen: 0,
        x: near.x + Math.random() * 80 - 40, y: near.y + Math.random() * 80 - 40, z: deep ? (near.z || 0) + Math.random() * 80 - 40 : 0, ...props })
      dirty = true
    }
    return nodes.get(id)
  }
  function link(source, target) {
    const key = `${source.id}>${target.id}`
    if (!links.has(key)) {
      links.set(key, { source, target })
      dirty = true
    }
  }
  function rebuild(alpha = 0.6) {
    const ok = (x) => (x.type === 'ip' ? ips && !only : (x.type === 'app' || !off.has(x.level)) && (!only || x.risk))
    const reached = new Set([root])
    edges = []
    for (const from of reached) {
      if (from.collapsed) continue
      for (const l of links.values()) if (l.source === from && ok(l.target)) { edges.push(l); reached.add(l.target) }
    }
    visible = [...reached]
    sim.nodes(visible)
    const mains = [...new Set(visible.filter((x) => x.type === 'site').map((x) => x.main))]
    if (mains.join() !== chips) {
      chips = mains.join()
      document.getElementById('brands').replaceChildren(...mains.map((m) => {
        const b = Object.assign(document.createElement('button'), { textContent: m })
        b.style.borderColor = b.style.color = tint(m)
        b.onclick = () => { spot = spot === m ? null : m }
        return b
      }))
    }
    sim.force('link').links(edges)
    sim.alpha(alpha)
    dirty = false
  }

  function update(state) {
    for (const e of state.events) {
      const name = e.kind === 'DNS' ? 'DNS lookups' : e.app || 'Unknown program'
      const hub = node(`app:${name}`, { type: 'app', label: name, r: 16 }, root)
      const site = node(`site:${e.target}`, { type: 'site', label: e.target, r: 11 }, hub)
      link(root, hub)
      const main = mainOf(e.target)
      const top = main === e.target ? site : node(`site:${main}`, { type: 'site', label: main, r: 14 }, hub)
      site.main = top.main = main
      top.seen = Math.max(top.seen, e.when)
      link(hub, top)
      if (top !== site) link(top, site)
      if (e.ip && (e.kind === 'TLS' || e.kind === 'QUIC')) {
        const server = node(`ip:${e.ip}`, { type: 'ip', label: e.ip, r: 6, main }, site)
        link(site, server)
      }
      site.seen = Math.max(site.seen, e.when)
      let leaf = site
      if (e.path && e.path !== '/') {
        leaf = node(`dir:${e.target}${e.path}`, { type: 'dir', label: e.path, site: e.target, r: 8 }, site)
        link(site, leaf)
      }
      for (const n of new Set([top, site, leaf])) if (RANK[e.level] > RANK[n.level]) { n.level = e.level; dirty = true }
      if (FLAG[e.kind]) site.flags.add(FLAG[e.kind])
      for (const t of e.tags || []) leaf.flags.add(t)
      if (e.level === 'EXPOSED') hub.risk = top.risk = site.risk = leaf.risk = true
    }
    for (const [host] of state.trackers) nodes.get(`site:${host}`)?.flags.add('Tracker')
    // Drop old sites so the graph stays readable.
    const recent = new Set(state.events.map((e) => e.target))
    const sites = [...nodes.values()].filter((n) => n.type === 'site').sort((a, b) => b.seen - a.seen)
    for (const old of sites.slice(45).filter((n) => !recent.has(n.label))) {
      nodes.delete(old.id)
      for (const [key, l] of links) {
        if (l.source === old && l.target.type !== 'ip') nodes.delete(l.target.id)
        if (l.target === old || l.source === old) links.delete(key)
      }
      dirty = true
    }
    if (dirty) rebuild()
  }

  function pulse(events) {
    if (still) return
    events.forEach((e, i) => packets.push({ level: e.level, site: `site:${mainOf(e.target)}`,
      hub: `app:${e.kind === 'DNS' ? 'DNS lookups' : e.app || 'Unknown program'}`, t: -i * 0.07 }))
  }

  function dot(x, y, r, color) {
    ctx.beginPath()
    ctx.arc(x, y, r, 0, Math.PI * 2)
    ctx.fillStyle = ctx.shadowColor = color
    ctx.shadowBlur = 18
    ctx.fill()
    ctx.shadowBlur = 0
  }
  function pill(text, x, y, color) {
    const width = ctx.measureText(text).width + 12
    ctx.beginPath()
    ctx.roundRect(x - width / 2, y - 9, width, 18, 9)
    ctx.fillStyle = getComputedStyle(canvas).getPropertyValue('--surface')
    ctx.strokeStyle = color
    ctx.lineWidth = 1
    ctx.fill()
    ctx.stroke()
    ctx.fillStyle = color
    ctx.fillText(text, x, y)
  }
  function fit(w, h) {
    const xs = visible.map((n) => n.sx), ys = visible.map((n) => n.sy)
    const x0 = Math.min(...xs) - 90, x1 = Math.max(...xs) + 90, y0 = Math.min(...ys) - 60, y1 = Math.max(...ys) + 50
    const k = Math.min(1.3, w / (x1 - x0), h / (y1 - y0))
    view = { k, x: (-(x0 + x1) / 2) * k, y: (-(y0 + y1) / 2) * k }
  }

  function frame(now) {
    requestAnimationFrame(frame)
    const dt = Math.min((now - last) / 1000, 0.05)
    last = now
    const w = canvas.clientWidth, h = canvas.clientHeight, dpr = devicePixelRatio
    if (!w || !h) return
    if (canvas.width !== Math.round(w * dpr) || canvas.height !== Math.round(h * dpr)) {
      canvas.width = Math.round(w * dpr)
      canvas.height = Math.round(h * dpr)
    }
    if (!still2 && sim.alpha() > sim.alphaMin()) sim.tick()
    if (spin && !drag) yaw += dt * 0.25
    const a = deep ? yaw : 0, b = deep ? pitch : 0
    for (const n of nodes.values()) {
      const x = n.x * Math.cos(a) + n.z * Math.sin(a), depth = n.z * Math.cos(a) - n.x * Math.sin(a)
      n.d = n.y * Math.sin(b) + depth * Math.cos(b)
      n.s = 900 / Math.max(250, 900 + n.d)
      n.sx = x * n.s
      n.sy = (n.y * Math.cos(b) - depth * Math.sin(b)) * n.s
    }
    if (!touched) fit(w, h)
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0)
    ctx.clearRect(0, 0, w, h)
    ctx.setTransform(dpr * view.k, 0, 0, dpr * view.k, dpr * (w / 2 + view.x), dpr * (h / 2 + view.y))
    const css = getComputedStyle(canvas), tone = (v) => css.getPropertyValue(v).trim()
    const hide = document.body.classList.contains('private')
    ctx.font = "11px 'IBM Plex Mono', monospace"
    ctx.textAlign = 'center'
    ctx.textBaseline = 'middle'
    const near = hover && new Set([hover, ...edges.flatMap((l) =>
      l.source === hover ? [l.target] : l.target === hover ? [l.source] : [])])

    if (trace && near) for (let cur = hover, up; (up = edges.find((l) => l.target === cur)); cur = up.source) near.add(up.source)

    for (const l of edges) {
      ctx.globalAlpha = !near || (near.has(l.source) && near.has(l.target)) ? 1 : 0.1
      if (spot && l.target.main !== spot && l.source !== root) ctx.globalAlpha = 0.08
      ctx.beginPath()
      ctx.moveTo(l.source.sx, l.source.sy)
      ctx.lineTo(l.target.sx, l.target.sy)
      ctx.strokeStyle = brand && l.target.main ? tint(l.target.main) : tone('--edge')
      ctx.lineWidth = 1.4
      ctx.stroke()
    }
    ctx.globalAlpha = 1
    packets = packets.filter((p) => p.t < 1)
    for (const p of packets) {
      p.t += dt * 0.6
      const hub = nodes.get(p.hub), site = nodes.get(p.site)
      if (p.t < 0 || !hub || !site) continue
      const [a, b, u] = p.t < 0.5 ? [root, hub, p.t * 2] : [hub, hub.collapsed ? hub : site, p.t * 2 - 1]
      dot(a.sx + (b.sx - a.sx) * u, a.sy + (b.sy - a.sy) * u, 3.5, COLOR[p.level])
    }

    for (const n of [...visible].sort((p, q) => q.d - p.d)) {
      ctx.save()
      ctx.translate(n.sx, n.sy)
      ctx.scale(n.s, n.s)
      ctx.translate(-n.x, -n.y)
      ctx.globalAlpha = !near || near.has(n) ? 1 : 0.15
      const fog = Math.min(1, Math.max(0.45, n.s ** 2))
      if (spot && n !== root && n.main !== spot && n.type !== 'app') ctx.globalAlpha = 0.1
      const color = n === root ? '#3d8bff' : n.type === 'app' ? '#8ea3b8'
        : n.type === 'dir' ? ([...n.flags].length ? COLOR.EXPOSED : '#77879a')
        : n.flags.has('Tracker') ? COLOR.EXPOSED : COLOR[n.level]
      if (color === COLOR.EXPOSED || n === root) {
        ctx.beginPath()
        ctx.arc(n.x, n.y, n.r + 6 + (still ? 0 : 3 * Math.sin(now / 300)), 0, Math.PI * 2)
        ctx.strokeStyle = `${color}88`
        ctx.lineWidth = 1.5
        ctx.stroke()
      }
      ctx.globalAlpha *= fog
      const own = brand && (n.type === 'site' || n.type === 'ip')
      dot(n.x, n.y, n.r, own ? tint(n.main) : color)
      if (own && n.type === 'site') {
        ctx.beginPath()
        ctx.arc(n.x, n.y, n.r + 3, 0, Math.PI * 2)
        ctx.strokeStyle = color
        ctx.lineWidth = 2
        ctx.stroke()
      }
      ctx.fillStyle = '#04101b'
      ctx.fillText(n === root ? 'PC' : n.type === 'app' ? (n.collapsed ? '+' : '−') : color === COLOR.EXPOSED ? '!' : '', n.x, n.y)
      if (n.type === 'ip' ? n === hover || view.k > 1 : n.type !== 'site' || view.k > 0.55 || n === hover) {
        ctx.fillStyle = tone('--text')
        ctx.fillText(hide && n !== root ? '••••' : n.label.slice(0, 28), n.x, n.y + n.r + 12)
      }
      ;[...n.flags].slice(0, 3).forEach((flag, i) => pill(flag, n.x, n.y - n.r - 13 - i * 20, FLAG_COLOR[flag]))
      if (marked.has(n.label)) {
        ctx.beginPath()
        ctx.arc(n.x, n.y, n.r + 4, 0, Math.PI * 2)
        ctx.setLineDash([4, 3])
        ctx.strokeStyle = '#2fbf71'
        ctx.lineWidth = 2.5
        ctx.stroke()
        ctx.setLineDash([])
      }
      if (n === root && provider()) {
        ctx.fillStyle = '#ffc15a'
        ctx.fillText(`via ${provider()}`.slice(0, 34), n.x, n.y + n.r + 27)
      }
      ctx.restore()
    }
    ctx.globalAlpha = 1
  }

  const world = (ev) => [(ev.offsetX - canvas.clientWidth / 2 - view.x) / view.k,
    (ev.offsetY - canvas.clientHeight / 2 - view.y) / view.k]
  const nodeAt = (ev) => {
    const [x, y] = world(ev)
    return [...visible].sort((p, q) => p.d - q.d).find((n) => Math.hypot(n.sx - x, n.sy - y) < n.r * n.s + 7) || null
  }
  canvas.onpointerdown = (ev) => {
    canvas.setPointerCapture(ev.pointerId)
    drag = { node: nodeAt(ev), x: ev.offsetX, y: ev.offsetY, moved: false, pan: ev.shiftKey || ev.button === 2 }
    touched = true
  }
  canvas.onpointermove = (ev) => {
    if (!drag) {
      hover = nodeAt(ev)
      canvas.style.cursor = hover ? 'pointer' : 'grab'
      canvas.title = !hover || hover === root || document.body.classList.contains('private') ? ''
        : [hover.label, hover.level.toLowerCase(), ...hover.flags].join(' | ')
      return
    }
    const dx = ev.offsetX - drag.x, dy = ev.offsetY - drag.y
    if (!drag.moved && Math.hypot(dx, dy) < 4) return
    drag.moved = true
    if (drag.node && drag.node !== root) {
      const n = drag.node, u = dx / (view.k * n.s), v = dy / (view.k * n.s), a = deep ? yaw : 0, b = deep ? pitch : 0
      n.fx = n.x += u * Math.cos(a) + v * Math.sin(b) * Math.sin(a)
      n.fy = n.y += v * Math.cos(b)
      n.fz = n.z += u * Math.sin(a) - v * Math.sin(b) * Math.cos(a)
      sim.alpha(0.3)
    } else if (deep && !drag.pan) {
      yaw -= dx * 0.008
      pitch = Math.max(-1.5, Math.min(1.5, pitch + dy * 0.008))
    } else {
      view.x += dx
      view.y += dy
    }
    drag.x = ev.offsetX
    drag.y = ev.offsetY
  }
  canvas.onpointerup = (ev) => {
    const done = drag
    drag = null
    const n = done?.node
    if (!n || done.moved || ev.button === 2) return
    if (n.type === 'site') inspect('site', n.label)
    else if (n.type === 'dir') inspect('site', n.site)
    else if (n.type === 'app') {
      if (ev.shiftKey && !['DNS lookups', 'Unknown program'].includes(n.label)) inspect('app', n.label)
      else {
        n.collapsed = !n.collapsed
        rebuild(0.4)
      }
    }
  }
  canvas.onpointerleave = () => { hover = null }
  canvas.addEventListener('wheel', (ev) => {
    ev.preventDefault()
    touched = true
    const k = Math.min(4, Math.max(0.2, view.k * Math.exp(-ev.deltaY * 0.0015)))
    const [x, y] = world(ev)
    view = { k, x: view.x + x * (view.k - k), y: view.y + y * (view.k - k) }
  }, { passive: false })

  function reset() {
    touched = spin = false
    yaw = 0.4
    pitch = 0.25
    document.getElementById('g-spin').setAttribute('aria-pressed', false)
    for (const n of nodes.values()) {
      n.collapsed = false
      if (n !== root) n.fx = n.fy = n.fz = null
    }
    rebuild()
  }
  document.querySelectorAll('.key').forEach((b) => {
    b.onclick = () => {
      if (!off.delete(b.dataset.l)) off.add(b.dataset.l)
      b.setAttribute('aria-pressed', !off.has(b.dataset.l))
      rebuild()
    }
  })
  const find = document.getElementById('find')
  find.onkeydown = (ev) => {
    const q = find.value.trim().toLowerCase()
    if (ev.key !== 'Enter' || !q) return
    const n = visible.find((x) => x !== root && x.label.toLowerCase().includes(q))
    find.classList.toggle('miss', !n)
    if (!n) return
    touched = true
    hover = n
    view = { k: 1.6, x: -n.sx * 1.6, y: -n.sy * 1.6 }
  }
  const risks = () => { only = !only; rebuild(); return only }
  const reviewed = (name) => marked.has(name)
  const review = (name) => {
    if (!marked.delete(name)) marked.add(name)
    localStorage.setItem('spy-reviewed', JSON.stringify([...marked]))
    return marked.has(name)
  }
  const $ = (id) => document.getElementById(id)
  const flip = (id, fn) => { $(id).onclick = () => $(id).setAttribute('aria-pressed', fn()) }
  flip('g-ips', () => { ips = !ips; rebuild(); return ips })
  flip('g-color', () => (brand = !brand))
  flip('g-freeze', () => { still2 = !still2; touched = true; return still2 })
  flip('g-3d', () => {
    deep = !deep
    for (const n of nodes.values()) if (n !== root) { n.z = deep ? Math.random() * 120 - 60 : 0; n.vz = 0; n.fz = null }
    sim.numDimensions(deep ? 3 : 2).alpha(0.8)
    touched = false
    return deep
  })
  flip('g-spin', () => { spin = !spin; touched = true; return spin })
  flip('g-trace', () => (trace = !trace))
  $('g-view').onclick = () => {
    const views = [[0.4, 0.25], [0, 0], [0, 1.5], [1.57, 0]]
    face = (face + 1) % views.length
    ;[yaw, pitch] = views[face]
    touched = false
  }
  canvas.tabIndex = 0
  canvas.oncontextmenu = (ev) => ev.preventDefault()
  canvas.onkeydown = (ev) => {
    const turn = { ArrowLeft: [1, 0], ArrowRight: [-1, 0], ArrowUp: [0, -1], ArrowDown: [0, 1] }[ev.key]
    const step = { '+': 1.15, '=': 1.15, '-': 0.87 }[ev.key]
    if (!turn && !step && ev.key !== '0') return
    ev.preventDefault()
    if (ev.key === '0') return reset()
    touched = true
    if (step) view.k = Math.min(4, Math.max(0.2, view.k * step))
    else if (deep) { yaw += turn[0] * 0.1; pitch = Math.max(-1.5, Math.min(1.5, pitch + turn[1] * 0.1)) }
    else { view.x += turn[0] * 40; view.y -= turn[1] * 40 }
  }
  $('g-png').onclick = () => {
    const out = Object.assign(document.createElement('canvas'), { width: canvas.width, height: canvas.height }), c = out.getContext('2d')
    c.fillStyle = getComputedStyle(canvas).getPropertyValue('--bg')
    c.fillRect(0, 0, out.width, out.height)
    c.drawImage(canvas, 0, 0)
    Object.assign(document.createElement('a'), { href: out.toDataURL(), download: 'spy-graph.png' }).click()
  }
  requestAnimationFrame(frame)
  return { update, pulse, reset, risks, review, reviewed }
}
