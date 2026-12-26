// Force-directed graph: your PC -> programs -> sites, with badges for what is visible.
import { forceCollide, forceLink, forceManyBody, forceSimulation, forceX, forceY } from 'd3-force'

const COLOR = { EXPOSED: '#ff4f79', PARTIAL: '#ffc15a', METADATA: '#4de8ff' }
const RANK = { EXPOSED: 3, PARTIAL: 2, METADATA: 1 }
const FLAG = { DNS: 'DNS', HTTP: 'HTTP', TLS: 'Name seen', QUIC: 'Name seen' }
const FLAG_COLOR = { DNS: COLOR.EXPOSED, HTTP: COLOR.EXPOSED, Tracker: COLOR.EXPOSED, 'Name seen': COLOR.PARTIAL }

export function createGraph(canvas, { inspect, provider }) {
  const ctx = canvas.getContext('2d')
  const still = matchMedia('(prefers-reduced-motion: reduce)').matches
  const root = { id: 'pc', type: 'root', label: 'Your PC', r: 26, x: 0, y: 0, fx: 0, fy: 0, flags: new Set() }
  const nodes = new Map([[root.id, root]]), links = new Map()
  let visible = [root], edges = [], packets = [], hover = null, drag = null, touched = false
  let view = { x: 0, y: 0, k: 1 }, last = performance.now(), dirty = false
  const sim = forceSimulation(visible)
    .force('charge', forceManyBody().strength(-320))
    .force('link', forceLink().distance((l) => (l.source === root ? 140 : 100)))
    .force('collide', forceCollide((n) => n.r + 26))
    .force('x', forceX().strength(0.03))
    .force('y', forceY().strength(0.06))
    .stop()

  function node(id, props, near) {
    if (!nodes.has(id)) {
      nodes.set(id, { id, level: 'METADATA', flags: new Set(), seen: 0,
        x: near.x + Math.random() * 80 - 40, y: near.y + Math.random() * 80 - 40, ...props })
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
    edges = [...links.values()].filter((l) => !l.source.collapsed)
    const reached = new Set(edges.map((l) => l.target))
    visible = [...nodes.values()].filter((n) => n.type !== 'site' || reached.has(n))
    sim.nodes(visible)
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
      link(hub, site)
      site.seen = Math.max(site.seen, e.when)
      if (RANK[e.level] > RANK[site.level]) site.level = e.level
      if (FLAG[e.kind]) site.flags.add(FLAG[e.kind])
    }
    for (const [host] of state.trackers) nodes.get(`site:${host}`)?.flags.add('Tracker')
    // Drop old sites so the graph stays readable.
    const recent = new Set(state.events.map((e) => e.target))
    const sites = [...nodes.values()].filter((n) => n.type === 'site').sort((a, b) => b.seen - a.seen)
    for (const old of sites.slice(45).filter((n) => !recent.has(n.label))) {
      nodes.delete(old.id)
      for (const [key, l] of links) if (l.target === old) links.delete(key)
      dirty = true
    }
    if (dirty) rebuild()
  }

  function pulse(events) {
    if (still) return
    events.forEach((e, i) => packets.push({ level: e.level, site: `site:${e.target}`,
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
    ctx.fillStyle = '#06111e'
    ctx.strokeStyle = color
    ctx.lineWidth = 1
    ctx.fill()
    ctx.stroke()
    ctx.fillStyle = color
    ctx.fillText(text, x, y)
  }
  function fit(w, h) {
    const xs = visible.map((n) => n.x), ys = visible.map((n) => n.y)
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
    if (sim.alpha() > sim.alphaMin()) sim.tick()
    if (!touched) fit(w, h)
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0)
    ctx.clearRect(0, 0, w, h)
    ctx.setTransform(dpr * view.k, 0, 0, dpr * view.k, dpr * (w / 2 + view.x), dpr * (h / 2 + view.y))
    ctx.font = "11px 'IBM Plex Mono', monospace"
    ctx.textAlign = 'center'
    ctx.textBaseline = 'middle'
    const near = hover && new Set([hover, ...edges.flatMap((l) =>
      l.source === hover ? [l.target] : l.target === hover ? [l.source] : [])])

    for (const l of edges) {
      ctx.globalAlpha = !near || (near.has(l.source) && near.has(l.target)) ? 1 : 0.1
      ctx.beginPath()
      ctx.moveTo(l.source.x, l.source.y)
      ctx.lineTo(l.target.x, l.target.y)
      ctx.strokeStyle = '#2a6f91'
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
      dot(a.x + (b.x - a.x) * u, a.y + (b.y - a.y) * u, 3.5, COLOR[p.level])
    }

    for (const n of visible) {
      ctx.globalAlpha = !near || near.has(n) ? 1 : 0.15
      const color = n === root ? '#3d8bff' : n.type === 'app' ? '#8ea3b8'
        : n.flags.has('Tracker') ? COLOR.EXPOSED : COLOR[n.level]
      if (color === COLOR.EXPOSED || n === root) {
        ctx.beginPath()
        ctx.arc(n.x, n.y, n.r + 6 + (still ? 0 : 3 * Math.sin(now / 300)), 0, Math.PI * 2)
        ctx.strokeStyle = `${color}88`
        ctx.lineWidth = 1.5
        ctx.stroke()
      }
      dot(n.x, n.y, n.r, color)
      ctx.fillStyle = '#04101b'
      ctx.fillText(n === root ? 'PC' : n.type === 'app' ? (n.collapsed ? '+' : '−') : color === COLOR.EXPOSED ? '!' : '', n.x, n.y)
      if (n.type !== 'site' || view.k > 0.55 || n === hover) {
        ctx.fillStyle = '#dcf1fb'
        ctx.fillText(n.label.slice(0, 28), n.x, n.y + n.r + 12)
      }
      ;[...n.flags].slice(0, 2).forEach((flag, i) => pill(flag, n.x, n.y - n.r - 13 - i * 20, FLAG_COLOR[flag]))
      if (n === root && provider()) {
        ctx.fillStyle = '#ffc15a'
        ctx.fillText(`via ${provider()}`.slice(0, 34), n.x, n.y + n.r + 27)
      }
    }
    ctx.globalAlpha = 1
  }

  const world = (ev) => [(ev.offsetX - canvas.clientWidth / 2 - view.x) / view.k,
    (ev.offsetY - canvas.clientHeight / 2 - view.y) / view.k]
  const nodeAt = (ev) => {
    const [x, y] = world(ev)
    return visible.find((n) => Math.hypot(n.x - x, n.y - y) < n.r + 7) || null
  }
  canvas.onpointerdown = (ev) => {
    canvas.setPointerCapture(ev.pointerId)
    drag = { node: nodeAt(ev), x: ev.offsetX, y: ev.offsetY, moved: false }
    touched = true
  }
  canvas.onpointermove = (ev) => {
    if (!drag) {
      hover = nodeAt(ev)
      canvas.style.cursor = hover ? 'pointer' : 'grab'
      return
    }
    const dx = ev.offsetX - drag.x, dy = ev.offsetY - drag.y
    if (!drag.moved && Math.hypot(dx, dy) < 4) return
    drag.moved = true
    if (drag.node && drag.node !== root) {
      ;[drag.node.fx, drag.node.fy] = world(ev)
      sim.alpha(0.3)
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
    if (!n || done.moved) return
    if (n.type === 'site') inspect('site', n.label)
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
    touched = false
    for (const n of nodes.values()) {
      n.collapsed = false
      if (n !== root) n.fx = n.fy = null
    }
    rebuild()
  }
  requestAnimationFrame(frame)
  return { update, pulse, reset }
}
