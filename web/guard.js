// Monitor tab: 15 monitoring and security checks.
const el = (tag, props = {}, ...kids) => { const x = Object.assign(document.createElement(tag), props); x.append(...kids); return x }
const tab = el('button', { textContent: 'Monitor', ariaPressed: 'false' })
tab.dataset.view = 'guard'
const kitTab = el('button', { textContent: 'Toolkit', ariaPressed: 'false' })
kitTab.dataset.view = 'kit'
document.querySelector('.tabs [data-view=intel]').after(tab, kitTab)
const kit = el('div', { className: 'kit', hidden: true }), stage = el('div')
kit.dataset.tab = 'kit'
document.querySelector('main').prepend(kit)
let target
const wrap = el('div', { className: 'guard', hidden: true })
wrap.dataset.tab = 'guard'
document.querySelector('main').append(wrap)
target = wrap

const card = (title, ...kids) => { const s = el('section', { className: 'panel' }, el('h2', { textContent: title }), ...kids); s.dataset.tool = title; target.append(s); return kids[0] }
const fill = (box, rows, empty) => box.replaceChildren(...(rows === null ? [['Not available', 'try running as administrator']] : rows.length ? rows : [[empty]])
  .map(([name, note = '', bad]) => el('li', { className: bad ? 'bad' : '' }, el('b', { textContent: name }), el('span', { textContent: note }))))
const list = (title) => card(title, el('ul'))

const vitals = card('System vitals', el('div'))
const speed = el('p'), graph = el('canvas', { width: 300, height: 50, ariaLabel: 'Download speed' })
card('Adapter speed', speed, graph)
const ports = list('Open ports'), added = list('New ports since start'), links = list('Live connections by program')
const heavy = list('Heaviest programs'), temp = list('Running from temp or downloads'), remote = list('Remote access tools')
const vpn = list('VPN status'), hosts = list('Hosts file check'), arp = list('ARP spoofing check')

const post = async (body) => (await fetch('/api/guard', { method: 'POST', headers: { 'X-Spy': 'dashboard' }, body: JSON.stringify(body) })).json()
function tool(title, note, label, run, ...fields) {
  fields = fields.filter(Boolean)
  const field = fields[0]
  const out = el('ul'), go = el('button', { textContent: label })
  go.onclick = async () => {
    go.disabled = true
    fill(out, [['Checking']])
    try { fill(out, await run(field?.value.trim() ?? ''), 'No matches found') } catch { fill(out, [['Check failed', 'is the backend running and online?', true]]) }
    go.disabled = false
  }
  for (const f of fields) if (f.tagName === 'INPUT') f.onkeydown = (e) => { if (e.key === 'Enter') go.click() }
  card(title, el('p', { textContent: note }), el('div', { className: 'tools' }, ...fields, go), out)
}
target = stage
for (const [name, title, note, label, hint] of [
  ['email_breaches', 'Email breach check', 'Sends the address to XposedOrNot.', 'Check email', 'you@example.com'],
  ['site_breaches', 'Website breach history', 'Asks Have I Been Pwned about a site.', 'Look up site', 'adobe.com'],
  ['my_exposure', 'What the internet sees of you', 'Sends your public IP to ipify and Shodan InternetDB.', 'Scan my address'],
  ['package_vulns', 'Vulnerable packages', 'Sends package names and versions to OSV.', 'Audit packages'],
  ['secrets', 'Leaked secret scanner', 'Gitleaks rules from GitHub. Your text stays on this computer.', 'Scan text', 'Paste code or config'],
  ['repo_check', 'GitHub repo trust check', 'Look before you clone.', 'Check repo', 'owner/name'],
  ['domain_check', 'Domain checkup', 'Age, SPF and DMARC.', 'Check domain', 'example.com'],
  ['certificate', 'Certificate inspector', 'Connects to the site and reads its certificate.', 'Inspect', 'github.com'],
  ['bad_ips', 'Malicious IP match', 'Uses the ipsum list from GitHub. Nothing about you is sent.', 'Scan connections'],
  ['blocklist_scan', 'GitHub threat feed', 'Matches this session against the StevenBlack list.', 'Scan my traffic'],
  ['startup_programs', 'Startup programs', 'What launches at sign-in. Scheduled tasks and services are not listed.', 'List them'],
  ['firewall_status', 'Firewall status', 'Reads whether your firewall is on.', 'Check firewall'],
  ['wifi_security', 'Wi-Fi security', 'Reads the encryption of your current network.', 'Check Wi-Fi'],
  ['security_headers', 'Security headers', 'Visits a site and lists the protections it sends.', 'Check headers', 'github.com'],
  ['trace_link', 'Redirect tracer', 'Shows where a short link goes. Your computer visits each hop, so the sender may notice.', 'Trace link', 'bit.ly/example'],
  ['domain_threat', 'Malicious domain check', 'Uses the HaGeZi threat list from GitHub. The name stays on this computer.', 'Check site', 'example.com'],
  ['ip_lookup', 'IP lookup', 'Asks ipinfo.io who owns an address.', 'Look up IP', '8.8.8.8'],
  ['exploited_now', 'Exploited right now', 'Newest entries in CISA’s list of attacked flaws.', 'Load list'],
]) {
  tool(title, note, label, async (arg) => { const r = await post({ name, arg }); return r.error ? [[r.error, '', true]] : r.rows },
    hint && el(name === 'secrets' ? 'textarea' : 'input', { placeholder: hint, ariaLabel: title }))
}
const secret = el('input', { type: 'password', placeholder: 'Password', ariaLabel: 'Password to check', autocomplete: 'off' })
tool('Breached password check', 'Only the first 5 characters of its SHA-1 hash go to haveibeenpwned.', 'Check password', async (word) => {
  if (!word) return [['Type a password first']]
  const hash = [...new Uint8Array(await crypto.subtle.digest('SHA-1', new TextEncoder().encode(secret.value)))].map((b) => b.toString(16).padStart(2, '0')).join('').toUpperCase()
  const res = await fetch(`https://api.pwnedpasswords.com/range/${hash.slice(0, 5)}`)
  if (!res.ok) throw new Error()
  const found = (await res.text()).split('\n').find((l) => l.startsWith(hash.slice(5)))
  secret.value = ''
  return [found ? [`Seen ${Number(found.split(':')[1]).toLocaleString()} times in breaches`, 'change it everywhere', true] : ['Not found in known breaches']]
}, secret)
export function inspect(text) {
  const u = new URL(text.includes('://') ? text : `https://${text}`), h = u.hostname
  const plain = h.replace(/0/g, 'o').replace(/1/g, 'l').replace(/3/g, 'e')
  return [[u.protocol !== 'https:', 'Not encrypted'], [u.username || u.password, 'Text before @ disguises the real site'],
    [/^[\d.]+$|^\[/.test(h), 'Raw IP address instead of a name'], [h.includes('xn--'), 'Look-alike international characters'],
    [h.split('.').length > 4, 'Unusually many subdomains'], [/\.(zip|mov|top|xyz|tk)$/.test(h), 'Domain ending often abused'],
    [/^(bit\.ly|t\.co|tinyurl\.com|goo\.gl|is\.gd)$/.test(h), 'Shortener hides the destination'],
    [['google', 'paypal', 'apple', 'microsoft', 'amazon', 'facebook', 'github'].some((b) => plain.includes(b) && !h.includes(b)), 'Imitates a known brand with digits']]
    .filter(([hit]) => hit).map(([, why]) => [h, why, true])
}
tool('Link inspector', 'Checks a link for phishing signs without opening it.', 'Inspect link', async (v) => {
  if (!v) return [['Paste a link first']]
  let hits
  try { hits = inspect(v) } catch { return [['That is not a valid link', v, true]] }
  return hits.length ? hits : [['No warning signs found', 'that does not prove it is safe']]
}, el('input', { placeholder: 'Paste a link', ariaLabel: 'Link' }))

tool('Password generator', 'Made in your browser, 20 characters.', 'Generate password', async () => {
  const set = 'abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789!@#$%^&*-_=+?'
  const pass = [...crypto.getRandomValues(new Uint32Array(20))].map((n) => set[n % set.length]).join('')
  const copied = await navigator.clipboard.writeText(pass).then(() => true, () => false)
  return [[pass, copied ? 'copied to clipboard' : 'select it to copy']]
})
const file = el('input', { type: 'file', ariaLabel: 'File' }), want = el('input', { placeholder: 'Expected SHA-256 (optional)', ariaLabel: 'Expected SHA-256' })
tool('File hash checker', 'Compare a download with the hash its publisher lists. The file stays on this computer.', 'Hash file', async () => {
  const picked = file.files[0]
  if (!picked) return [['Choose a file first']]
  const hash = [...new Uint8Array(await crypto.subtle.digest('SHA-256', await picked.arrayBuffer()))].map((b) => b.toString(16).padStart(2, '0')).join('')
  const expected = want.value.trim().toLowerCase()
  return [[picked.name, hash], ...(expected ? [[expected === hash ? 'Matches' : 'Does not match', '', expected !== hash]] : [])]
}, file, want)
tool('Email header analyzer', 'Paste a message’s original headers. Nothing leaves your browser.', 'Analyze headers', async (v) => {
  if (!v) return [['Paste the headers first']]
  const auth = v.match(/^Authentication-Results:.*(\r?\n[ \t].*)*/im)?.[0] ?? ''
  const domain = (name) => v.match(new RegExp(`^${name}:.*?@([\\w.-]+)`, 'im'))?.[1].toLowerCase()
  const rows = ['spf', 'dkim', 'dmarc'].map((k) => { const r = auth.match(new RegExp(`${k}=(\\w+)`, 'i'))?.[1]; return [k.toUpperCase(), r ?? 'not reported', r?.toLowerCase() !== 'pass'] })
  const from = domain('From'), reply = domain('Reply-To')
  if (reply && reply !== from) rows.push(['Replies go elsewhere', `from ${from}, replies to ${reply}`, true])
  return rows
}, el('textarea', { placeholder: 'Authentication-Results: …', ariaLabel: 'Email headers' }))

const session = document.querySelector('.px-kit')
delete session.dataset.tab
session.hidden = false
session.dataset.tool = session.querySelector('h2').textContent = 'Session toolkit'
stage.append(session)

const GROUPS = {
  'Accounts': ['Email breach check', 'Breached password check', 'Website breach history', 'Password generator'],
  'Links, sites and mail': ['Link inspector', 'Redirect tracer', 'Malicious domain check', 'Email header analyzer', 'Security headers', 'Certificate inspector', 'Domain checkup'],
  'This computer': ['Startup programs', 'Firewall status', 'Wi-Fi security', 'File hash checker', 'Leaked secret scanner', 'Vulnerable packages', 'Session toolkit'],
  'Network and threats': ['What the internet sees of you', 'IP lookup', 'Malicious IP match', 'GitHub threat feed', 'Exploited right now', 'GitHub repo trust check'],
}
const search = el('input', { type: 'search', placeholder: 'Find a tool', ariaLabel: 'Find a tool' })
const menu = el('nav', { className: 'panel', ariaLabel: 'Tools' }, search)
const choose = (name) => {
  for (const s of stage.children) s.hidden = s.dataset.tool !== name
  for (const b of menu.querySelectorAll('button')) b.ariaPressed = String(b.textContent === name)
  localStorage.setItem('spy-tool', name)
}
for (const [group, names] of Object.entries(GROUPS)) menu.append(el('div', {}, el('h3', { textContent: group }), ...names.map((n) => el('button', { textContent: n, className: 'toggle', onclick: () => choose(n) }))))
search.oninput = () => {
  for (const box of menu.querySelectorAll('div')) {
    for (const b of box.querySelectorAll('button')) b.hidden = !b.textContent.toLowerCase().includes(search.value.toLowerCase())
    box.hidden = !box.querySelector('button:not([hidden])')
  }
}
kit.append(menu, stage)
const saved = localStorage.getItem('spy-tool')
choose(Object.values(GROUPS).flat().includes(saved) ? saved : 'Link inspector')

const net = el('button', { textContent: 'Let AI use online tools', className: 'toggle', ariaPressed: 'false' })
net.onclick = () => fetch('/api/mcp', { method: 'POST', headers: { 'X-Spy': 'dashboard' }, body: JSON.stringify({ online: net.ariaPressed !== 'true' }) })
document.querySelector('#mcp-tools').before(net)
addEventListener('spy', ({ detail: { mcp } }) => { net.ariaPressed = String(mcp.online) })

let base, last, tick = 0
const fresh = new Map(), trail = []
async function poll() {
  let s
  try { const r = await fetch('/api/guard', { cache: 'no-store' }); if (!r.ok) return; s = await r.json() } catch { return }
  vitals.replaceChildren(...s.vitals.map(([name, v]) => el('p', {}, `${name} ${Math.round(v)}% `, el('meter', { min: 0, max: 100, high: 85, value: v }))))
  if (last && s.time > last.time) {
    const [down, up] = [0, 1].map((i) => (s.io[i] - last.io[i]) / 1024 / (s.time - last.time))
    speed.textContent = `Down ${down.toFixed(1)} KB/s, up ${up.toFixed(1)} KB/s. Errors ${s.io[2]}, drops ${s.io[3]}.`
    trail.push(down); if (trail.length > 50) trail.shift()
    const g = graph.getContext('2d'), top = Math.max(1, ...trail)
    g.clearRect(0, 0, 300, 50)
    g.fillStyle = getComputedStyle(document.body).getPropertyValue('--PARTIAL')
    trail.forEach((v, i) => g.fillRect(i * 6, 50 - (v / top) * 48, 4, (v / top) * 48 + 1))
  }
  last = s
  const row = ([port, app, open]) => [`Port ${port}`, `${app}, ${open ? 'open to the network unless a firewall blocks it' : 'this computer only'}`, open]
  fill(ports, s.ports && [...s.ports].sort((a, b) => b[2] - a[2]).slice(0, 12).map(row), 'Nothing is listening')
  if (s.ports) {
    const now = s.ports.filter((p) => p[2])
    base ||= new Set(now.map((p) => `${p[0]} ${p[1]}`))
    for (const p of now) {
      const key = `${p[0]} ${p[1]}`
      if (base.has(key) || fresh.has(key)) continue
      fresh.set(key, row(p))
      const text = `New open port ${p[0]} (${p[1]})`
      if (window.Notification?.permission === 'granted') new Notification('SPY', { body: text })
      const t = document.querySelector('#toast'); t.textContent = text; t.hidden = false; setTimeout(() => { t.hidden = true }, 5000)
    }
  }
  fill(added, s.ports && [...fresh.values()].slice(-8), 'No new open ports')
  fill(links, s.links, 'No outside connections')
  fill(heavy, s.heavy, 'No data'); fill(temp, s.temp, 'Nothing suspicious'); fill(remote, s.remote, 'None running')
  fill(vpn, s.vpn, 'No VPN adapter detected'); fill(hosts, s.hosts, 'No unusual entries'); fill(arp, s.arp, 'No duplicate hardware addresses')
}
tab.addEventListener('click', () => { window.Notification?.requestPermission(); poll() })
setInterval(() => { if (!wrap.hidden || ++tick % 4 === 0) poll() }, 5000)
poll()
