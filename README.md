# SPY: see what your internet provider sees

A terminal tool that watches **your own machine's** traffic in real time and explains
what an ISP can see, cannot see, and could do with it.

## Setup (Python 3.11.9)

    python -m venv .venv
    source .venv/bin/activate          # Windows: .venv\Scripts\activate
    pip install -r requirements.txt

## Run

    python -m spy demo                 # simulated traffic, no admin needed
    sudo .venv/bin/python -m spy monitor          # Linux / macOS
    python -m spy monitor              # Windows: Administrator terminal + Npcap (npcap.com)

| Command | What it does |
|---|---|
| `monitor [--iface NAME] [--save] [--rows N]` | Live dashboard |
| `demo` | Simulated traffic |
| `powers` | What an ISP can do and your defences |
| `report` / `clear` | Summarise / delete the saved log |
| `ifaces` | List network interfaces |

## Verdicts

- **EXPOSED**: DNS lookups and plain HTTP (URL, headers, body).
- **PARTIAL**: HTTPS, QUIC, encrypted DNS. The server is visible, the content is not.
- **METADATA**: IP, port, size and timing only.

## Layout

`capture.py` (packets) -> `parsers.py` -> `analyzer.py` (ISP view, SQLite log) -> `ui.py`

## Limits

- This is a model of the ISP's view taken on your device, not data from your ISP.
- QUIC site names are not decoded. TLS reassembly is basic, so some names may be missed.
- With a VPN, choose the physical interface with `--iface`; the VPN interface shows
  traffic before encryption, which your ISP does not see.
- Loopback and local-network traffic is skipped (DNS to your router is shown).

## Privacy

Only this machine's traffic is processed, promiscuous mode is off, and cookie,
authorization and query values are masked. The log (`--save`) holds your browsing
history, so delete it with `clear`. Monitor only devices you own or may test.

## Tests

    python -m unittest

## Web dashboard (Node.js 18+)

Finish the Python setup above first, then:

    npm install
    npm run dev        # live capture, opens your browser
    npm run demo       # simulated traffic
    npm run build      # production build in dist/
    npm run preview    # serve the build, opens your browser

The API listens on 127.0.0.1 only. Press Ctrl+C in the terminal to stop both parts.

## Version 2 dashboard

- Privacy score with suggested fixes, based on the latest 200 events.
- "What your ISP could guess": categories inferred from site names by keyword, so it can be wrong.
- Log search, pause and CSV export, plus a live traffic-rate graph.

## Version 3

Run `pip install -r requirements.txt` again (adds psutil). New: program names per connection,
alerts, tracker list, protection check and a downloadable report. Interests come from a brand
list plus a small Naive Bayes model on domain names; its accuracy has not been measured.

## Version 4

Run `pip install -r requirements.txt` again (adds cryptography). New: QUIC v1 site names,
a watchlist with notifications, and ISP identification (sends one request to ipinfo.io).
Click a destination, program, tracker or interest for details; click a panel title to collapse it.

## Version 5

Run `npm install` again (adds d3-force). The signal path is now a force-directed graph:
your PC, then programs (and DNS lookups), then sites, with badges for what is visible.
# Spy


## Version 6

Run `npm install` again. Light/dark toggle, D3 graph, attack-pattern tags (SQLi, XSS, RCE) on your own plain HTTP requests, hide-names mode, risks-only view, score trend and a tracker blocklist.

## Version 7

True black dark mode (the navy theme is now light mode). Graph: search, verdict legend, tooltips, collapse/expand and reviewed marks.

## Version 8

The original program-to-site graph is back, with themes, folder nodes, attack tags, search, legend and reviewed marks added.

## Version 9

Expandable log rows with pop-out windows, one color per service, server (IP) links, color switch, freeze and save image.

## Version 10

Run `npm install` again. 3D graph (d3-force-3d), in-page windows, 2D/3D switch, spin, view angles, path trace and keyboard controls.

## Version 11

HUD layer (web/jarvis.js): threat core, radar, spoken briefing, voice and sound alerts, Ctrl+K commands, ticker, activity timeline and more.

## Version 12

New HUD skin, reactor core, crimson armor mode, and the Liam voice (edge-tts). Run `pip install -r requirements.txt` again.
The voice is online: the spoken phrases (scores and counts, no site names) go to Microsoft.

## Version 13: MCP

AI uplink tab: switch MCP access on (off at every start), then add the shown config to your AI app.
The bridge is `spy/mcp_server.py` (no extra packages). The dashboard must be running.

## Version 14

Live telemetry shows only on Live wire. New Monitor tab with 15 checks: vitals, adapter speed, open ports, new-port alerts, connections, heavy programs, temp-folder programs, remote access tools, VPN, hosts file, ARP, GitHub blocklist scan, certificate inspector, breached password check and link inspector.

## Version 15

Toolkit tab (breach, exposure, package, secret, repo and domain checks) and MCP tools for most of them, plus `spy_audit` and a `security_audit` prompt. AI apps can use online tools only after you also turn that on in AI uplink.

## Version 16

Toolkit shows one tool at a time, picked from a searchable list. Ten new tools: startup programs, firewall, Wi-Fi security, security headers, redirect tracer, malicious domain check, IP lookup, password generator, file hash checker and email header analyzer. Scapy 2.8.0.
