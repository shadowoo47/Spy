"""Monitoring and security checks for the Monitor tab. Read-only on this machine."""
import os
import re
import socket
import ssl
import subprocess
import sys
import time
import urllib.request
from collections import Counter, defaultdict
from pathlib import Path

import psutil

FEED = "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts"
REMOTE = ("anydesk", "teamviewer", "rustdesk", "vnc", "ngrok", "screenconnect", "splashtop", "remoting_host")
_cache = (0, None)
ROOT = Path(__file__).resolve().parents[1]


def odd_hosts(text, mine=""):
    normal = {"localhost", "localhost.localdomain", "broadcasthost", mine}
    rows = []
    for line in text.splitlines():
        ip, *names = line.split("#")[0].split() or [""]
        rows += [[n, f"points to {ip}", True] for n in names if n not in normal and not n.startswith("ip6-")]
    return rows[:8]


def arp_clashes(text):
    macs = defaultdict(set)
    for line in text.splitlines():
        ip = re.search(r"\d+(\.\d+){3}", line)
        mac = re.search(r"\b([0-9a-fA-F]{1,2}[:-]){5}[0-9a-fA-F]{1,2}\b", line)
        if ip and mac:
            key = mac[0].lower().replace("-", ":")
            first = int(key.split(":")[0], 16)
            if not first & 1 and key != "00:00:00:00:00:00":  # skip broadcast and empty
                macs[key].add(ip[0])
    return [[mac, "shared by " + ", ".join(sorted(ips)), True] for mac, ips in macs.items() if len(ips) > 1]


def _read(path):
    try:
        return Path(path).read_text(errors="replace")
    except OSError:
        return None


def _network():
    try:
        conns = psutil.net_connections("inet")
    except psutil.AccessDenied:
        return None, None
    names = {p.pid: p.info["name"] for p in psutil.process_iter(["name"])}
    ports, links, peers = set(), Counter(), {}
    for c in conns:
        app = names.get(c.pid) or "unknown"
        if c.status == psutil.CONN_LISTEN:
            ports.add((c.laddr.port, app, not c.laddr.ip.startswith("127.") and c.laddr.ip != "::1"))
        elif c.status == psutil.CONN_ESTABLISHED and c.raddr and not c.raddr.ip.startswith(("127.", "::1")):
            links[app] += 1
            peers[app] = c.raddr.ip
    return sorted(ports), [[a, f"{n} open, latest {peers[a]}"] for a, n in links.most_common(8)]


def snapshot():
    global _cache
    if time.time() - _cache[0] < 4:
        return _cache[1]
    heavy, temp, remote = [], [], []
    for p in psutil.process_iter(["name", "exe", "memory_percent"]):
        name, exe = p.info["name"] or "unknown", p.info["exe"] or ""
        heavy.append((p.info["memory_percent"] or 0, name))
        if {"temp", "tmp", "downloads", "shm"} & {part.lower() for part in Path(exe).parts} and not Path(exe).is_relative_to(ROOT):
            temp.append([name, exe, True])
        if any(tool in name.lower() for tool in REMOTE):
            remote.append([name, f"process {p.pid}", True])
    ports, links = _network()
    hosts = os.environ.get("SystemRoot", "C:/Windows") + "/System32/drivers/etc/hosts" if os.name == "nt" else "/etc/hosts"
    hosts = _read(hosts)
    arp = _read("/proc/net/arp")
    if arp is None:
        try:
            arp = subprocess.run(["arp", "-a"], capture_output=True, text=True, errors="replace", timeout=5).stdout
        except (OSError, subprocess.TimeoutExpired):
            pass
    pattern = r"^(tun|tap|wg|ppp)|vpn|wireguard|nordlynx|tailscale" + ("" if sys.platform == "darwin" else "|^utun")
    io = psutil.net_io_counters()
    data = {
        "time": time.time(),
        "vitals": [["CPU", psutil.cpu_percent(0.2)], ["Memory", psutil.virtual_memory().percent],
                   ["Disk", psutil.disk_usage(Path.home().anchor or "/").percent]],
        "io": [io.bytes_recv, io.bytes_sent, io.errin + io.errout, io.dropin + io.dropout],
        "ports": ports, "links": links,
        "heavy": [[n, f"{m:.1f}% of memory"] for m, n in sorted(heavy, reverse=True)[:6]],
        "temp": temp[:8], "remote": remote[:8],
        "vpn": [[n, "tunnel adapter is up"] for n, s in psutil.net_if_stats().items() if s.isup and re.search(pattern, n, re.I)],
        "hosts": None if hosts is None else odd_hosts(hosts, socket.gethostname()),
        "arp": None if arp is None else arp_clashes(arp),
    }
    _cache = (time.time(), data)
    return data


def feed(targets):
    """Downloads a public blocklist from GitHub. Nothing about your traffic is sent."""
    try:
        with urllib.request.urlopen(FEED, timeout=20) as response:
            lines = response.read(10_000_000).decode("utf-8", "replace").splitlines()
    except OSError as error:
        return {"error": f"Could not download the list: {error}"}
    bad = {p[1] for p in map(str.split, lines) if len(p) > 1 and p[0] == "0.0.0.0"}
    return {"size": len(bad), "hits": sorted(set(targets) & bad)}


def cert(host):
    if not re.fullmatch(r"[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+", host):
        return {"ok": False, "text": "Enter a site name such as github.com"}
    try:
        with socket.create_connection((host, 443), 6) as raw:
            with ssl.create_default_context().wrap_socket(raw, server_hostname=host) as tls:
                info = tls.getpeercert()
                issuer = dict(x[0] for x in info["issuer"]).get("organizationName", "unknown")
                days = int((ssl.cert_time_to_seconds(info["notAfter"]) - time.time()) // 86400)
                return {"ok": days > 14, "text": f"Valid, {tls.version()}, issued by {issuer}, {days} days left"}
    except ssl.SSLCertVerificationError as error:
        return {"ok": False, "text": f"Certificate rejected: {error.verify_message}"}
    except OSError as error:
        return {"ok": False, "text": f"Could not connect: {error}"}
