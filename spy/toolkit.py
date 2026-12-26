"""Toolkit tab and MCP security tools. Every tool returns rows of [title, note, is_bad]."""
import ipaddress
import json
import os
import re
import socket
import subprocess
import sys
import tomllib
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from importlib import metadata
from pathlib import Path

import psutil

from . import guard
from .mcp_server import KIT

RAW = "https://raw.githubusercontent.com/"
DOMAIN = r"[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+"


def get(url, body=None):
    headers = {"User-Agent": "spy-dashboard", "Content-Type": "application/json"}
    request = urllib.request.Request(url, body and json.dumps(body).encode(), headers)
    with urllib.request.urlopen(request, timeout=20) as response:
        return response.read(10_000_000).decode("utf-8", "replace")


def data(url, body=None):
    return json.loads(get(url, body))


def need(pattern, value, hint="Enter a domain such as example.com"):
    if not re.fullmatch(pattern, value):
        raise ValueError(hint)
    return value


def age(stamp):
    return (datetime.now(timezone.utc) - datetime.fromisoformat(stamp)).days


def host_of(value):
    return urllib.parse.urlsplit(value if "//" in value else "//" + value).hostname or ""


def public_host(value):
    host = need(DOMAIN, host_of(value))
    for info in socket.getaddrinfo(host, None):
        if not ipaddress.ip_address(info[4][0]).is_global:
            raise ValueError("That is a private network address, so this tool will not contact it")
    return host


def email_breaches(value, _):
    need(r"[^@\s/?#]+@[\w-]+(\.[\w-]+)+", value, "Enter an email address")
    try:
        reply = data("https://api.xposedornot.com/v1/check-email/" + urllib.parse.quote(value, safe="@"))
    except urllib.error.HTTPError as error:
        if error.code != 404:
            raise
        reply = {}
    names = (reply.get("breaches") or [[]])[0]
    if names:
        return [[f"{len(names)} breaches", value, True]] + [[n, "change that password", True] for n in names[:40]]
    if reply.get("Error", "Not found") != "Not found":
        raise ValueError(str(reply["Error"]))
    return [["Not found in any known breach", value]]


def site_breaches(value, _):
    found = data("https://haveibeenpwned.com/api/v3/breaches?domain=" + need(DOMAIN, host_of(value).removeprefix("www.")))
    return [[b["Title"], f"{b['BreachDate']}, {b['PwnCount']:,} accounts: {', '.join(b['DataClasses'][:4])}", True]
            for b in found] or [["No known breaches", value]]


def domain_check(value, _):
    value = need(DOMAIN, host_of(value).removeprefix("www."))

    def txt(name):
        return [a["data"] for a in data(f"https://dns.google/resolve?name={name}&type=TXT").get("Answer", [])]

    spf = any("v=spf1" in t for t in txt(value))
    dmarc = next((t for t in txt("_dmarc." + value) if "v=DMARC1" in t), "")
    try:
        born = next(e["eventDate"] for e in data("https://rdap.org/domain/" + value)["events"]
                    if e["eventAction"] == "registration")
        first = ["Age", f"registered {born[:10]}, {age(born)} days ago", age(born) < 90]
    except (OSError, ValueError, KeyError, StopIteration):
        first = ["Age", "no registration record found"]
    return [first, ["SPF", "present" if spf else "missing, so mail is easier to fake", not spf],
            ["DMARC", dmarc.strip('"')[:90] or "missing", not dmarc or bool(re.search(r"\bp=none", dmarc))]]


def repo_check(value, _):
    value = value.removeprefix("https://github.com/").strip("/").removesuffix(".git")
    need(r"[\w-]+/[\w.-]+", value, "Enter owner/name or a GitHub link")
    try:
        repo = data("https://api.github.com/repos/" + value)
    except urllib.error.HTTPError as error:
        if error.code == 404:
            raise ValueError(f"No public repository called {value}. Check the owner name; private ones can't be checked.")
        if error.code != 403:
            raise
        raise ValueError("GitHub's hourly limit for anonymous lookups is used up. Try again later.")
    owner = data(repo["owner"]["url"])
    made, pushed, joined = age(repo["created_at"]), age(repo["pushed_at"]), age(owner["created_at"])
    return [["Popularity", f"{repo['stargazers_count']:,} stars, {repo['forks_count']:,} forks"],
            ["Repository age", f"{made} days", made < 30], ["Last push", f"{pushed} days ago", pushed > 365],
            ["Owner account", f"{owner['login']}, {joined} days old", joined < 90],
            ["Licence", (repo["license"] or {}).get("name", "none"), not repo["license"]],
            ["Archived", "yes" if repo["archived"] else "no", repo["archived"]]]


def certificate(value, _):
    host = public_host(value)
    result = guard.cert(host)
    return [[host, result["text"], not result["ok"]]]


def my_exposure(_, __):
    ip = get("https://api.ipify.org").strip()
    try:
        info = data("https://internetdb.shodan.io/" + ip)
    except urllib.error.HTTPError as error:
        if error.code != 404:
            raise
        return [[ip, "Shodan has no open ports on record for it"]]
    return ([[ip, "your public address"]] + [[f"Port {p}", "seen open from the internet", True] for p in info.get("ports", [])]
            + [[v, "possible vulnerability", True] for v in info.get("vulns", [])[:20]])


def package_vulns(_, __):
    found = {("PyPI", d.metadata["Name"], d.version) for d in metadata.distributions()}
    lock = guard.ROOT / "package-lock.json"
    if lock.exists():
        for path, package in json.loads(lock.read_text(encoding="utf-8"))["packages"].items():
            if path and "version" in package:
                found.add(("npm", path.split("node_modules/")[-1], package["version"]))
    found = sorted(x for x in found if x[1])[:1000]
    queries = [{"package": {"ecosystem": e, "name": n}, "version": v} for e, n, v in found]
    results = data("https://api.osv.dev/v1/querybatch", {"queries": queries})["results"]
    rows = [[f"{n} {v}", ", ".join(x["id"] for x in r["vulns"][:4]), True]
            for (_e, n, v), r in zip(found, results) if r.get("vulns")]
    outdated = sorted({n for (e, n, _v), r in zip(found, results) if e == "PyPI" and r.get("vulns")})
    if outdated:
        python = f'& "{sys.executable}"' if " " in sys.executable else sys.executable
        rows.insert(0, ["To fix, run", f"{python} -m pip install --upgrade {' '.join(outdated)}"])
    return [[f"{len(found)} packages checked", f"{len(rows)} with known vulnerabilities", bool(rows)]] + rows


def exploited_now(_, __):
    items = data(RAW + "cisagov/kev-data/develop/known_exploited_vulnerabilities.json")["vulnerabilities"]
    items.sort(key=lambda v: v["dateAdded"], reverse=True)
    return [[f"{v['vendorProject']} {v['product']}", f"{v['cveID']}, added {v['dateAdded']}"] for v in items[:10]]


def bad_ips(_, analyzer):
    with analyzer.lock:
        mine = {e.ip for e in analyzer.events if e.ip}
    try:
        mine |= {c.raddr.ip for c in psutil.net_connections("inet") if c.raddr}
    except psutil.AccessDenied:
        pass
    listed = dict(line.split() for line in get(RAW + "stamparm/ipsum/master/ipsum.txt").splitlines()
                  if line and line[0] != "#")
    hits = sorted(mine & listed.keys())
    return ([[f"{len(mine)} addresses checked", f"{len(hits)} on threat lists", bool(hits)]]
            + [[ip, f"on {listed[ip]} blocklists", True] for ip in hits])


def blocklist_scan(_, analyzer):
    with analyzer.lock:
        targets = list(analyzer.traffic) + [e.target for e in analyzer.events]
    result = guard.feed(targets)
    if "error" in result:
        raise OSError(result["error"])
    return ([[f"{result['size']:,} domains checked", f"{len(result['hits'])} matched"]]
            + [[h, "on the blocklist", True] for h in result["hits"]])


def secrets(text, _):
    rules = tomllib.loads(get(RAW + "gitleaks/gitleaks/master/config/gitleaks.toml"))["rules"]
    rows, skipped, lower = [], 0, text.lower()
    for rule in rules:
        words = rule.get("keywords")
        if "regex" not in rule or (words and not any(w.lower() in lower for w in words)):
            continue
        source = rule["regex"]
        try:
            pattern = re.compile(source.replace("(?i)", ""), re.I if "(?i)" in source else 0)
        except re.error:
            skipped += 1
            continue
        for match in pattern.finditer(text):
            hit = (match[1] if match.lastindex else match[0]) or match[0]
            rows.append([rule["id"], f"starts {hit[:4]}, {len(hit)} characters", True])
    note = f"{skipped} matching rules could not run in Python" if skipped else "using Gitleaks rules"
    return [[f"{len(rows)} possible secrets", note, bool(rows)]] + rows[:30]


class _Stay(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


def hops(url):
    opener = urllib.request.build_opener(_Stay)
    for _ in range(8):
        if not url.startswith(("http://", "https://")):
            raise ValueError("Only web links can be followed")
        public_host(url)
        try:
            request = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0 spy-dashboard"})
            with opener.open(request, timeout=10) as response:
                status, headers = response.status, response.headers
        except urllib.error.HTTPError as error:
            status, headers = error.code, error.headers
        yield url, status, headers
        target = headers.get("Location") if 300 <= status < 400 else None
        if not target:
            return
        url = urllib.parse.urljoin(url, target)
    raise ValueError("Too many redirects")


def trace_link(value, _):
    url = value if "://" in value else "https://" + value
    return [[urllib.parse.urlsplit(u).hostname, f"{s}  {u[:140]}", u.startswith("http:")] for u, s, _h in hops(url)]


HEADERS = (("Strict-Transport-Security", "HTTPS is not enforced"), ("Content-Security-Policy", "injected scripts are not limited"),
           ("X-Content-Type-Options", "file types can be guessed"), ("X-Frame-Options", "the page can be framed"),
           ("Referrer-Policy", "no rule on what links leak"), ("Permissions-Policy", "no limit on camera or location"))


def security_headers(value, _):
    url, status, headers = list(hops("https://" + need(DOMAIN, host_of(value))))[-1]
    csp = headers.get("Content-Security-Policy", "")
    rows = []
    for name, why in HEADERS:
        present = name in headers or (name == "X-Frame-Options" and "frame-ancestors" in csp)
        rows.append([name, "set" if present else f"missing: {why}", not present])
    missing = sum(r[2] for r in rows)
    return [[urllib.parse.urlsplit(url).hostname, f"{len(rows) - missing} of {len(rows)} set, HTTP {status}", missing > 2]] + rows


def domain_threat(value, _):
    host = need(DOMAIN, host_of(value)).lower()
    text = get(RAW + "hagezi/dns-blocklists/main/wildcard/tif.medium-onlydomains.txt")
    listed = {line for line in text.splitlines() if line and line[0] != "#"}
    parts = host.split(".")
    for start in range(len(parts) - 1):
        if ".".join(parts[start:]) in listed:
            return [[host, "listed as a threat", True]]
    return [[host, f"not among {len(listed):,} listed threats, which does not prove it is safe"]]


def ip_lookup(value, _):
    info = data(f"https://ipinfo.io/{ipaddress.ip_address(value)}/json")
    return [[k.title(), str(info[k])] for k in ("org", "hostname", "city", "region", "country") if k in info] or [["No details", value]]


def command(*args):
    try:
        return subprocess.run(args, capture_output=True, text=True, errors="replace", timeout=8).stdout
    except (OSError, subprocess.TimeoutExpired):
        return ""


def startup_programs(_, __):
    rows = []
    if os.name == "nt":
        import winreg
        for hive, who in ((winreg.HKEY_CURRENT_USER, "you"), (winreg.HKEY_LOCAL_MACHINE, "all users")):
            for path in (r"Software\Microsoft\Windows\CurrentVersion\Run", r"Software\Microsoft\Windows\CurrentVersion\RunOnce",
                         r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run"):
                try:
                    with winreg.OpenKey(hive, path) as key:
                        for index in range(winreg.QueryInfoKey(key)[1]):
                            name, line, _kind = winreg.EnumValue(key, index)
                            odd = re.search(r"\\(temp|public|downloads)\\|powershell|wscript|mshta", str(line), re.I)
                            rows.append([name, f"{who}: {line}", bool(odd)])
                except OSError:
                    pass
        folders = [Path(os.environ.get(v, "")) / r"Microsoft\Windows\Start Menu\Programs\Startup" for v in ("APPDATA", "PROGRAMDATA")]
    else:
        folders = [Path.home() / ".config/autostart", Path("/etc/xdg/autostart")]
    for folder in folders:
        if folder.is_dir():
            rows += [[f.name, str(f)] for f in folder.iterdir() if f.name != "desktop.ini"]
    return rows or [["No startup entries found", ""]]


def firewall_status(_, __):
    if os.name == "nt":
        states = re.findall(r"(\w+) Profile Settings:.*?State\s+(\w+)", command("netsh", "advfirewall", "show", "allprofiles", "state"), re.S)
    else:
        states = re.findall(r"(Status): (\w+)", command("ufw", "status"))
    return [[f"{name} profile" if os.name == "nt" else "ufw", state, state.upper() in ("OFF", "INACTIVE")]
            for name, state in states] or [["Could not read the firewall", "try running as administrator"]]


def wifi_security(_, __):
    if os.name != "nt":
        return [["Windows only", "this check uses netsh"]]
    lines = command("netsh", "wlan", "show", "interfaces").splitlines()
    info = {k.strip(): v.strip() for k, v in (line.split(":", 1) for line in lines if ":" in line)}
    if "SSID" not in info:
        return [["No Wi-Fi details", "not on Wi-Fi, or Windows location access is off"]]
    auth = info.get("Authentication", "unknown")
    weak = bool(re.search(r"open|wep|shared|^wpa-", auth, re.I))
    return [[info["SSID"], f"{auth}, {info.get('Cipher', '')}", weak], ["Signal", info.get("Signal", "unknown")]]


RUN = {name: globals()[name] for name in [*KIT, "secrets"]}


def run(analyzer, name, value):
    try:
        return {"rows": RUN[name](value.strip(), analyzer)}
    except ValueError as error:
        return {"error": str(error)}
    except (OSError, KeyError, IndexError) as error:
        return {"error": f"Lookup failed: {error}"}
