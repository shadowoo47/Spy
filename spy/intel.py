"""Twelve reports over recent traffic, shown in the Intel tab and served over MCP."""
import re
import time
from collections import Counter, defaultdict

STARTED = time.time()
AI = {"claude.ai": "Claude", "anthropic.com": "Claude", "chatgpt.com": "ChatGPT", "openai.com": "ChatGPT", "githubcopilot.com": "Copilot",
      "gemini.google.com": "Gemini", "perplexity.ai": "Perplexity", "mistral.ai": "Mistral", "deepseek.com": "DeepSeek"}
OWNERS = {"Google": "google gstatic googleapis youtube ytimg gvt2", "Microsoft": "microsoft msn bing github githubusercontent githubcopilot live office",
          "Meta": "facebook instagram whatsapp fbcdn", "Amazon": "amazon amazonaws cloudfront", "Apple": "apple icloud",
          "Anthropic": "claude anthropic", "OpenAI": "chatgpt openai", "Spotify": "spotify scdn"}


def is_ip(host):
    return bool(re.fullmatch(r"[\d.]+|[0-9a-fA-F]*:[0-9a-fA-F:]+", host))


def who(e):
    return e.app or "unknown program"


def ai(ev, a):
    seen = Counter((who(e), name) for e in ev for d, name in AI.items() if e.target == d or e.target.endswith("." + d))
    return [f"{app} talks to {name} ({n})" for (app, name), n in seen.most_common()]


def owners(ev, a):
    count = Counter(next((o for o, s in OWNERS.items() if e.target.split(".")[-2] in s.split()), "Others")
                    for e in ev if "." in e.target and not is_ip(e.target))
    return [f"{o}: {round(100 * n / sum(count.values()))}%" for o, n in count.most_common()]


def grades(ev, a):
    by = defaultdict(list)
    for e in ev:
        by[who(e)].append(e.level == "EXPOSED")
    return [f"{'ABCDF'[min(4, int(8 * sum(v) / len(v)))]} {app}: {sum(v)} of {len(v)} exposed" for app, v in sorted(by.items())]


def appdata(ev, a):
    seen = defaultdict(Counter)
    for e in ev:
        seen[e.target][who(e)] += 1
        if e.ip:
            seen[e.ip][who(e)] += 1
    total = Counter()
    for host, apps in seen.items():
        total[apps.most_common(1)[0][0]] += a.traffic[host]
    return [f"{app}: {n / 1024:,.0f} KB" for app, n in total.most_common() if n]


def uploads(ev, a):
    return [f"{h}: {n // 1024} KB up, {(a.traffic[h] - n) // 1024} KB down"
            for h, n in a.up.most_common() if n > 20_000 and n > 2 * (a.traffic[h] - n)]


def tunnels(ev, a):
    return sorted({f"{e.target[:44]}: very long label" for e in ev if e.kind == "DNS" and any(len(x) > 24 for x in e.target.split("."))})


def bare(ev, a):
    return sorted({f"{e.target} by {who(e)}" for e in ev if is_ip(e.target)})


def ports(ev, a):
    found = Counter()
    for e in ev:
        m = re.match(r"\S+:(\d+) \(", e.sees)
        if m and int(m[1]) not in (22, 53, 80, 123, 443, 853):
            found[f"{e.target} port {m[1]}"] += 1
    return [f"{k} ({n})" for k, n in found.most_common()]


def agents(ev, a):
    count = Counter(e.sees.split("browser: ")[1].split(" | ")[0][:48] or "unnamed" for e in ev if "browser: " in e.sees)
    return [f"{k}: in {n} readable requests" for k, n in count.most_common()]


def crowd(ev, a):
    by = defaultdict(set)
    for e in ev:
        if e.ip and e.kind != "DNS" and not is_ip(e.target):
            by[e.ip].add(e.target)
    return [f"{ip} serves {', '.join(sorted(s))}" for ip, s in by.items() if len(s) > 1]


def once(ev, a):
    return [t for t, n in Counter(e.target for e in ev).items() if n == 1]


def forecast(ev, a):
    rate = sum(a.traffic.values()) / max(60, time.time() - STARTED)
    return [f"{rate * 3600 / 1e6:,.1f} MB an hour", f"{rate * 86400 / 1e9:,.2f} GB a day", f"{rate * 2592000 / 1e9:,.1f} GB in 30 days"] if rate else []


REPORTS = {"ai": ("Shadow AI radar", ai), "owners": ("Which companies see you", owners), "grades": ("Program report cards", grades),
           "appdata": ("Data by program", appdata), "uploads": ("Upload-heavy destinations", uploads), "tunnels": ("DNS tunnel check", tunnels),
           "bare": ("Nameless connections", bare), "ports": ("Unusual ports", ports), "agents": ("What your browser announces", agents),
           "crowd": ("Shared servers", crowd), "once": ("One-off visits", once), "forecast": ("Data forecast", forecast)}


def report(analyzer, only=None):
    events = list(analyzer.events)
    return {key: {"title": title, "lines": make(events, analyzer)[:5]}
            for key, (title, make) in REPORTS.items() if only in (None, "", key)}
