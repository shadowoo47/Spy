"""Domain classifier (brand list + small Naive Bayes) and dashboard analysis. Guesses, not facts."""
import math
import re
from collections import Counter

SEEDS = {
    "Video and music": "youtube googlevideo ytimg netflix tiktok tiktokv twitch vimeo dailymotion dmcdn spotify hotstar primevideo tmdb movie anime stream video music",
    "Social and chat": "facebook fbcdn instagram whatsapp twitter twimg reddit discord telegram snapchat linkedin social chat forum comments",
    "Gaming": "steam steamstatic epicgames riotgames roblox playstation xbox minecraft nintendo ubisoft game games gaming",
    "Work and coding": "github gitlab vscode stackoverflow npmjs pypi docker office slack zoom notion atlassian developer code docs",
    "AI tools": "claude anthropic openai chatgpt gemini copilot perplexity huggingface ollama",
    "Shopping": "amazon daraz ebay aliexpress flipkart alibaba shopify shop store deals",
    "Money": "bank paypal esewa khalti stripe binance coinbase wallet finance crypto payment",
    "News": "news bbc cnn reuters nytimes times daily journal",
    "Education": "wikipedia coursera udemy khanacademy edu school college university learn course",
    "File sharing": "torrent mega mediafire rutracker magnet imageban",
    "Search and mail": "google bing duckduckgo gmail outlook yandex yahoo search mail",
}
BACKGROUND = ("microsoft", "windows", "msedge", "msftconnecttest", "live.com", "googleapis", "gstatic",
              "googleusercontent", "cloudflare", "cloudfront", "akamai", "fastly", "jsdelivr", "digicert",
              "ocsp", "azure", "apple", "icloud")
TRACKERS = ("doubleclick", "google-analytics", "googletagmanager", "googlesyndication", "adservice", "adnxs",
            "criteo", "taboola", "outbrain", "scorecardresearch", "hotjar", "mixpanel", "sentry",
            "telemetry", "events.data", "analytics", "mc.yandex", "mcs-sg", "metrics")
GENERIC = {"", "www", "cdn", "api", "static", "img", "assets", "m"}


def _grams(word):
    padded = f"^{word}$"
    return [padded[i:i + 3] for i in range(len(word))]


MODEL = {c: Counter(g for w in s.split() for g in _grams(w)) for c, s in SEEDS.items()}
VOCABULARY = len({g for counts in MODEL.values() for g in counts})


def _bayes(host):
    words = [w for label in host.split(".")[:-1] for w in re.split(r"[-_\d]+", label) if w not in GENERIC]
    grams = [g for word in words for g in _grams(word)]
    if len(grams) < 4:
        return None, 0
    logs = {c: sum(math.log((m[g] + 0.3) / (sum(m.values()) + 0.3 * VOCABULARY)) for g in grams)
            for c, m in MODEL.items()}
    best = max(logs, key=logs.get)
    probability = 1 / sum(math.exp(v - logs[best]) for v in logs.values())
    coverage = sum(g in MODEL[best] for g in grams) / len(grams)
    return (best, probability) if probability >= 0.7 and coverage >= 0.6 else (None, 0)


def classify(host):
    """Return (category or None, confidence, method)."""
    host = host.lower()
    tokens = re.split(r"[.\-_]", host)
    found = [(len(s), c, s) for c, seeds in SEEDS.items() for s in seeds.split()
             if s in tokens or (len(s) >= 5 and any(s in t for t in tokens))]
    _, category, seed = max(found, default=(0, None, None))
    if seed in (None, "google") and any(key in host for key in BACKGROUND):
        return None, 0, "background"
    if category:
        return category, 0.95, "known"
    category, probability = _bayes(host)
    return category, probability * 0.6, "guess"


def _profile(hosts):
    groups = {}
    for host, size in sorted(hosts.items(), key=lambda item: -item[1]):
        if ":" in host or host.replace(".", "").isdigit() or any(k in host for k in TRACKERS):
            continue
        category, confidence, method = classify(host)
        if not category:
            continue
        group = groups.setdefault(category, {"name": category, "weight": 0, "count": 0, "bytes": 0, "sites": []})
        group["weight"] += confidence * (1 + math.log10(1 + size / 1024))
        group["count"] += 1
        group["bytes"] += size
        if len(group["sites"]) < 3:
            group["sites"].append(host + (" (guess)" if method == "guess" else ""))
    total = sum(g["weight"] for g in groups.values())
    for g in groups.values():
        g["share"] = round(100 * g["weight"] / total)
        g["strength"] = ("Strong" if g["count"] >= 3
                         else "Some" if g["count"] == 2 or g["bytes"] > 1_000_000 else "Weak")
    return sorted(groups.values(), key=lambda g: -g["weight"])


def _verdict(profile):
    if not profile:
        return "Not enough readable site names to guess yet."
    top = ", next ".join(f"{g['name']} ({g['share']}%)" for g in profile[:2])
    count = sum(g["count"] for g in profile)
    sure = "low" if count < 4 else "medium" if count < 10 else "high"
    return f"Top interest: {top}. Evidence is {sure} (sites used: {count})."


def summarize(events, traffic, up):
    events = list(events)
    hosts = dict(traffic)
    apps, alerts = {}, []
    for e in events:
        if e.kind == "DNS":
            hosts.setdefault(e.target, 0)
        if e.app:
            apps.setdefault(e.app, Counter())[e.target] += 1
        if e.kind == "HTTP" and ("masked" in e.sees or "bytes of body" in e.sees):
            alerts.append(("EXPOSED", f"Cookies, login or form data sent unencrypted to {e.target}"))
        elif "(FTP)" in e.sees or "(Telnet)" in e.sees:
            alerts.append(("EXPOSED", f"Unencrypted protocol used with {e.target}"))
    alerts += [("EXPOSED", f"{', '.join(e.tags)} pattern in a plain HTTP request to {e.target}")
               for e in events if e.tags]
    alerts += [("PARTIAL", f"Large upload to {h}: over 20 MB") for h, n in up.items() if n > 20_000_000]

    kinds = Counter(e.kind for e in events)
    http, dns, named = kinds["HTTP"], kinds["DNS"], kinds["TLS"] + kinds["QUIC"]
    score, fixes = None, []
    if events:
        score = 100 - min(40, http * 10) - min(30, dns * 3) - round(30 * named / len(events))
    if http:
        fixes.append(("Plain HTTP seen", "Turn on HTTPS-only mode in your browser."))
    if dns:
        fixes.append(("Readable DNS lookups", "Turn on DNS over HTTPS in Windows or your browser."))
    if named:
        fixes.append(("Site names visible", "A VPN hides them from your ISP, but the VPN company sees them."))

    trackers = sorted(([h, n] for h, n in hosts.items() if any(k in h for k in TRACKERS)), key=lambda t: -t[1])
    total = sum(traffic.values())
    name, biggest = traffic.most_common(1)[0] if traffic else ("", 0)
    vpn = total > 500_000 and biggest / total > 0.9 and name.replace(".", "").isdigit()
    checks = [
        ("DNS lookups", not dns, f"Readable lookups in recent events: {dns}"),
        ("Web encryption", not http, f"Plain HTTP requests in recent events: {http}"),
        ("VPN tunnel", vpn, "One address carries nearly all traffic" if vpn else "Not detected"),
        ("Trackers", not trackers, f"Tracking or telemetry hosts: {len(trackers)}"),
    ]
    programs = [[app, len(t), ", ".join(h for h, _ in t.most_common(3))]
                for app, t in sorted(apps.items(), key=lambda item: -len(item[1]))[:12]]
    profile = _profile(hosts)
    return {"score": score, "fixes": fixes, "profile": profile, "verdict": _verdict(profile),
            "trackers": trackers[:12], "alerts": list(dict.fromkeys(alerts))[-20:],
            "checks": checks, "apps": programs}


def detail(analyzer, kind, key):
    """Everything recorded about one site, program or interest category."""
    events = list(analyzer.events)
    if kind == "app":
        hits = [e for e in events if e.app == key]
        hosts = {e.target for e in hits}
    elif kind == "category":
        hosts = {h for h in [*analyzer.traffic, *(e.target for e in events)] if classify(h)[0] == key}
        hits = [e for e in events if e.target in hosts]
    else:
        hits = [e for e in events if e.target == key or e.target.endswith("." + key)]
        hosts = {key, *(e.target for e in hits)}
    rows = [{"host": h, "total": analyzer.traffic[h], "up": analyzer.up[h], "category": classify(h)[0],
             "ips": [ip for ip, name in analyzer.names.items() if name == h][:4]}
            for h in sorted(hosts, key=lambda h: -analyzer.traffic[h])[:20]]
    return {"hosts": rows, "events": [vars(e) for e in reversed(hits[-60:])]}
