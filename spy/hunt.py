"""Hunting over recent events: beaconing and lookalike domains."""
import math
from collections import Counter, defaultdict
from statistics import mean, pstdev

BRANDS = "google paypal apple microsoft amazon facebook netflix github claude chatgpt spotify instagram".split()
BAIT = {"login", "secure", "verify", "account", "support", "signin", "update"}


def beacons(events):
    seen = defaultdict(list)
    for e in events:
        seen[(e.app or e.kind, e.target)].append(e.when)
    found = []
    for (app, target), times in seen.items():
        gaps = [b - a for a, b in zip(times, times[1:]) if b - a > 1]
        if len(gaps) >= 4 and pstdev(gaps) / mean(gaps) < 0.15:
            found.append({"app": app, "target": target, "every": round(mean(gaps), 1), "hits": len(times)})
    return found[:10]


def odd(host):
    labels = host.lower().split(".")
    if len(labels) < 2 or labels[-1].isdigit() or ":" in host:
        return None
    if any(x.startswith("xn--") for x in labels):
        return "Punycode name, can imitate another site"
    name = labels[-2]
    plain = name.translate(str.maketrans("0135", "oles")).replace("rn", "m")
    for brand in BRANDS:
        parts = set(plain.split("-"))
        if name != brand and (plain == brand or (brand in parts and parts & BAIT)):
            return f"Looks like {brand}"
    entropy = -sum(n / len(name) * math.log2(n / len(name)) for n in Counter(name).values())
    if len(name) >= 12 and "-" not in name and entropy > 3.2 and sum(c in "aeiou" for c in name) / len(name) < 0.25:
        return "Random-looking name"
    return None


def suspects(events):
    hits = {e.target: why for e in events if (why := odd(e.target))}
    return [{"target": t, "why": w} for t, w in list(hits.items())[-10:]]
