"""Runs the tools listed in mcp_server.py. The dashboard switch is enforced here."""
import re
import sys
import time
from collections import deque
from dataclasses import asdict
from pathlib import Path

from . import guard, intel
from .hunt import beacons, suspects
from .insights import detail, summarize
from .mcp_server import ACTIONS, KIT, TOOLS

STATE = {"on": False, "masked": False, "online": False, "seq": 0}
CALLS, COMMANDS = deque(maxlen=25), deque(maxlen=20)


def public():
    script = str(Path(__file__).with_name("mcp_server.py"))
    return {**STATE, "calls": list(CALLS)[::-1], "commands": list(COMMANDS), "tools": [t["name"] for t in TOOLS],
            "config": {"mcpServers": {"spy": {"command": sys.executable, "args": [script]}}}}


def switch(body):
    for key in ("on", "masked", "online"):
        if key in body:
            STATE[key] = bool(body[key])
    if not STATE["on"]:
        COMMANDS.clear()
        STATE["online"] = False
    return public()


def run(analyzer, name, args):
    CALLS.append({"when": time.time(), "tool": str(name)[:30], "args": str(args or "")[:60], "ok": STATE["on"]})
    if not STATE["on"]:
        return {"error": "MCP access is off. Turn it on in the SPY dashboard, AI uplink tab."}
    if name == "spy_control":
        if args.get("action") not in ACTIONS:
            return {"error": f"action must be one of {ACTIONS}"}
        STATE["seq"] += 1
        COMMANDS.append({"seq": STATE["seq"], "action": args["action"], "value": str(args.get("value", ""))[:80]})
        return {"queued": args["action"], "note": "An open dashboard applies this within a second."}
    if STATE["masked"] and name != "spy_status":
        return {"error": "Hide names is on in the dashboard, so site details are not shared."}
    key = str(name)[4:]
    if key == "audit":
        report = guard.snapshot()
        return {"open_to_network": None if report["ports"] is None else [p[:2] for p in report["ports"] if p[2]],
                **{k: report[k] for k in ("temp", "remote", "hosts", "arp", "vpn")}}
    if key in KIT:
        _, argument, online = KIT[key]
        if online and not STATE["online"]:
            return {"error": "Online tools are off. Turn on 'Let AI use online tools' in the AI uplink tab."}
        from . import toolkit  # imported here so the lock below is never held during a download
        return toolkit.run(analyzer, key, str(args.get(argument, "")))
    with analyzer.lock:
        info = summarize(analyzer.events, analyzer.traffic, analyzer.up)
        if name == "spy_status":
            return {"privacy_score": info["score"], "levels": dict(analyzer.levels), "alerts": len(info["alerts"]),
                    "bytes": sum(analyzer.traffic.values()), "checks": info["checks"]}
        if name == "spy_events":
            level, query = args.get("level"), str(args.get("search", "")).lower()
            hits = [asdict(e) for e in reversed(analyzer.events)
                    if (not level or e.level == level) and query in f"{e.target} {e.app} {e.kind}".lower()]
            return {"events": hits[:max(1, min(int(args.get("limit") or 20), 100))]}
        if name == "spy_destinations":
            return {"top_bytes": analyzer.traffic.most_common(10), "trackers": info["trackers"], "programs": info["apps"]}
        if name == "spy_findings":
            return {key: info[key] for key in ("verdict", "profile", "alerts", "fixes")}
        if name == "spy_inspect":
            return detail(analyzer, "site", str(args.get("site", "")))
        if name == "spy_intel":
            return intel.report(analyzer, args.get("report"))
        if name == "spy_beacons":
            return {"beacons": beacons(analyzer.events)}
        if name == "spy_lookalikes":
            return {"suspects": suspects(analyzer.events)}
        if name == "spy_blocklist":
            return {"hosts_file": [f"0.0.0.0 {h}" for h, _ in info["trackers"] if re.fullmatch(r"[a-zA-Z0-9.-]+", h)]}
    return {"error": f"Unknown tool: {name}"}
