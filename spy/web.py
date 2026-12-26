"""Local JSON feed for the browser dashboard. Listens on 127.0.0.1 only."""
import argparse
import asyncio
import itertools
import json
import random
import threading
import time
from dataclasses import asdict
from urllib.parse import parse_qsl, urlsplit
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from . import guard, mcp_tools, toolkit
from .analyzer import Analyzer
from .demo import client_hello
from . import intel
from .hunt import beacons, suspects
from .insights import detail, summarize

PORT = 8765


def feed_demo(analyzer):
    sites = ["bank.example", "news.example", "claude.ai", "api.claude.ai", "chatgpt.com", "spotify.com", "api.spotify.com", "github.com"]
    for port in itertools.count(5000):
        i = random.randrange(len(sites))
        host, ip = sites[i], f"203.0.113.{(1, 2, 3, 3, 3, 4, 4, 5)[i]}"
        path = random.choice(("/api/items?id=1%27%20OR%201=1", "/admin?q=%3Cscript%3E", "/cgi-bin/run?c=%3Bcat%20x", "/search?q=demo"))
        page = f"GET {path} HTTP/1.1\r\nHost: {host}\r\n\r\n".encode()
        options = (
            ("UDP", True, "192.168.1.1", 53, port, 80, b"", host),
            ("TCP", True, ip, 443, port, 1400, client_hello(host)),
            ("TCP", True, ip, 80, port, 500, page),
            ("UDP", True, ip, 443, port, 1250, b"x"),
        )
        if not host.endswith(".example"):
            options = options[:2] + options[3:]
        app = ("chrome", "chrome", "chrome", "code", "chrome", "spotify", "spotify", "code")[i] + ".exe"
        analyzer.handle(*random.choice(options), app=app)
        analyzer.handle("TCP", False, ip, 443, port, random.randint(500, 90000))
        if port % 5 == 0:  # demo: a clockwork check-in and a lookalike domain
            analyzer.handle("UDP", True, "192.168.1.1", 53, port, 80, b"", "sync.example", app="updater.exe")
        if port % 17 == 0:
            analyzer.handle("UDP", True, "192.168.1.1", 53, port, 80, b"", "g00gle.example", app="chrome.exe")
        if port % 7 == 0:  # demo: planted activity so the Intel reports have something to find
            analyzer.handle("TCP", True, "203.0.113.9", 80, port, 40000, b"POST /sync HTTP/1.1\r\nHost: backup.example\r\nUser-Agent: DemoSync/1.0\r\n\r\n", app="updater.exe")
        if port % 11 == 0:
            analyzer.handle("TCP", True, "198.51.100.23", 4444, port, 300, b"hi", app="updater.exe")
        if port % 13 == 0:
            analyzer.handle("UDP", True, "192.168.1.1", 53, port, 90, b"", "kq7x9z2vbn4mwp8rtl3hgfd6scj1.tunnel.example", app="updater.exe")
        time.sleep(0.7)


def speak(text):
    """Microsoft's online Liam voice. The text passed here leaves the machine."""
    import edge_tts

    async def run():
        stream = edge_tts.Communicate(text, "en-CA-LiamNeural").stream()
        return b"".join([part["data"] async for part in stream if part["type"] == "audio"])

    return asyncio.run(asyncio.wait_for(run(), 15))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--demo", action="store_true")
    demo = parser.parse_args().demo
    analyzer = Analyzer()
    sniffer, failure = None, None
    hosts = {f"127.0.0.1:{PORT}", f"localhost:{PORT}"}

    class Handler(BaseHTTPRequestHandler):
        def reply(self, kind, body):
            self.send_response(200)
            self.send_header("Content-Type", kind)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)

        def voice(self, say):
            with analyzer.lock:
                info = summarize(analyzer.events, analyzer.traffic, analyzer.up)
                exposed = analyzer.levels.get("EXPOSED", 0)
            score = info["score"]
            level = "unknown" if score is None else "low" if score >= 70 else "elevated" if score >= 40 else "high"
            lines = {
                "brief": f"Good day. Threat level {level}. Privacy score {'not ready' if score is None else score}. "
                         f"{exposed} exposed requests, {len(info['alerts'])} alerts, {len(info['trackers'])} trackers. "
                         + (info["fixes"][0][1] if info["fixes"] else ""),
                "http": "Warning. Unencrypted web request.",
                "attack": "Warning. Attack pattern in unencrypted traffic.",
            }
            if say not in lines or self.headers.get("Sec-Fetch-Site") == "cross-site":
                return self.send_error(404)
            try:
                audio = speak(lines[say])
            except Exception:  # offline or edge-tts missing: the browser falls back
                return self.send_error(503)
            self.reply("audio/mpeg", audio)

        def do_GET(self):
            # The Host check stops other websites reading this through DNS rebinding.
            url = urlsplit(self.path)
            if url.path == "/api/tts" and self.headers.get("Host") in hosts:
                return self.voice(dict(parse_qsl(url.query)).get("say"))
            if self.headers.get("Host") not in hosts or url.path not in ("/api/state", "/api/detail", "/api/guard"):
                self.send_error(404)
                return
            if url.path == "/api/guard":
                return self.reply("application/json", json.dumps(guard.snapshot()).encode())
            error = failure
            if sniffer and not sniffer.thread.is_alive():
                error = "Capture stopped. Check that Npcap is installed and running."
            with analyzer.lock:
                data = {"mode": "demo" if demo else "live", "error": error,
                        "events": [asdict(e) for e in list(analyzer.events)[-80:]],
                        "levels": dict(analyzer.levels),
                        "top": analyzer.traffic.most_common(8),
                        "bytes": sum(analyzer.traffic.values()),
                        **summarize(analyzer.events, analyzer.traffic, analyzer.up),
                        "mcp": mcp_tools.public(), "intel": intel.report(analyzer),
                        "beacons": beacons(analyzer.events), "suspects": suspects(analyzer.events)}
            if url.path == "/api/detail":
                query = dict(parse_qsl(url.query))
                with analyzer.lock:
                    data = detail(analyzer, query.get("kind"), query.get("key", ""))
            self.reply("application/json", json.dumps(data).encode())

        def do_POST(self):
            # The custom header forces a CORS preflight (never granted), so other websites cannot post here.
            who = self.headers.get("X-Spy")
            if self.headers.get("Host") not in hosts or who not in ("dashboard", "mcp"):
                return self.send_error(403)
            try:
                body = json.loads(self.rfile.read(min(int(self.headers.get("Content-Length") or 0), 200_000)))
                if self.path == "/api/mcp" and who == "dashboard":
                    data = mcp_tools.switch(body)
                elif self.path == "/api/tool" and who == "mcp":
                    data = mcp_tools.run(analyzer, body.get("name"), body.get("args") or {})
                elif self.path == "/api/guard" and who == "dashboard":
                    data = toolkit.run(analyzer, str(body.get("name")), str(body.get("arg", "")))
                else:
                    return self.send_error(404)
            except (ValueError, TypeError, AttributeError):
                return self.send_error(400)
            self.reply("application/json", json.dumps(data).encode())

        def log_message(self, *args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", PORT), Handler)
    if demo:
        threading.Thread(target=feed_demo, args=(analyzer,), daemon=True).start()
    else:
        try:
            from .capture import start
            sniffer = start(analyzer)
        except Exception as error:  # show the reason in the browser
            failure = f"Cannot capture: {error}"
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
