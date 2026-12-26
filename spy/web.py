"""Local JSON feed for the browser dashboard. Listens on 127.0.0.1 only."""
import argparse
import itertools
import json
import random
import threading
import time
from dataclasses import asdict
from urllib.parse import parse_qsl, urlsplit
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from .analyzer import Analyzer
from .demo import client_hello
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
        time.sleep(0.7)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--demo", action="store_true")
    demo = parser.parse_args().demo
    analyzer = Analyzer()
    sniffer, failure = None, None
    hosts = {f"127.0.0.1:{PORT}", f"localhost:{PORT}"}

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            # The Host check stops other websites reading this through DNS rebinding.
            url = urlsplit(self.path)
            if self.headers.get("Host") not in hosts or url.path not in ("/api/state", "/api/detail"):
                self.send_error(404)
                return
            error = failure
            if sniffer and not sniffer.thread.is_alive():
                error = "Capture stopped. Check that Npcap is installed and running."
            with analyzer.lock:
                data = {"mode": "demo" if demo else "live", "error": error,
                        "events": [asdict(e) for e in list(analyzer.events)[-80:]],
                        "levels": dict(analyzer.levels),
                        "top": analyzer.traffic.most_common(8),
                        "bytes": sum(analyzer.traffic.values()),
                        **summarize(analyzer.events, analyzer.traffic, analyzer.up)}
            if url.path == "/api/detail":
                query = dict(parse_qsl(url.query))
                with analyzer.lock:
                    data = detail(analyzer, query.get("kind"), query.get("key", ""))
            body = json.dumps(data).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)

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
