"""Turns packets into 'ISP view' events and optionally logs them."""
import sqlite3
import threading
import time
from collections import Counter, deque
from dataclasses import dataclass

from .parsers import parse_http, parse_sni
from .quic import crypto_frames

DB = "spy_log.db"
SERVICES = {21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 80: "HTTP", 123: "time sync",
            443: "HTTPS", 587: "mail", 993: "IMAP", 3389: "remote desktop"}


@dataclass
class Event:
    when: float
    level: str    # EXPOSED, PARTIAL or METADATA
    kind: str
    target: str
    sees: str
    hidden: str
    can: str
    app: str = ""
    path: str = ""
    tags: tuple = ()
    ip: str = ""


class Analyzer:
    def __init__(self, save: bool = False):
        self.events: deque[Event] = deque(maxlen=200)
        self.levels, self.traffic = Counter(), Counter()
        self.names, self.partial, self.seen = {}, {}, set()
        self.quic = {}
        self.lock = threading.Lock()
        self.db, self.app, self.up = None, "", Counter()
        if save:
            self.db = sqlite3.connect(DB, check_same_thread=False)
            self.db.execute("CREATE TABLE IF NOT EXISTS events"
                            "(ts REAL, level TEXT, kind TEXT, target TEXT, sees TEXT)")

    def _add(self, level, kind, target, sees, hidden, can):
        event = Event(time.time(), level, kind, target, sees, hidden, can, self.app, ip=self.ip)
        self.events.append(event)
        self.levels[level] += 1
        if self.db:
            with self.db:
                self.db.execute("INSERT INTO events VALUES (?,?,?,?,?)",
                                (event.when, level, kind, target, sees))

    def handle(self, proto, outbound, remote, rport, lport, size,
               payload=b"", query=None, answers=(), app=""):
        with self.lock:
            self.app, self.ip = app, remote
            for ip, host in answers:
                self.names[ip] = host
            name = self.names.get(remote, remote)
            self.traffic[name] += size
            if outbound:
                self.up[name] += size
            if not outbound:
                return
            if query:
                self._add("EXPOSED", "DNS", query, f"You looked up {query}",
                          "Nothing about this lookup",
                          "Log it, block it, or return a fake answer")
                return
            if rport == 53:
                return
            flow = (proto, remote, rport, lport)
            if proto == "TCP" and (flow in self.partial or payload[:2] == b"\x16\x03"):
                data = self.partial.pop(flow, b"") + payload
                # Large ClientHellos span several packets, so wait for the rest.
                if len(data) < 5 + int.from_bytes(data[3:5]) <= 16389 and len(self.partial) < 256:
                    self.partial[flow] = data
                    return
                if len(data) > 5 and data[5] == 1:
                    host = parse_sni(data)
                    if host:
                        self.names[remote] = host
                    self.seen.add(flow)
                    self._add("PARTIAL", "TLS", host or remote,
                              f"Site name: {host or 'not visible'}, IP {remote}:{rport}, sizes, timing",
                              "URL path, headers, cookies, passwords, page content",
                              "Log, block or throttle by site name or IP")
                    return
            if proto == "UDP" and rport == 443 and flow not in self.seen:
                pieces = crypto_frames(payload)
                if pieces:
                    if len(self.quic) > 256:
                        self.quic.clear()
                    parts = self.quic.setdefault(flow, {})
                    parts.update(pieces)
                    hello = b""
                    while parts.get(len(hello)):
                        hello += parts[len(hello)]
                    if len(hello) < 4 or len(hello) < 4 + int.from_bytes(hello[1:4]):
                        return
                    del self.quic[flow]
                    host = parse_sni(b"\x16\x03\x01" + (len(hello) & 0xFFFF).to_bytes(2) + hello)
                    if host:
                        self.names[remote] = host
                    self.seen.add(flow)
                    self._add("PARTIAL", "QUIC", host or remote,
                              f"Site name: {host or 'not visible'}, IP {remote}:443 (HTTP/3), sizes, timing",
                              "URL path, headers, cookies, page content",
                              "Log, block or throttle by site name or IP")
                    return
            request = parse_http(payload) if proto == "TCP" else None
            if request:
                self.seen.add(flow)
                host = request["host"] or remote
                sees = f"{request['method']} http://{host}{request['path']} | browser: {request['agent']}"
                if request["secrets"]:
                    sees += f" | readable (masked by spy): {', '.join(request['secrets'])}"
                if request["body"]:
                    sees += f" | {request['body']}+ bytes of body"
                self._add("EXPOSED", "HTTP", host, sees, "Nothing: it is plain text",
                          "Read, change, inject into, or block the page")
                self.events[-1].path, self.events[-1].tags = request["folder"], request["tags"]
                return
            if flow in self.seen or (proto == "TCP" and not payload):
                return
            self.seen.add(flow)
            if proto == "UDP" and rport == 443:
                self._add("PARTIAL", "QUIC", name,
                          f"IP {remote}; site name is recoverable from the handshake (spy does not decode it)",
                          "URL path, headers, page content", "Block or throttle QUIC or this server")
            elif rport == 853:
                self._add("PARTIAL", "DoT", name, f"You use encrypted DNS at {remote}",
                          "Which domains you looked up", "Block port 853")
            else:
                self._add("METADATA", proto, name,
                          f"{remote}:{rport} ({SERVICES.get(rport, 'unknown service')}), sizes, timing",
                          "Contents, only if the app encrypts them", "Log, throttle or block by IP or port")
