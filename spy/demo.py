"""Simulated traffic: no admin rights, no network."""
import time

from rich.live import Live

from .analyzer import Analyzer
from .ui import console, dashboard


def client_hello(host: str) -> bytes:
    name = host.encode()
    entry = b"\x00" + len(name).to_bytes(2) + name
    ext = b"\x00\x00" + (len(entry) + 2).to_bytes(2) + len(entry).to_bytes(2) + entry
    body = (b"\x03\x03" + bytes(32) + b"\x00" + b"\x00\x02\x13\x01" + b"\x01\x00"
            + len(ext).to_bytes(2) + ext)
    hello = b"\x01" + len(body).to_bytes(3) + body
    return b"\x16\x03\x01" + len(hello).to_bytes(2) + hello


def run(rows: int = 10):
    http = (b"POST /login?user=demo HTTP/1.1\r\nHost: shop.example\r\nUser-Agent: DemoBrowser\r\n"
            b"Cookie: session=abc\r\n\r\npassword=demo")
    samples = [
        ("UDP", True, "192.168.1.1", 53, 5001, 80, b"", "bank.example"),
        ("TCP", True, "203.0.113.10", 443, 5002, 600, client_hello("bank.example")),
        ("TCP", True, "198.51.100.7", 80, 5003, 300, http),
        ("UDP", True, "203.0.113.20", 443, 5004, 1250, b"x"),
        ("TCP", True, "198.51.100.9", 22, 5005, 120, b"SSH-2.0"),
    ]
    analyzer = Analyzer()
    with Live(dashboard(analyzer, rows), console=console) as view:
        for sample in samples:
            time.sleep(1.5)
            analyzer.handle(*sample)
            view.update(dashboard(analyzer, rows))
