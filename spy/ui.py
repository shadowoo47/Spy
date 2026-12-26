"""Terminal views."""
import os
import sqlite3
import time

from rich.console import Console, Group
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from .analyzer import DB

console = Console()
COLORS = {"EXPOSED": "bold red", "PARTIAL": "yellow", "METADATA": "cyan"}


def dashboard(analyzer, rows: int = 10) -> Group:
    with analyzer.lock:
        events = list(analyzer.events)[-rows:]
        levels = dict(analyzer.levels)
        top = analyzer.traffic.most_common(5)
    table = Table(title="SPY: what your internet provider can observe", expand=True)
    for column in ("Time", "Verdict", "Type", "Destination"):
        table.add_column(column, no_wrap=True, max_width=30)
    table.add_column("ISP can see", ratio=1, no_wrap=True, overflow="ellipsis")
    for e in events:
        table.add_row(time.strftime("%H:%M:%S", time.localtime(e.when)),
                      Text(e.level, style=COLORS[e.level]), e.kind, Text(e.target), Text(e.sees))
    last = events[-1] if events else None
    detail = Text(f"ISP SEES: {last.sees}\nISP CANNOT SEE: {last.hidden}\nISP COULD: {last.can}"
                  if last else "Waiting for traffic... open a website.")
    counts = "  ".join(f"{k}: {levels.get(k, 0)}" for k in COLORS)
    busiest = "\n".join(f"{n / 1024:9.1f} KB  {name}" for name, n in top)
    return Group(table, Panel(detail, title="Latest request"),
                 Panel(Text(f"{counts}\n{busiest}"), title="Totals (Ctrl+C to quit)"))


def powers():
    table = Table("What an ISP can do", "Using", "Your defence", show_lines=True)
    for row in (
        ("Log who you connect to, when, and how much", "IP, port, size, time", "VPN or Tor"),
        ("Log which sites you visit", "DNS, TLS site name", "Encrypted DNS plus VPN; ECH where supported"),
        ("Read or alter pages", "Plain HTTP", "HTTPS only"),
        ("Block sites", "DNS, IP or site-name filtering", "VPN or Tor"),
        ("Slow down services", "Traffic classification", "VPN"),
        ("Disclose records to authorities", "Retained logs, per local law", "Keep less visible to the ISP"),
    ):
        table.add_row(*row)
    console.print(table)
    console.print("HTTPS content stays private unless someone installs a trusted certificate on "
                  "your device. A VPN moves this visibility from your ISP to the VPN company.")


def report():
    if not os.path.exists(DB):
        console.print("No log yet. Run: python -m spy monitor --save")
        return
    table = Table("Destination", "Type", "Verdict", "Times", title="What could be on record")
    with sqlite3.connect(DB) as db:
        for row in db.execute("SELECT target, kind, level, COUNT(*) FROM events "
                              "GROUP BY 1, 2, 3 ORDER BY 4 DESC LIMIT 30"):
            table.add_row(*(Text(str(value)) for value in row))
    console.print(table)
