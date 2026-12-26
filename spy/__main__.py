import argparse
import os
import time

from rich.live import Live

from . import demo, ui
from .analyzer import DB, Analyzer


def monitor(args):
    try:
        from .capture import start
        analyzer = Analyzer(save=args.save)
        sniffer = start(analyzer, args.iface)
        time.sleep(1)
        if not sniffer.thread.is_alive():
            raise PermissionError("capture stopped immediately")
    except (OSError, ImportError, ValueError) as error:
        raise SystemExit(f"Cannot capture: {error}\nRun as root/Administrator (Windows needs Npcap), "
                         "or try: python -m spy demo")
    try:
        with Live(ui.dashboard(analyzer, args.rows), console=ui.console) as view:
            while sniffer.thread.is_alive():
                time.sleep(0.5)
                view.update(ui.dashboard(analyzer, args.rows))
        ui.console.print("Capture stopped. Check permissions and --iface.")
    except KeyboardInterrupt:
        pass
    finally:
        if sniffer.running:
            sniffer.stop(join=False)


def main():
    parser = argparse.ArgumentParser(prog="spy", description="See what your ISP can see.")
    sub = parser.add_subparsers(dest="command", required=True)
    mon = sub.add_parser("monitor", help="live view of this machine's traffic")
    mon.add_argument("--iface", help="network interface (see: ifaces)")
    mon.add_argument("--save", action="store_true", help=f"log events to {DB}")
    mon.add_argument("--rows", type=int, default=10)
    for name, text in (("demo", "simulated traffic"), ("powers", "what an ISP can do"),
                       ("report", "summarise the saved log"), ("clear", "delete the saved log"),
                       ("ifaces", "list network interfaces")):
        sub.add_parser(name, help=text)
    args = parser.parse_args()

    if args.command == "monitor":
        monitor(args)
    elif args.command == "demo":
        demo.run()
    elif args.command == "powers":
        ui.powers()
    elif args.command == "report":
        ui.report()
    elif args.command == "clear":
        if os.path.exists(DB):
            os.remove(DB)
        print("Log deleted.")
    else:
        from scapy.all import conf
        conf.ifaces.show()


if __name__ == "__main__":
    main()
