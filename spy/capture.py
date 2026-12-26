"""Live capture of THIS machine's traffic only (non-promiscuous)."""
import ipaddress
import socket
import time

import psutil

from scapy.all import DNS, IP, TCP, UDP, AsyncSniffer, IPv6, Padding, conf

from .parsers import clean


def local_ips() -> set[str]:
    ips = set()
    for iface in conf.ifaces.values():
        for addresses in getattr(iface, "ips", {}).values():
            ips.update(a.split("%")[0] for a in addresses)
    for family, probe in ((socket.AF_INET, "8.8.8.8"), (socket.AF_INET6, "2001:4860:4860::8888")):
        try:
            with socket.socket(family, socket.SOCK_DGRAM) as sock:
                sock.connect((probe, 53))  # sends no packet
                ips.add(sock.getsockname()[0])
        except OSError:
            pass
    return ips


def isp_visible(ip: str, port: int) -> bool:
    address = ipaddress.ip_address(ip.split("%")[0])
    if port == 53:  # a home router forwards DNS upstream
        return not address.is_loopback
    return address.is_global and not address.is_multicast


class AppMap:
    """Which local program owns a port."""

    def __init__(self):
        self.ports, self.stamp = {}, 0

    def name(self, proto, port):
        if (proto, port) not in self.ports and time.time() - self.stamp > 2:
            self.stamp = time.time()
            try:
                for conn in psutil.net_connections(kind="inet"):
                    if conn.laddr and conn.pid:
                        kind = "TCP" if conn.type == socket.SOCK_STREAM else "UDP"
                        try:
                            self.ports[(kind, conn.laddr.port)] = psutil.Process(conn.pid).name()
                        except psutil.Error:
                            pass
            except (psutil.Error, OSError):
                pass
        return self.ports.get((proto, port), "")


def start(analyzer, iface=None) -> AsyncSniffer:
    conf.sniff_promisc = False
    mine, apps = local_ips(), AppMap()

    def on_packet(packet):
        ip = packet.getlayer(IP) or packet.getlayer(IPv6)
        layer = packet.getlayer(TCP) or packet.getlayer(UDP)
        if ip is None or layer is None:
            return
        outbound = ip.src in mine
        if not outbound and ip.dst not in mine:
            return  # never inspect other people's traffic
        remote = ip.dst if outbound else ip.src
        rport, lport = (layer.dport, layer.sport) if outbound else (layer.sport, layer.dport)
        if not isp_visible(remote, rport):
            return
        query, answers = None, []
        if packet.haslayer(DNS) and packet[DNS].qd:
            dns = packet[DNS]
            name = clean(dns.qd[0].qname.decode(errors="replace").rstrip("."))
            if dns.qr == 0:
                query = name
            else:
                answers = [(str(r.rdata), name) for r in (dns.an or []) if r.type in (1, 28)]
        payload = b"" if isinstance(layer.payload, Padding) else bytes(layer.payload)
        proto = "TCP" if packet.haslayer(TCP) else "UDP"
        analyzer.handle(proto, outbound, remote, rport, lport, len(packet), payload, query, answers,
                        apps.name(proto, lport) if outbound else "")

    sniffer = AsyncSniffer(iface=iface, prn=on_packet, store=False)
    sniffer.start()
    return sniffer
