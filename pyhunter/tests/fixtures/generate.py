"""Synthetic PCAP + auth.log generator.

Produces small, deterministic test data containing the three attack
patterns PyHunter must detect, without touching the real lab capture.
Used as pytest fixtures and as a fallback if the lab VMs are unavailable.
"""

from __future__ import annotations

import random
import string
from datetime import datetime, timedelta, timezone
from pathlib import Path

from scapy.all import wrpcap
from scapy.layers.dns import DNS, DNSQR
from scapy.layers.inet import IP, TCP, UDP
from scapy.layers.l2 import Ether

ATTACKER_IP = "192.168.56.10"
VICTIM_IP = "192.168.56.20"
BASE_TIME = datetime(2026, 11, 29, 11, 40, 0, tzinfo=timezone.utc)


def _pkt_at(offset_seconds: float, layer):
    pkt = Ether() / layer
    pkt.time = (BASE_TIME + timedelta(seconds=offset_seconds)).timestamp()
    return pkt


def build_scan_packets(n_ports: int = 15, start: float = 0.0) -> list:
    """n_ports SYNs to distinct ports within a couple of seconds -> port scan."""
    packets = []
    for i in range(n_ports):
        layer = IP(src=ATTACKER_IP, dst=VICTIM_IP) / TCP(
            sport=40000 + i, dport=1000 + i, flags="S"
        )
        packets.append(_pkt_at(start + i * 0.05, layer))
    return packets


def build_dns_packets(n_queries: int = 10, start: float = 20.0, suffix: str = "evil.test") -> list:
    """High-entropy DNS queries -> DGA/tunneling-like traffic."""
    rng = random.Random(1234)
    packets = []
    for i in range(n_queries):
        label = "".join(rng.choices(string.ascii_lowercase + string.digits, k=12))
        qname = f"{label}.{suffix}"
        layer = IP(src=ATTACKER_IP, dst=VICTIM_IP) / UDP(sport=50000 + i, dport=53) / DNS(
            rd=1, qd=DNSQR(qname=qname)
        )
        packets.append(_pkt_at(start + i * 0.3, layer))
    return packets


def build_benign_dns_packets(start: float = 40.0) -> list:
    """A couple of normal-looking lookups: should NOT be flagged."""
    packets = []
    for i, qname in enumerate(["example.com", "updates.ubuntu.com"]):
        layer = IP(src=VICTIM_IP, dst="8.8.8.8") / UDP(sport=51000 + i, dport=53) / DNS(
            rd=1, qd=DNSQR(qname=qname)
        )
        packets.append(_pkt_at(start + i, layer))
    return packets


def write_sample_pcap(path: str | Path) -> Path:
    path = Path(path)
    packets = build_scan_packets() + build_dns_packets() + build_benign_dns_packets()
    packets.sort(key=lambda p: p.time)
    wrpcap(str(path), packets)
    return path


def build_auth_log_lines(n_failures: int = 15, start: datetime | None = None) -> list[str]:
    """Classic rsyslog-style SSH brute force followed by one success."""
    start = start or BASE_TIME
    lines = []
    for i in range(n_failures):
        ts = start + timedelta(seconds=i * 2)
        stamp = ts.strftime("%b %d %H:%M:%S").replace(" 0", "  ")  # syslog pads day with space
        lines.append(
            f"{stamp} victim sshd[1000]: Failed password for labuser "
            f"from {ATTACKER_IP} port {40000 + i} ssh2"
        )
    success_ts = start + timedelta(seconds=n_failures * 2 + 1)
    stamp = success_ts.strftime("%b %d %H:%M:%S").replace(" 0", "  ")
    lines.append(
        f"{stamp} victim sshd[1000]: Accepted password for labuser "
        f"from {ATTACKER_IP} port {40000 + n_failures} ssh2"
    )
    return lines


def write_sample_authlog(path: str | Path) -> Path:
    path = Path(path)
    path.write_text("\n".join(build_auth_log_lines()) + "\n")
    return path


if __name__ == "__main__":
    out = Path(__file__).parent
    write_sample_pcap(out / "sample.pcap")
    write_sample_authlog(out / "sample_auth.log")
    print("wrote sample.pcap and sample_auth.log in", out)
