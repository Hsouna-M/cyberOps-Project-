"""PCAP ingestion (scapy).

Extracts only what the minimum-content detections need:
  - TCP SYN packets (flag S, not SYN-ACK) -> "tcp_syn" events, for port-scan detection
  - DNS queries (qr == 0)                 -> "dns_query" events, for the entropy check
"""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path

from scapy.all import rdpcap
from scapy.layers.dns import DNS
from scapy.layers.inet import IP, TCP

from pyhunter.events import Event


def read_pcap(path: str | Path) -> list[Event]:
    events: list[Event] = []
    packets = rdpcap(str(path))

    for pkt in packets:
        ts = datetime.fromtimestamp(float(pkt.time), tz=timezone.utc)

        if pkt.haslayer(TCP) and pkt.haslayer(IP):
            tcp = pkt[TCP]
            # SYN set, ACK not set => connection attempt (not a reply)
            if tcp.flags & 0x02 and not (tcp.flags & 0x10):
                events.append(
                    Event(
                        ts=ts,
                        event_type="tcp_syn",
                        src_ip=pkt[IP].src,
                        dst_ip=pkt[IP].dst,
                        extra={"dst_port": int(tcp.dport)},
                        raw=f"{pkt[IP].src}:{tcp.sport} -> {pkt[IP].dst}:{tcp.dport} [SYN]",
                    )
                )

        if pkt.haslayer(DNS) and pkt[DNS].qr == 0 and pkt[DNS].qdcount:
            qname = pkt[DNS].qd.qname
            if isinstance(qname, bytes):
                qname = qname.decode("utf-8", errors="replace")
            qname = qname.rstrip(".")
            src = pkt[IP].src if pkt.haslayer(IP) else None
            dst = pkt[IP].dst if pkt.haslayer(IP) else None
            events.append(
                Event(
                    ts=ts,
                    event_type="dns_query",
                    src_ip=src,
                    dst_ip=dst,
                    extra={"qname": qname},
                    raw=f"DNS query {qname} from {src}",
                )
            )

    return events
