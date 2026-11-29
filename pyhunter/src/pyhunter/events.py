"""Common event schema shared by every ingestion source.

Every ingestor (pcap, auth.log, ...) normalizes its raw input into a flat
list of these dicts, sorted by timestamp, so the detection engine never
has to know where an event came from.

Fields:
    ts        : datetime (UTC, aware)
    event_type: one of "tcp_syn", "dns_query", "auth_failure", "auth_success"
    src_ip    : str | None
    dst_ip    : str | None
    extra     : dict of event-type-specific fields
                  tcp_syn      -> {"dst_port": int}
                  dns_query    -> {"qname": str}
                  auth_failure -> {"user": str, "port": int}
                  auth_success -> {"user": str, "port": int}
    raw       : original line / packet summary, kept for the evidence report
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Any


@dataclass
class Event:
    ts: datetime
    event_type: str
    src_ip: str | None
    dst_ip: str | None
    extra: dict[str, Any] = field(default_factory=dict)
    raw: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "ts": self.ts.isoformat(),
            "event_type": self.event_type,
            "src_ip": self.src_ip,
            "dst_ip": self.dst_ip,
            **self.extra,
            "raw": self.raw,
        }


def normalize(events: list[Event]) -> list[Event]:
    """Sort events chronologically. This is the whole "Normalization" stage:
    every ingestor already emits the common Event schema, so all that is
    left to do is produce one time-ordered stream for the rule engine."""
    return sorted(events, key=lambda e: e.ts)
