"""Detection logic. Each function implements one rule *type*; the YAML
rule only supplies the tunable parameters (threshold, window, severity,
ATT&CK id). This keeps "YAML rules separate from code" while avoiding a
full generic rule DSL, which would be overkill for three detections.
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any

from pyhunter.entropy import shannon_entropy
from pyhunter.events import Event
from pyhunter.rules import parse_window

MAX_EVIDENCE = 20


@dataclass
class Finding:
    rule_id: str
    title: str
    severity: str
    attack: str | None
    entity: str  # the src_ip (or qname) this finding is about
    first_seen: datetime
    last_seen: datetime
    count: int
    evidence: list[str] = field(default_factory=list)
    indicators: dict[str, list[str]] = field(default_factory=dict)  # {"ip": [...], "domain": [...]}
    details: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "title": self.title,
            "severity": self.severity,
            "attack": self.attack,
            "entity": self.entity,
            "first_seen": self.first_seen.isoformat(),
            "last_seen": self.last_seen.isoformat(),
            "count": self.count,
            "evidence": self.evidence,
            "indicators": self.indicators,
            "details": self.details,
        }


def _find_bursts(
    evs: list[Event], window_seconds: int, threshold: int, count_fn
) -> list[list[Event]]:
    """Scan a time-sorted event list for non-overlapping bursts.

    Anchors on each event in turn; grows the window forward while still
    within `window_seconds` of the anchor; if `count_fn` of that slice
    reaches `threshold`, the whole slice is reported as one burst and the
    scan resumes *after* it -- so a second, independent attack burst from
    the same source (e.g. a retried brute force after a typo) is still
    detected, instead of being silently swallowed by a "flag once per
    source, forever" rule.
    """
    bursts: list[list[Event]] = []
    left = 0
    n = len(evs)
    while left < n:
        right = left
        while right < n and (evs[right].ts - evs[left].ts).total_seconds() <= window_seconds:
            right += 1
        window_evs = evs[left:right]
        if count_fn(window_evs) >= threshold:
            bursts.append(window_evs)
            left = right  # jump past this whole burst; look for the next one
        else:
            left += 1
    return bursts


def detect_port_scan(events: list[Event], rule: dict[str, Any]) -> list[Finding]:
    threshold = int(rule["distinct_ports_threshold"])
    window = parse_window(rule.get("window", "10s"))

    by_src: dict[str, list[Event]] = defaultdict(list)
    for e in events:
        if e.event_type == "tcp_syn" and e.src_ip:
            by_src[e.src_ip].append(e)

    findings: list[Finding] = []
    for src_ip, evs in by_src.items():
        evs.sort(key=lambda e: e.ts)
        bursts = _find_bursts(
            evs, window, threshold, lambda w: len({e.extra["dst_port"] for e in w})
        )
        for window_evs in bursts:
            ports = {e.extra["dst_port"] for e in window_evs}
            findings.append(
                Finding(
                    rule_id=rule["id"],
                    title=rule["title"],
                    severity=rule["severity"],
                    attack=rule.get("attack"),
                    entity=src_ip,
                    first_seen=window_evs[0].ts,
                    last_seen=window_evs[-1].ts,
                    count=len(ports),
                    evidence=[e.raw for e in window_evs[:MAX_EVIDENCE]],
                    indicators={"ip": [src_ip]},
                    details={"distinct_ports": sorted(ports)[:50]},
                )
            )

    return findings


def detect_bruteforce(events: list[Event], rule: dict[str, Any]) -> list[Finding]:
    threshold = int(rule.get("threshold", 10))
    window = parse_window(rule.get("window", "60s"))

    failures_by_src: dict[str, list[Event]] = defaultdict(list)
    success_by_src: dict[str, list[Event]] = defaultdict(list)
    for e in events:
        if e.event_type == "auth_failure" and e.src_ip:
            failures_by_src[e.src_ip].append(e)
        elif e.event_type == "auth_success" and e.src_ip:
            success_by_src[e.src_ip].append(e)

    findings: list[Finding] = []
    for src_ip, evs in failures_by_src.items():
        evs.sort(key=lambda e: e.ts)
        bursts = _find_bursts(evs, window, threshold, len)
        for window_evs in bursts:
            target_users = {e.extra["user"] for e in window_evs}
            last_failure_ts = window_evs[-1].ts
            # A success only counts as "this burst compromised the account" if
            # it happens shortly AFTER this specific burst (within the same
            # rule window) and targets one of the users this burst attacked.
            # Any later, unrelated success (e.g. a different brute-force run
            # against a different/mistyped username) must not be conflated
            # with this finding.
            matching_success = next(
                (
                    s
                    for s in sorted(success_by_src.get(src_ip, []), key=lambda e: e.ts)
                    if last_failure_ts <= s.ts <= last_failure_ts + timedelta(seconds=window)
                    and s.extra["user"] in target_users
                ),
                None,
            )
            compromised = matching_success is not None
            findings.append(
                Finding(
                    rule_id=rule["id"],
                    title=rule["title"],
                    severity=rule["severity"],
                    attack=rule.get("attack"),
                    entity=src_ip,
                    first_seen=window_evs[0].ts,
                    last_seen=window_evs[-1].ts,
                    count=len(window_evs),
                    evidence=[e.raw for e in window_evs[:MAX_EVIDENCE]],
                    indicators={"ip": [src_ip]},
                    details={
                        "target_users": sorted(target_users),
                        "credential_compromise": compromised,
                        "compromise_ts": (
                            matching_success.ts.isoformat() if matching_success else None
                        ),
                    },
                )
            )

    return findings


def detect_dns_entropy(events: list[Event], rule: dict[str, Any]) -> list[Finding]:
    entropy_threshold = float(rule.get("entropy_threshold", 3.5))
    min_label_length = int(rule.get("min_label_length", 8))
    strip_suffix = rule.get("strip_suffix")  # e.g. "evil.test", optional

    suspicious: list[Event] = []
    for e in events:
        if e.event_type != "dns_query":
            continue
        qname = e.extra["qname"]
        label = qname
        if strip_suffix and qname.endswith(strip_suffix):
            label = qname[: -len(strip_suffix)].rstrip(".")
        else:
            label = qname.split(".")[0]
        if len(label) >= min_label_length and shannon_entropy(label) >= entropy_threshold:
            suspicious.append(e)

    if not suspicious:
        return []

    suspicious.sort(key=lambda e: e.ts)
    by_src: dict[str, list[Event]] = defaultdict(list)
    for e in suspicious:
        by_src[e.src_ip or "unknown"].append(e)

    findings = []
    for src_ip, evs in by_src.items():
        findings.append(
            Finding(
                rule_id=rule["id"],
                title=rule["title"],
                severity=rule["severity"],
                attack=rule.get("attack"),
                entity=src_ip,
                first_seen=evs[0].ts,
                last_seen=evs[-1].ts,
                count=len(evs),
                evidence=[e.raw for e in evs[:MAX_EVIDENCE]],
                indicators={"domain": sorted({e.extra["qname"] for e in evs})[:50]},
                details={},
            )
        )

    return findings


_DISPATCH = {
    "port_scan": detect_port_scan,
    "auth_bruteforce": detect_bruteforce,
    "dns_entropy": detect_dns_entropy,
}


def run_detections(events: list[Event], rules: list[dict[str, Any]]) -> list[Finding]:
    findings: list[Finding] = []
    for rule in rules:
        detector = _DISPATCH.get(rule["type"])
        if detector is None:
            raise ValueError(f"unknown rule type {rule['type']!r} in rule {rule['id']}")
        findings.extend(detector(events, rule))
    return findings
