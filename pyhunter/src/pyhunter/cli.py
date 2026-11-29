"""PyHunter command-line entry point.

Pipeline: Ingestion -> Normalization -> Detection -> Enrichment -> Report
"""

from __future__ import annotations

import argparse
import sys
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

from pyhunter.detectors import run_detections
from pyhunter.enrich import Cache, VirusTotalClient
from pyhunter.events import Event, normalize
from pyhunter.ingest import read_authlog, read_pcap
from pyhunter.report import build_report_dict, write_html_report, write_json_report
from pyhunter.rules import load_rules


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    p = argparse.ArgumentParser(
        prog="pyhunter",
        description="Offline PCAP + auth.log analysis with CTI enrichment (no SIEM required).",
    )
    p.add_argument("--pcap", type=Path, help="path to a .pcap/.pcapng capture")
    p.add_argument("--authlog", type=Path, help="path to an auth.log file")
    p.add_argument("--rules", type=Path, default=Path("rules"), help="directory of YAML rules")
    p.add_argument("--out", type=Path, default=Path("report"), help="output directory")
    p.add_argument(
        "--cache", type=Path, default=None, help="VT cache file (default: <out>/vt_cache.json)"
    )
    p.add_argument(
        "--offline",
        action="store_true",
        help="never call VirusTotal; use the local cache only",
    )
    p.add_argument(
        "--year",
        type=int,
        default=None,
        help="year to assume for auth.log timestamps (default: current UTC year)",
    )
    args = p.parse_args(argv)

    if not args.pcap and not args.authlog:
        p.error("at least one of --pcap or --authlog is required")
    return args


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    args.out.mkdir(parents=True, exist_ok=True)
    cache_path = args.cache or (args.out / "vt_cache.json")

    # --- 1. Ingestion ---
    events: list[Event] = []
    if args.pcap:
        events += read_pcap(args.pcap)
    if args.authlog:
        events += read_authlog(args.authlog, year=args.year)

    # --- 2. Normalization ---
    events = normalize(events)

    # --- 3. Detection ---
    rules = load_rules(args.rules)
    findings = run_detections(events, rules)

    # --- 4. Enrichment ---
    cache = Cache(cache_path)
    vt = VirusTotalClient(cache=cache, offline=args.offline)
    enrichment: dict[str, dict] = {}
    for f in findings:
        for kind, values in f.indicators.items():
            for val in values:
                key = f"{kind}:{val}"
                if key in enrichment:
                    continue
                if kind == "ip":
                    enrichment[key] = vt.enrich_ip(val)
                elif kind == "domain":
                    enrichment[key] = vt.enrich_domain(val)
    cache.save()

    # --- 5. Report ---
    meta = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "pcap": str(args.pcap) if args.pcap else None,
        "authlog": str(args.authlog) if args.authlog else None,
        "rules_dir": str(args.rules),
        "rule_count": len(rules),
        "event_count": len(events),
        "offline_mode": args.offline or vt.offline,
    }
    report = build_report_dict(findings, enrichment, meta)
    write_json_report(report, args.out / "report.json")
    write_html_report(report, args.out / "report.html")

    # --- Console summary ---
    by_sev = Counter(f.severity for f in findings)
    print(f"PyHunter: {len(events)} events analysed, {len(findings)} finding(s)")
    for sev, count in sorted(by_sev.items(), key=lambda kv: -kv[1]):
        print(f"  {sev}: {count}")
    print(f"Reports written to {args.out}/report.json and {args.out}/report.html")

    return 0


if __name__ == "__main__":
    sys.exit(main())
