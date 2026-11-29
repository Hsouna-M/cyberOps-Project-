"""Load detection rules from YAML files.

Rules are configuration, not code: each YAML file is a list of rule
dicts (id, title, type, source, thresholds, window, severity, attack).
The detection *logic* for each `type` lives in detectors.py; the YAML
only tunes it. See rules/*.yml for the three minimum-required rules.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

import yaml

_WINDOW_RE = re.compile(r"^(\d+)\s*([sm])$")


def parse_window(window: str) -> int:
    """'60s' -> 60, '5m' -> 300 (seconds)."""
    m = _WINDOW_RE.match(window.strip())
    if not m:
        raise ValueError(f"invalid window spec: {window!r} (expected e.g. '60s' or '5m')")
    value, unit = int(m.group(1)), m.group(2)
    return value * (60 if unit == "m" else 1)


_REQUIRED_FIELDS = {"id", "title", "type", "severity"}


def load_rules(rules_dir: str | Path) -> list[dict[str, Any]]:
    rules: list[dict[str, Any]] = []
    rules_dir = Path(rules_dir)

    for path in sorted(rules_dir.glob("*.yml")) + sorted(rules_dir.glob("*.yaml")):
        data = yaml.safe_load(path.read_text())
        if data is None:
            continue
        items = data if isinstance(data, list) else [data]
        for rule in items:
            missing = _REQUIRED_FIELDS - rule.keys()
            if missing:
                raise ValueError(f"{path}: rule {rule.get('id', '?')} missing fields {missing}")
            rule["_source_file"] = str(path)
            rules.append(rule)

    seen_ids = set()
    for rule in rules:
        if rule["id"] in seen_ids:
            raise ValueError(f"duplicate rule id: {rule['id']}")
        seen_ids.add(rule["id"])

    return rules
