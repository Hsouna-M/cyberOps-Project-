"""A tiny local JSON cache for CTI lookups, so repeated runs (and the
free VirusTotal rate limit) don't re-query the same indicator, and so the
tool works fully offline once indicators have been seen once."""

from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any

DEFAULT_TTL_SECONDS = 24 * 3600


class Cache:
    def __init__(self, path: str | Path):
        self.path = Path(path)
        self._data: dict[str, Any] = {}
        if self.path.exists():
            try:
                self._data = json.loads(self.path.read_text())
            except json.JSONDecodeError:
                self._data = {}

    def get(self, key: str, ttl: int = DEFAULT_TTL_SECONDS) -> dict[str, Any] | None:
        entry = self._data.get(key)
        if entry is None:
            return None
        if ttl is not None and (time.time() - entry["_cached_at"]) > ttl:
            return None
        return entry["value"]

    def set(self, key: str, value: dict[str, Any]) -> None:
        self._data[key] = {"_cached_at": time.time(), "value": value}

    def save(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path.write_text(json.dumps(self._data, indent=2, sort_keys=True))
