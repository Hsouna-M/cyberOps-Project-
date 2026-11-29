"""VirusTotal IOC enrichment, with local cache and an offline mode.

The API key is read from an environment variable (never hardcoded, never
passed on the command line / stored in the playbook or rules).
"""

from __future__ import annotations

import os
import time
from typing import Any

import requests

from pyhunter.enrich.cache import Cache

VT_BASE = "https://www.virustotal.com/api/v3"
API_KEY_ENV = "VT_API_KEY"

# Free tier: 4 requests/minute. 16s keeps a safety margin.
MIN_SECONDS_BETWEEN_REQUESTS = 16.0


class VirusTotalClient:
    def __init__(self, cache: Cache, offline: bool = False, api_key: str | None = None):
        self.cache = cache
        self.offline = offline
        self.api_key = api_key or os.environ.get(API_KEY_ENV)
        self._last_request_ts = 0.0

        if not self.offline and not self.api_key:
            # No key available: fall back to offline mode rather than crash,
            # so the tool still produces a report (with "not enriched" notes).
            self.offline = True

    def _throttle(self) -> None:
        elapsed = time.time() - self._last_request_ts
        if elapsed < MIN_SECONDS_BETWEEN_REQUESTS:
            time.sleep(MIN_SECONDS_BETWEEN_REQUESTS - elapsed)

    def enrich_ip(self, ip: str) -> dict[str, Any]:
        return self._enrich("ip", ip, f"{VT_BASE}/ip_addresses/{ip}")

    def enrich_domain(self, domain: str) -> dict[str, Any]:
        return self._enrich("domain", domain, f"{VT_BASE}/domains/{domain}")

    def _enrich(self, kind: str, indicator: str, url: str) -> dict[str, Any]:
        key = f"{kind}:{indicator}"
        cached = self.cache.get(key)
        if cached is not None:
            return cached

        if self.offline:
            result = {
                "indicator": indicator,
                "kind": kind,
                "status": "not_enriched",
                "reason": "offline mode (no cache entry, no API key, or --offline set)",
            }
            return result  # not cached: a later online run should retry it

        self._throttle()
        try:
            resp = requests.get(
                url, headers={"x-apikey": self.api_key}, timeout=10
            )
            self._last_request_ts = time.time()
            resp.raise_for_status()
            stats = (
                resp.json()
                .get("data", {})
                .get("attributes", {})
                .get("last_analysis_stats", {})
            )
            result = {
                "indicator": indicator,
                "kind": kind,
                "status": "enriched",
                "malicious": stats.get("malicious", 0),
                "suspicious": stats.get("suspicious", 0),
                "harmless": stats.get("harmless", 0),
            }
        except requests.RequestException as exc:
            result = {
                "indicator": indicator,
                "kind": kind,
                "status": "error",
                "reason": str(exc),
            }

        if result["status"] == "enriched":
            self.cache.set(key, result)
        return result
