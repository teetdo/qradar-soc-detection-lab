"""VirusTotal API v3 (https://docs.virustotal.com/reference/overview).

Endpoints used:
    GET /api/v3/ip_addresses/{ip}
    GET /api/v3/domains/{domain}
    GET /api/v3/files/{md5|sha1|sha256}
Header: ``x-apikey``. Public API: 4 requests/minute, 500/day, not for
commercial use.
"""
from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Any, Dict, Tuple
from urllib.parse import quote

from .base import NOT_FOUND, OK, UNKNOWN, EnrichmentResult, HttpResponse, Provider

BASE_URL = "https://www.virustotal.com/api/v3"
PATHS = {"ipv4": "ip_addresses", "domain": "domains",
         "md5": "files", "sha1": "files", "sha256": "files"}
PUBLIC_API_INTERVAL = 15.0  # seconds -> 4 requests per minute


def _epoch_to_iso(value: Any) -> Any:
    if isinstance(value, int) and value > 0:
        return datetime.fromtimestamp(value, tz=timezone.utc).isoformat().replace("+00:00", "Z")
    return None


class VirusTotal(Provider):
    name = "virustotal"
    env_key = "VT_API_KEY"
    supported_types = tuple(PATHS)

    def build_request(self, ioc_type: str, value: str) -> Tuple[str, Dict[str, str]]:
        url = f"{BASE_URL}/{PATHS[ioc_type]}/{quote(value, safe='')}"
        return url, {"x-apikey": self.api_key, "Accept": "application/json"}

    def parse(self, ioc_type: str, value: str, response: HttpResponse) -> EnrichmentResult:
        if response.status == 404:
            return self._result(ioc_type, value, NOT_FOUND,
                                reason="VirusTotal has no record of this indicator")
        body = json.loads(response.body) if response.body else {}
        if response.status != 200:
            err = body.get("error", {}) if isinstance(body, dict) else {}
            return self._result(ioc_type, value, UNKNOWN,
                                reason=f"HTTP {response.status}: {err.get('code', '')} "
                                       f"{err.get('message', '')}".strip())
        attrs = body["data"]["attributes"]
        stats = attrs.get("last_analysis_stats") or {}
        fields = {
            "reputation": attrs.get("reputation"),
            "malicious": stats.get("malicious"),
            "suspicious": stats.get("suspicious"),
            "harmless": stats.get("harmless"),
            "undetected": stats.get("undetected"),
            "last_analysis_date": _epoch_to_iso(attrs.get("last_analysis_date")),
        }
        if ioc_type == "ipv4":
            fields.update(country=attrs.get("country"), as_owner=attrs.get("as_owner"))
        return self._result(ioc_type, value, OK, fields=fields)
