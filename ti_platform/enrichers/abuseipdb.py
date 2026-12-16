"""AbuseIPDB API v2 (https://docs.abuseipdb.com/).

Endpoint: GET /api/v2/check?ipAddress=...&maxAgeInDays=...
Headers: ``Key`` and ``Accept: application/json``. Standard (free) plan:
1,000 checks per day; HTTP 429 when exceeded.
"""
from __future__ import annotations

import json
from typing import Dict, Tuple
from urllib.parse import urlencode

from .base import OK, UNKNOWN, EnrichmentResult, HttpResponse, Provider

CHECK_URL = "https://api.abuseipdb.com/api/v2/check"


class AbuseIPDB(Provider):
    name = "abuseipdb"
    env_key = "ABUSEIPDB_API_KEY"
    supported_types = ("ipv4",)
    max_age_days = 90

    def build_request(self, ioc_type: str, value: str) -> Tuple[str, Dict[str, str]]:
        query = urlencode({"ipAddress": value, "maxAgeInDays": self.max_age_days})
        return f"{CHECK_URL}?{query}", {"Key": self.api_key, "Accept": "application/json"}

    def parse(self, ioc_type: str, value: str, response: HttpResponse) -> EnrichmentResult:
        body = json.loads(response.body) if response.body else {}
        if response.status != 200:
            errors = body.get("errors", []) if isinstance(body, dict) else []
            detail = "; ".join(str(e.get("detail", "")) for e in errors)
            return self._result(ioc_type, value, UNKNOWN,
                                reason=f"HTTP {response.status}: {detail}".strip(": "))
        data = body["data"]
        fields = {
            "abuse_confidence_score": data.get("abuseConfidenceScore"),
            "total_reports": data.get("totalReports"),
            "country": data.get("countryCode"),
            "isp": data.get("isp"),
            "last_reported_at": data.get("lastReportedAt"),
            "is_whitelisted": data.get("isWhitelisted"),
            "max_age_days": self.max_age_days,
        }
        # AbuseIPDB answers 200 even for never-reported IPs: totalReports = 0.
        # That is still data (OK), but it is "no reports", not "harmless".
        return self._result(ioc_type, value, OK, fields=fields)
