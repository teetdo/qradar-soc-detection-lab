"""Run every provider over an IOC inventory and build enriched_iocs.json."""
from __future__ import annotations

import json
import logging
import os
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional

from .. import __version__
from .base import (NOT_APPLICABLE, OK, NOT_FOUND, UNKNOWN, EnrichmentResult,
                   Provider, ResultCache, utc_now)

log = logging.getLogger(__name__)


def load_dotenv(path: Path = Path(".env")) -> None:
    """Read KEY=VALUE lines from .env into os.environ (existing vars win).

    A tiny replacement for the python-dotenv package. The .env file is in
    .gitignore so keys never reach GitHub.
    """
    if not path.is_file():
        return
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        os.environ.setdefault(key.strip(), value.strip().strip('"').strip("'"))


def overall_status(results: Iterable[EnrichmentResult]) -> str:
    """Summarise provider answers without inventing a verdict."""
    statuses = [r.status for r in results]
    if OK in statuses:
        return "ENRICHED"
    if NOT_FOUND in statuses:
        return "NO_PROVIDER_RECORD"
    if statuses and all(s == NOT_APPLICABLE for s in statuses):
        return "NOT_APPLICABLE"
    return UNKNOWN


def enrich_indicators(indicators: List[Dict[str, Any]], providers: List[Provider],
                      cache: Optional[ResultCache] = None,
                      max_requests: Optional[int] = None) -> List[Dict[str, Any]]:
    """Return a copy of each indicator with an ``enrichment`` section."""
    sent = 0
    enriched = []
    for ind in indicators:
        results: List[EnrichmentResult] = []
        for provider in providers:
            ioc_type, value, scope = ind["ioc_type"], ind["value"], ind.get("scope")
            result = cache.get(provider.name, ioc_type, value) if cache else None
            if result is None:
                needs_call = provider.applicability(ioc_type, scope) is None
                if needs_call and max_requests is not None and sent >= max_requests:
                    result = EnrichmentResult(provider.name, ioc_type, value, UNKNOWN,
                                              reason="skipped: --max-requests reached")
                else:
                    result = provider.lookup(ioc_type, value, scope)
                    if result.queried_at is not None:  # a real HTTP call was made
                        sent += 1
                    if cache:
                        cache.put(result)
            results.append(result)
        item = dict(ind)
        item["enrichment"] = {
            "overall_status": overall_status(results),
            "providers": {r.provider: r.to_dict() for r in results},
        }
        enriched.append(item)
    log.info("%d indicators enriched, %d API requests attempted", len(enriched), sent)
    return enriched


def build_document(enriched: List[Dict[str, Any]], source: str,
                   providers: List[Provider]) -> Dict[str, Any]:
    summary: Dict[str, int] = {}
    for item in enriched:
        key = item["enrichment"]["overall_status"]
        summary[key] = summary.get(key, 0) + 1
    return {
        "generated_at": utc_now(),
        "tool": f"ti_platform {__version__} (stage 2 - enrichment)",
        "source": source,
        "providers": [
            {"name": p.name, "api_key_configured": bool(p.api_key)} for p in providers
        ],
        "summary": summary,
        "note": ("NOT_APPLICABLE/UNKNOWN/NO_PROVIDER_RECORD are not 'harmless'. "
                 "Risk for these indicators must be treated as unknown."),
        "indicators": enriched,
    }


def write_json(document: Dict[str, Any], path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(document, indent=2, ensure_ascii=False) + "\n",
                    encoding="utf-8")
