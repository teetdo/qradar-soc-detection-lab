"""Write the indicator inventory to extracted_iocs.json / extracted_iocs.csv."""
from __future__ import annotations

import csv
import hashlib
import json
from dataclasses import asdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Sequence

from .. import __version__
from ..models import Indicator


def sha256_of(path: Path) -> str:
    """SHA-256 of a file, read in chunks (the file is never modified)."""
    digest = hashlib.sha256()
    with Path(path).open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def build_document(indicators: List[Indicator], inputs: Sequence[Path],
                   event_count: int) -> Dict[str, object]:
    by_type: Dict[str, int] = {}
    for ind in indicators:
        by_type[ind.ioc_type] = by_type.get(ind.ioc_type, 0) + 1
    return {
        "generated_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "tool": f"ti_platform {__version__} (stage 1 - IOC extraction)",
        "inputs": [
            {"file": Path(p).name, "sha256": sha256_of(Path(p))} for p in inputs
        ],
        "events_scanned": event_count,
        "summary": by_type,
        "indicators": [asdict(ind) for ind in indicators],
    }


def write_json(document: Dict[str, object], path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(document, indent=2, ensure_ascii=False) + "\n",
                    encoding="utf-8")


CSV_FIELDS = ["ioc_type", "value", "scope", "first_seen", "last_seen",
              "occurrences", "found_in", "event_refs"]


def write_csv(indicators: List[Indicator], path: Path) -> None:
    """One row per indicator; event references as file#record;file#record."""
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=CSV_FIELDS)
        writer.writeheader()
        for ind in indicators:
            writer.writerow({
                "ioc_type": ind.ioc_type,
                "value": ind.value,
                "scope": ind.scope or "",
                "first_seen": ind.first_seen or "",
                "last_seen": ind.last_seen or "",
                "occurrences": ind.occurrences,
                "found_in": ";".join(ind.found_in),
                "event_refs": ";".join(
                    f"{r['source_file']}#{r['record_number']}" for r in ind.references
                ),
            })
