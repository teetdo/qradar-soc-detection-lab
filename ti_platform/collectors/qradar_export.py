"""Read QRadar "Export to CSV" files and Ariel/REST JSON exports.

CSV layout
----------
QRadar CE 7.3.3 "Actions -> Export to CSV" in this lab writes **no header
row**: 76 columns per event. The column meaning below was *inferred* by
comparing values with the decoded payloads in ``evidence/`` (see
``docs/ti-platform/stage-1-ioc-extraction.md``). Only the columns we rely on
are listed; the rest are ignored.

JSON layout
-----------
Either a list of event objects, or ``{"events": [...]}`` (the shape returned
by the QRadar Ariel search ``/api/ariel/searches/{id}/results`` endpoint).
Keys are whatever the AQL ``SELECT ... AS alias`` produced; several common
aliases are accepted.
"""
from __future__ import annotations

import base64
import binascii
import csv
import json
import logging
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional

from ..models import Event

log = logging.getLogger(__name__)

MAX_FILE_BYTES = 50 * 1024 * 1024  # refuse very large inputs (50 MB)

# Inferred column positions in the headerless 76-column CSV export.
CSV_COLUMNS = {
    "payload_base64": 9,
    "payload_utf8": 19,
    "event_name": 20,
    "device_time_ms": 30,    # matches the syslog timestamp inside the payload
    "start_time_ms": 39,
    "offense": 40,
    "log_source": 42,
    "source_ip": 47,
    "destination_ip": 66,
}
FULL_EXPORT_WIDTH = 76

# Accepted key names for JSON exports (first match wins).
JSON_KEYS = {
    "payload": ("payload", "utf8_payload", "UTF8(payload)", "Payload"),
    "event_time": ("devicetime", "starttime", "deviceTime", "startTime", "Start Time"),
    "log_source": ("logsource", "logsourcename", "LOGSOURCENAME(logsourceid)", "Log Source"),
    "event_name": ("eventname", "QIDNAME(qid)", "Event Name"),
    "source_ip": ("sourceip", "sourceIP", "Source IP"),
    "destination_ip": ("destinationip", "destinationIP", "Destination IP"),
    "username": ("username", "userName", "Username"),
}


class InputFileError(ValueError):
    """Raised when an input file is missing, too large or malformed."""


# ---------------------------------------------------------------- helpers
def epoch_ms_to_iso(value: Any) -> Optional[str]:
    """Convert QRadar epoch milliseconds (e.g. 1793172795000) to ISO UTC."""
    try:
        millis = int(str(value).strip())
    except (TypeError, ValueError):
        return None
    if millis <= 0:
        return None
    return (
        datetime.fromtimestamp(millis / 1000, tz=timezone.utc)
        .isoformat(timespec="milliseconds")
        .replace("+00:00", "Z")
    )


def _clean(value: Any) -> Optional[str]:
    """Turn QRadar placeholders ("N/A", "null", "") into None."""
    if value is None:
        return None
    text = str(value).strip()
    return None if text in ("", "N/A", "null", "None") else text


def _decode_base64(value: str) -> Optional[str]:
    try:
        return base64.b64decode(value.strip(), validate=True).decode("utf-8")
    except (binascii.Error, UnicodeDecodeError, ValueError):
        return None


def _check_file(path: Path) -> None:
    if not path.is_file():
        raise InputFileError(f"File not found: {path}")
    size = path.stat().st_size
    if size == 0:
        raise InputFileError(f"File is empty: {path}")
    if size > MAX_FILE_BYTES:
        raise InputFileError(f"File larger than {MAX_FILE_BYTES} bytes: {path}")


# ---------------------------------------------------------------- CSV
def _csv_row_to_event(row: List[str], path: Path, number: int) -> Event:
    col = CSV_COLUMNS
    payload = _clean(row[col["payload_utf8"]]) or ""
    if not payload:  # fall back to the base64 copy of the payload
        payload = _decode_base64(row[col["payload_base64"]]) or ""
    return Event(
        source_file=path.name,
        record_number=number,
        event_time=epoch_ms_to_iso(row[col["device_time_ms"]])
        or epoch_ms_to_iso(row[col["start_time_ms"]]),
        log_source=_clean(row[col["log_source"]]),
        event_name=_clean(row[col["event_name"]]),
        source_ip=_clean(row[col["source_ip"]]),
        destination_ip=_clean(row[col["destination_ip"]]),
        payload=payload,
    )


def read_qradar_csv(path: Path) -> List[Event]:
    """Read a headerless 76-column QRadar event export."""
    _check_file(path)
    events: List[Event] = []
    skipped = 0
    with path.open(encoding="utf-8-sig", errors="replace", newline="") as fh:
        for number, row in enumerate(csv.reader(fh), start=1):
            if not row:
                continue
            if len(row) != FULL_EXPORT_WIDTH:
                # e.g. 3-column AQL aggregate exports (R2/R3): no payloads.
                skipped += 1
                continue
            events.append(_csv_row_to_event(row, path, number))
    if skipped:
        log.warning("%s: %d row(s) without %d columns skipped",
                    path.name, skipped, FULL_EXPORT_WIDTH)
    if not events:
        raise InputFileError(
            f"{path.name}: no full event rows found. Is this an AQL aggregate "
            "export (IP, minute, count)? Those have no payload to extract from."
        )
    log.info("%s: %d events loaded", path.name, len(events))
    return events


# ---------------------------------------------------------------- JSON
def _pick(record: Dict[str, Any], names: Iterable[str]) -> Any:
    for name in names:
        if name in record:
            return record[name]
    return None


def read_qradar_json(path: Path) -> List[Event]:
    """Read a JSON list of events or an Ariel ``{"events": [...]}`` result."""
    _check_file(path)
    try:
        data = json.loads(path.read_text(encoding="utf-8-sig"))
    except json.JSONDecodeError as exc:
        raise InputFileError(f"{path.name}: invalid JSON ({exc})") from exc
    if isinstance(data, dict):
        data = data.get("events")
    if not isinstance(data, list):
        raise InputFileError(f"{path.name}: expected a list or {{'events': [...]}}")

    events: List[Event] = []
    for number, record in enumerate(data, start=1):
        if not isinstance(record, dict):
            log.warning("%s record %d is not an object - skipped", path.name, number)
            continue
        raw_time = _pick(record, JSON_KEYS["event_time"])
        events.append(
            Event(
                source_file=path.name,
                record_number=number,
                event_time=epoch_ms_to_iso(raw_time) or _clean(raw_time),
                log_source=_clean(_pick(record, JSON_KEYS["log_source"])),
                event_name=_clean(_pick(record, JSON_KEYS["event_name"])),
                source_ip=_clean(_pick(record, JSON_KEYS["source_ip"])),
                destination_ip=_clean(_pick(record, JSON_KEYS["destination_ip"])),
                username=_clean(_pick(record, JSON_KEYS["username"])),
                payload=str(_pick(record, JSON_KEYS["payload"]) or ""),
            )
        )
    log.info("%s: %d events loaded", path.name, len(events))
    return events


# ---------------------------------------------------------------- entry point
def load_events(path: Path) -> List[Event]:
    """Pick the right reader from the file extension (.csv or .json)."""
    path = Path(path)
    suffix = path.suffix.lower()
    if suffix == ".csv":
        return read_qradar_csv(path)
    if suffix == ".json":
        return read_qradar_json(path)
    raise InputFileError(f"Unsupported file type '{suffix}' (use .csv or .json)")
