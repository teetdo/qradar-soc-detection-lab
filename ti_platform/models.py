"""Shared data structures used by every module.

A *collector* turns a QRadar export into a list of ``Event`` objects.
An *extractor* turns events into ``Indicator`` objects. Keeping one common
``Event`` shape means the extractor does not care whether the data came from
a CSV export, a JSON export or (later) the QRadar REST API.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, List, Optional


@dataclass
class Event:
    """One security event, normalised from a QRadar export."""

    source_file: str          # file name the event was read from
    record_number: int        # 1-based row (CSV) or list position (JSON)
    event_time: Optional[str]  # ISO-8601 UTC, or None if unknown
    log_source: Optional[str] = None
    event_name: Optional[str] = None
    source_ip: Optional[str] = None
    destination_ip: Optional[str] = None
    username: Optional[str] = None
    payload: str = ""

    def reference(self) -> Dict[str, object]:
        """A small pointer back to the original evidence record."""
        return {
            "source_file": self.source_file,
            "record_number": self.record_number,
            "event_time": self.event_time,
            "log_source": self.log_source,
            "event_name": self.event_name,
        }


@dataclass
class Indicator:
    """One de-duplicated Indicator of Compromise (IOC)."""

    ioc_type: str             # ipv4 | domain | md5 | sha1 | sha256
    value: str
    scope: Optional[str] = None  # for IPv4: public, private, loopback, ...
    first_seen: Optional[str] = None
    last_seen: Optional[str] = None
    occurrences: int = 0
    found_in: List[str] = field(default_factory=list)  # payload, source_ip, ...
    references: List[Dict[str, object]] = field(default_factory=list)
