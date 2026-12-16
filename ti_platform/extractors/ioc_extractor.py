"""Turn a list of events into a de-duplicated list of indicators."""
from __future__ import annotations

import logging
from typing import Dict, Iterable, List, Optional, Tuple

from ..models import Event, Indicator
from .validators import find_domains, find_hashes, find_ipv4, ipv4_scope

log = logging.getLogger(__name__)

ALL_TYPES = ("ipv4", "domain", "md5", "sha1", "sha256")


class _Inventory:
    """Collects indicators, keyed by (type, value), merging duplicates."""

    def __init__(self) -> None:
        self._items: Dict[Tuple[str, str], Indicator] = {}

    def add(self, ioc_type: str, value: str, event: Event, where: str,
            scope: Optional[str] = None) -> None:
        key = (ioc_type, value)
        item = self._items.get(key)
        if item is None:
            item = Indicator(ioc_type=ioc_type, value=value, scope=scope)
            self._items[key] = item
        item.occurrences += 1
        if where not in item.found_in:
            item.found_in.append(where)
        ref = event.reference()
        if ref not in item.references:  # one reference per event
            item.references.append(ref)
        if event.event_time:
            if item.first_seen is None or event.event_time < item.first_seen:
                item.first_seen = event.event_time
            if item.last_seen is None or event.event_time > item.last_seen:
                item.last_seen = event.event_time

    def sorted(self) -> List[Indicator]:
        order = {t: i for i, t in enumerate(ALL_TYPES)}
        return sorted(self._items.values(),
                      key=lambda i: (order[i.ioc_type], i.value))


def extract_iocs(events: Iterable[Event],
                 types: Iterable[str] = ALL_TYPES) -> List[Indicator]:
    """Extract IOCs from payloads and from the structured IP fields."""
    wanted = set(types)
    inventory = _Inventory()
    count = 0
    for event in events:
        count += 1
        if "ipv4" in wanted:
            for field_name in ("source_ip", "destination_ip"):
                value = getattr(event, field_name)
                scope = ipv4_scope(value) if value else None
                if scope:
                    inventory.add("ipv4", value, event, field_name, scope)
            for ip, scope in find_ipv4(event.payload):
                inventory.add("ipv4", ip, event, "payload", scope)
        if "domain" in wanted:
            for domain in find_domains(event.payload):
                inventory.add("domain", domain, event, "payload")
        for hash_type, value in find_hashes(event.payload):
            if hash_type in wanted:
                inventory.add(hash_type, value, event, "payload")
    result = inventory.sorted()
    log.info("%d events scanned, %d unique indicators", count, len(result))
    return result
