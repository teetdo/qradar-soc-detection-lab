"""Command line entry point.

    python -m ti_platform extract evidence/R4_login_sequence.csv.csv
    python -m ti_platform extract evidence/*.csv.csv --out output/ --types ipv4
"""
from __future__ import annotations

import argparse
import logging
import sys
from pathlib import Path
from typing import List, Optional

from .collectors.qradar_export import InputFileError, load_events
from .extractors.export import build_document, write_csv, write_json
from .extractors.ioc_extractor import ALL_TYPES, extract_iocs


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(prog="ti_platform", description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="command", required=True)
    ex = sub.add_parser("extract", help="extract IOCs from QRadar CSV/JSON exports")
    ex.add_argument("inputs", nargs="+", type=Path, help=".csv or .json export files")
    ex.add_argument("--out", type=Path, default=Path("output"), help="output folder")
    ex.add_argument("--types", default=",".join(ALL_TYPES),
                    help=f"comma list from: {', '.join(ALL_TYPES)}")
    ex.add_argument("-v", "--verbose", action="store_true")
    args = parser.parse_args(argv)

    logging.basicConfig(level=logging.INFO if args.verbose else logging.WARNING,
                        format="%(levelname)s %(name)s: %(message)s")

    types = [t.strip() for t in args.types.split(",") if t.strip()]
    unknown = set(types) - set(ALL_TYPES)
    if unknown:
        parser.error(f"unknown IOC type(s): {', '.join(sorted(unknown))}")

    events, used = [], []
    for path in args.inputs:
        try:
            events.extend(load_events(path))
            used.append(path)
        except InputFileError as exc:
            print(f"skipped: {exc}", file=sys.stderr)
    if not events:
        print("No events loaded - nothing to do.", file=sys.stderr)
        return 1

    indicators = extract_iocs(events, types)
    document = build_document(indicators, used, len(events))
    write_json(document, args.out / "extracted_iocs.json")
    write_csv(indicators, args.out / "extracted_iocs.csv")

    print(f"{len(events)} events from {len(used)} file(s) -> "
          f"{len(indicators)} unique IOCs {document['summary']}")
    for ind in indicators:
        scope = f" ({ind.scope})" if ind.scope else ""
        print(f"  {ind.ioc_type:<7} {ind.value}{scope}  x{ind.occurrences}  "
              f"{ind.first_seen} -> {ind.last_seen}")
    print(f"Written: {args.out / 'extracted_iocs.json'}, {args.out / 'extracted_iocs.csv'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
