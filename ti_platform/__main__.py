"""Command line entry point.

    python -m ti_platform extract evidence/R4_login_sequence.csv.csv
    python -m ti_platform enrich output/extracted_iocs.json
    python -m ti_platform enrich --ioc 8.8.8.8 --ioc example.com
"""
from __future__ import annotations

import argparse
import json
import logging
import sys
from pathlib import Path
from typing import Dict, List, Optional

from .collectors.qradar_export import InputFileError, load_events
from .extractors import export as extract_export
from .extractors.ioc_extractor import ALL_TYPES, extract_iocs
from .extractors.validators import HASH_TYPES, ipv4_scope, is_valid_domain

PROVIDER_NAMES = ("virustotal", "abuseipdb")


# ---------------------------------------------------------------- extract
def cmd_extract(args: argparse.Namespace, parser: argparse.ArgumentParser) -> int:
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
    document = extract_export.build_document(indicators, used, len(events))
    extract_export.write_json(document, args.out / "extracted_iocs.json")
    extract_export.write_csv(indicators, args.out / "extracted_iocs.csv")

    print(f"{len(events)} events from {len(used)} file(s) -> "
          f"{len(indicators)} unique IOCs {document['summary']}")
    for ind in indicators:
        scope = f" ({ind.scope})" if ind.scope else ""
        print(f"  {ind.ioc_type:<7} {ind.value}{scope}  x{ind.occurrences}  "
              f"{ind.first_seen} -> {ind.last_seen}")
    print(f"Written: {args.out / 'extracted_iocs.json'}, {args.out / 'extracted_iocs.csv'}")
    return 0


# ---------------------------------------------------------------- enrich
def classify_ioc(value: str) -> Optional[Dict[str, object]]:
    """Turn a value typed on the command line into an indicator dict."""
    value = value.strip()
    scope = ipv4_scope(value)
    if scope:
        return {"ioc_type": "ipv4", "value": value, "scope": scope}
    lowered = value.lower()
    if len(lowered) in HASH_TYPES and all(c in "0123456789abcdef" for c in lowered):
        return {"ioc_type": HASH_TYPES[len(lowered)], "value": lowered, "scope": None}
    if is_valid_domain(lowered):
        return {"ioc_type": "domain", "value": lowered, "scope": None}
    return None


def cmd_enrich(args: argparse.Namespace, parser: argparse.ArgumentParser) -> int:
    # Imported here so "extract" works even if this module has a problem.
    from .enrichers.abuseipdb import AbuseIPDB
    from .enrichers.base import RateLimiter, ResultCache
    from .enrichers.enrich import build_document, enrich_indicators, load_dotenv, write_json
    from .enrichers.virustotal import VirusTotal

    load_dotenv()
    if args.ioc:
        indicators = []
        for raw in args.ioc:
            ind = classify_ioc(raw)
            if ind is None:
                parser.error(f"not a valid IPv4, domain or MD5/SHA1/SHA256: {raw!r}")
            indicators.append(ind)
        source = "command line"
    elif args.input:
        try:
            data = json.loads(args.input.read_text(encoding="utf-8"))
            indicators = data["indicators"]
        except (OSError, ValueError, KeyError, TypeError) as exc:
            print(f"Cannot read {args.input}: {exc}", file=sys.stderr)
            return 1
        source = args.input.name
    else:
        parser.error("give an extracted_iocs.json file or at least one --ioc")

    wanted = [p.strip() for p in args.providers.split(",") if p.strip()]
    bad = set(wanted) - set(PROVIDER_NAMES)
    if bad:
        parser.error(f"unknown provider(s): {', '.join(sorted(bad))}")
    providers = []
    if "virustotal" in wanted:
        providers.append(VirusTotal(rate_limiter=RateLimiter(args.vt_interval)))
    if "abuseipdb" in wanted:
        providers.append(AbuseIPDB(rate_limiter=RateLimiter(1.0)))
    for p in providers:
        if not p.api_key:
            print(f"warning: {p.env_key} is not set - {p.name} results will be UNKNOWN",
                  file=sys.stderr)

    cache = None if args.no_cache else ResultCache(args.cache)
    try:
        enriched = enrich_indicators(indicators, providers, cache, args.max_requests)
    finally:
        if cache:
            cache.close()
    document = build_document(enriched, source, providers)
    out_file = args.out / "enriched_iocs.json"
    write_json(document, out_file)

    print(f"{len(enriched)} indicators -> {document['summary']}")
    for item in enriched:
        print(f"  {item['ioc_type']:<7} {item['value']:<40} "
              f"{item['enrichment']['overall_status']}")
        for name, res in item["enrichment"]["providers"].items():
            detail = res["reason"] or ", ".join(
                f"{k}={v}" for k, v in res["fields"].items() if v is not None)
            cached = " (cache)" if res["cached"] else ""
            print(f"      {name:<11} {res['status']:<15} {detail}{cached}")
    print(f"Written: {out_file}")
    return 0


# ---------------------------------------------------------------- main
def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(prog="ti_platform", description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="command", required=True)

    ex = sub.add_parser("extract", help="extract IOCs from QRadar CSV/JSON exports")
    ex.add_argument("inputs", nargs="+", type=Path, help=".csv or .json export files")
    ex.add_argument("--out", type=Path, default=Path("output"), help="output folder")
    ex.add_argument("-v", "--verbose", action="store_true")
    ex.add_argument("--types", default=",".join(ALL_TYPES),
                    help=f"comma list from: {', '.join(ALL_TYPES)}")

    en = sub.add_parser("enrich", help="query VirusTotal / AbuseIPDB for IOCs")
    en.add_argument("input", nargs="?", type=Path, help="extracted_iocs.json")
    en.add_argument("--ioc", action="append", help="single IOC to look up (repeatable)")
    en.add_argument("--out", type=Path, default=Path("output"), help="output folder")
    en.add_argument("-v", "--verbose", action="store_true")
    en.add_argument("--providers", default=",".join(PROVIDER_NAMES))
    en.add_argument("--cache", type=Path, default=Path("output/enrichment_cache.sqlite"))
    en.add_argument("--no-cache", action="store_true")
    en.add_argument("--max-requests", type=int, default=None,
                    help="stop calling APIs after N live requests (protects quota)")
    en.add_argument("--vt-interval", type=float, default=15.0,
                    help="seconds between VirusTotal calls (public API: 15)")

    args = parser.parse_args(argv)
    logging.basicConfig(level=logging.INFO if args.verbose else logging.WARNING,
                        format="%(levelname)s %(name)s: %(message)s")
    if args.command == "extract":
        return cmd_extract(args, parser)
    return cmd_enrich(args, parser)


if __name__ == "__main__":
    sys.exit(main())
