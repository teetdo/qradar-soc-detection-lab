#!/usr/bin/env python3
"""Inspect QRadar CSV exports in evidence/.

QRadar "Export to CSV" files in this repo have no header row. This tool
summarises their shape, decodes payload columns (base64 and hex), shows the
event timeline, and flags unredacted identifiers before anything is published.

Usage:
    python tools/inspect_csv.py evidence/R4_login_sequence.csv.csv
    python tools/inspect_csv.py evidence/*.csv --sensitive <REAL_HOSTNAME>,<OLD_PASSWORD>
    python tools/inspect_csv.py evidence/R1_offense.csv.csv --columns

Standard library only (Python 3.8+).
"""
from __future__ import annotations

import argparse
import base64
import binascii
import collections
import csv
import glob
import hashlib
import re
import sys
from pathlib import Path

B64_RE = re.compile(r"[A-Za-z0-9+/]{24,}={0,2}")
HEX_RE = re.compile(r"(?:[0-9a-fA-F]{2} ){7,}[0-9a-fA-F]{2}")
EPOCH_MS_RE = re.compile(r"1[6-9]\d{11}")
SSH_RE = re.compile(
    r"(?P<result>Failed|Accepted) password for (?:invalid user )?(?P<user>\S+)"
    r" from (?P<ip>\d{1,3}(?:\.\d{1,3}){3})"
)
DEFAULT_SENSITIVE: list[str] = []


def decode_cell(cell: str) -> str | None:
    """Return the decoded text of a base64 or hex-dump cell, else None."""
    value = cell.strip()
    if HEX_RE.fullmatch(value):
        try:
            return bytes.fromhex(value.replace(" ", "")).decode("utf-8", "replace")
        except ValueError:
            return None
    if B64_RE.fullmatch(value) and len(value) % 4 == 0:
        try:
            text = base64.b64decode(value, validate=True).decode("utf-8")
        except (binascii.Error, UnicodeDecodeError):
            return None
        return text if text.isprintable() or "\n" in text else None
    return None


def load_rows(path: Path) -> list[list[str]]:
    with path.open(encoding="utf-8-sig", errors="replace", newline="") as fh:
        return [row for row in csv.reader(fh) if row]


def describe_columns(rows: list[list[str]], limit: int) -> None:
    width = max(len(r) for r in rows)
    print(f"\n  {'col':>3}  {'distinct':>8}  sample")
    for i in range(width):
        values = [r[i] for r in rows if i < len(r)]
        distinct = collections.Counter(values)
        if len(distinct) == 1 and not limit:
            continue
        sample = distinct.most_common(1)[0][0].replace("\n", " ")
        note = " [decodable]" if decode_cell(sample) else ""
        print(f"  {i:>3}  {len(distinct):>8}  {sample[:70]!r}{note}")


def summarise_aggregate(rows: list[list[str]]) -> None:
    """3-column AQL exports: (ip, minute bucket, count)."""
    print("  Layout    : AQL aggregate (IP, time bucket, count)")
    data = []
    for ip, bucket, count in (r[:3] for r in rows):
        try:
            data.append((bucket, ip, float(count)))
        except ValueError:
            print(f"  ! skipped non-numeric row: {ip}, {bucket}, {count}")
    data.sort()
    total = sum(c for _, _, c in data)
    print(f"  Buckets   : {len(data)}  |  total events: {total:.0f}")
    if data:
        print(f"  Time span : {data[0][0]}  ->  {data[-1][0]}")
        peak = max(data, key=lambda d: d[2])
        print(f"  Peak      : {peak[2]:.0f} events at {peak[0]} ({peak[1]})")
    print("  Timeline:")
    top = max((c for *_, c in data), default=1)
    for bucket, ip, count in data:
        bar = "#" * max(1, round(count / top * 40))
        print(f"    {bucket}  {ip:<15} {count:>5.0f} {bar}")


def summarise_events(rows: list[list[str]]) -> None:
    """Full event exports (many columns, payload in base64 + hex)."""
    print("  Layout    : full event export (payload columns present)")
    payloads = []
    for row in rows:
        decoded = [d for d in (decode_cell(c) for c in row) if d]
        raw = next((c for c in row if SSH_RE.search(c) or "|" in c), "")
        payloads.append((decoded[0] if decoded else raw).strip())

    epochs = sorted(
        int(c) for r in rows for c in r if EPOCH_MS_RE.fullmatch(c.strip())
    )
    if epochs:
        from datetime import datetime, timezone

        fmt = lambda ms: datetime.fromtimestamp(ms / 1000, timezone.utc).strftime(
            "%Y-%m-%d %H:%M:%S UTC"
        )
        print(f"  Time span : {fmt(epochs[0])}  ->  {fmt(epochs[-1])}")

    ssh = collections.Counter()
    users = collections.Counter()
    sources = collections.Counter()
    for text in payloads:
        m = SSH_RE.search(text)
        if m:
            ssh[m["result"]] += 1
            users[m["user"]] += 1
            sources[m["ip"]] += 1
    if ssh:
        print(f"  SSH auth  : {dict(ssh)}")
        print(f"  Users     : {dict(users)}")
        print(f"  Sources   : {dict(sources)}")
    other = len(payloads) - sum(ssh.values())
    if other:
        print(f"  Non-SSH   : {other} events (e.g. QRadar audit / firewall)")
    print("  First payloads:")
    for text in payloads[:5]:
        print(f"    {text[:110]}")


def scan_sensitive(rows: list[list[str]], tokens: list[str]) -> int:
    hits = collections.Counter()
    for row in rows:
        for cell in row:
            for text in (cell, decode_cell(cell) or ""):
                low = text.lower()
                for tok in tokens:
                    if tok.lower() in low:
                        hits[tok] += 1
    if not tokens:
        return 0
    if hits:
        print(f"  !! SENSITIVE: {dict(hits)}  (checked raw + decoded base64/hex)")
    else:
        print(f"  Sensitive : none of {tokens} found (raw + decoded)")
    return sum(hits.values())


def inspect(path: Path, tokens: list[str], show_columns: bool) -> int:
    rows = load_rows(path)
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    print(f"\n=== {path}")
    if not rows:
        print("  (empty file)")
        return 0
    widths = collections.Counter(len(r) for r in rows)
    print(f"  Rows      : {len(rows)}  |  columns: {dict(widths)}")
    print(f"  SHA-256   : {digest}")
    if path.name.endswith(".csv.csv"):
        print("  Note      : double '.csv.csv' extension (QRadar export default)")
    if len(widths) > 1:
        print("  ! inconsistent column count — possible broken quoting")

    if max(widths) == 3:
        summarise_aggregate(rows)
    else:
        summarise_events(rows)
    if show_columns:
        describe_columns(rows, limit=1)
    return scan_sensitive(rows, tokens)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("files", nargs="+", help="CSV files (globs allowed)")
    ap.add_argument(
        "--sensitive",
        default="",
        help="extra comma-separated tokens to flag, e.g. a real hostname",
    )
    ap.add_argument("--columns", action="store_true", help="per-column summary")
    args = ap.parse_args(argv)
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(errors="replace")

    tokens = DEFAULT_SENSITIVE + [t for t in args.sensitive.split(",") if t]
    paths = [Path(p) for pat in args.files for p in (glob.glob(pat) or [pat])]
    missing = [p for p in paths if not p.is_file()]
    for p in missing:
        print(f"error: file not found: {p}", file=sys.stderr)
    total_hits = sum(inspect(p, tokens, args.columns) for p in paths if p.is_file())
    if missing:
        return 2
    return 1 if total_hits else 0


if __name__ == "__main__":
    sys.exit(main())
