"""End-to-end tests on the real lab evidence exports.

Acceptance criterion (Stage 1): all expected indicators in the test dataset
are extracted correctly. The expected sets below were written by reading the
decoded payloads with tools/inspect_csv.py, not by running this extractor.
"""
import csv
import hashlib
import json
import tempfile
import unittest
from pathlib import Path

from ti_platform.collectors.qradar_export import (
    InputFileError, epoch_ms_to_iso, load_events,
)
from ti_platform.extractors.export import build_document, write_csv, write_json
from ti_platform.extractors.ioc_extractor import extract_iocs

ROOT = Path(__file__).resolve().parent.parent
EVIDENCE = ROOT / "evidence"
FIXTURES = Path(__file__).resolve().parent / "fixtures"


def by_value(indicators):
    return {i.value: i for i in indicators}


class CollectorTests(unittest.TestCase):
    def test_r4_csv_loads_all_87_events(self):
        events = load_events(EVIDENCE / "R4_login_sequence.csv.csv")
        self.assertEqual(len(events), 87)
        first = events[0]
        self.assertIn("Failed password for labuser from 192.168.20.10", first.payload)
        self.assertEqual(first.event_time, "2026-10-28T07:33:15.000Z")
        self.assertEqual(first.source_ip, "192.168.10.20")  # DSM catch-all limit
        self.assertEqual(first.log_source, "SIM Generic Log DSM-7 :: qradar")

    def test_aggregate_export_is_rejected_with_clear_error(self):
        with self.assertRaises(InputFileError):
            load_events(EVIDENCE / "R2_portscan.csv.csv")

    def test_json_export(self):
        events = load_events(FIXTURES / "qradar_events_sample.json")
        self.assertEqual(len(events), 3)
        self.assertIn("Accepted password", events[0].payload)
        self.assertEqual(events[0].event_time, epoch_ms_to_iso(1793172877000))

    def test_bad_inputs(self):
        with tempfile.TemporaryDirectory() as tmp:
            bad = Path(tmp) / "bad.json"
            bad.write_text("{not json", encoding="utf-8")
            with self.assertRaises(InputFileError):
                load_events(bad)
            with self.assertRaises(InputFileError):
                load_events(Path(tmp) / "missing.csv")
            txt = Path(tmp) / "x.txt"
            txt.write_text("1.2.3.4", encoding="utf-8")
            with self.assertRaises(InputFileError):
                load_events(txt)


class ExtractionTests(unittest.TestCase):
    def test_r4_expected_indicators(self):
        iocs = by_value(extract_iocs(load_events(EVIDENCE / "R4_login_sequence.csv.csv")))
        self.assertEqual(set(iocs), {"192.168.20.10", "192.168.10.20"})
        attacker = iocs["192.168.20.10"]
        # Real attacker IP is only in the payload: QRadar's Source IP field
        # shows the victim because of the catch-all DSM.
        self.assertEqual(attacker.found_in, ["payload"])
        self.assertEqual(attacker.occurrences, 87)
        self.assertEqual(attacker.first_seen, "2026-10-28T07:33:15.000Z")
        self.assertEqual(attacker.last_seen, "2026-11-01T19:08:24.000Z")
        self.assertEqual(attacker.scope, "private")

    def test_r1_expected_indicators_and_no_false_domains(self):
        iocs = extract_iocs(load_events(EVIDENCE / "R1_offense.csv.csv"))
        self.assertEqual(
            {(i.ioc_type, i.value) for i in iocs},
            {("ipv4", v) for v in ("127.0.0.1", "192.168.10.2", "192.168.10.20",
                                   "192.168.10.103", "192.168.10.254",
                                   "192.168.20.10")},
        )

    def test_duplicates_are_merged_with_references(self):
        events = load_events(FIXTURES / "qradar_events_sample.json")
        iocs = by_value(extract_iocs(events))
        attacker = iocs["192.168.20.10"]
        self.assertEqual(attacker.occurrences, 3)
        self.assertEqual([r["record_number"] for r in attacker.references], [1, 2, 3])

    def test_type_filter(self):
        events = load_events(FIXTURES / "qradar_events_sample.json")
        self.assertEqual(extract_iocs(events, types=["domain"]), [])


class ExportTests(unittest.TestCase):
    def test_json_and_csv_outputs_and_evidence_untouched(self):
        src = EVIDENCE / "R4_login_sequence.csv.csv"
        before = hashlib.sha256(src.read_bytes()).hexdigest()
        events = load_events(src)
        iocs = extract_iocs(events)
        doc = build_document(iocs, [src], len(events))
        with tempfile.TemporaryDirectory() as tmp:
            write_json(doc, Path(tmp) / "extracted_iocs.json")
            write_csv(iocs, Path(tmp) / "extracted_iocs.csv")
            loaded = json.loads((Path(tmp) / "extracted_iocs.json").read_text("utf-8"))
            with (Path(tmp) / "extracted_iocs.csv").open(encoding="utf-8") as fh:
                rows = list(csv.DictReader(fh))
        self.assertEqual(loaded["inputs"][0]["sha256"], before)
        self.assertEqual(loaded["events_scanned"], 87)
        self.assertEqual(len(rows), 2)
        # Evidence file must never be modified.
        self.assertEqual(hashlib.sha256(src.read_bytes()).hexdigest(), before)
        manifest = (EVIDENCE / "evidence_hashes.sha256").read_text()
        self.assertIn(before, manifest)


if __name__ == "__main__":
    unittest.main()
