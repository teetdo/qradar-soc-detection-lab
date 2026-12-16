"""Tests for stage 2 enrichment. No test touches the network.

The provider responses below are TEST DOUBLES: their *shape* follows the
official docs (VirusTotal v3 IP/file object, AbuseIPDB v2 /check example),
but they are not real lookups and are never written to any report. They
exist only to check that our parsing and error handling are correct.
"""
import json
import tempfile
import unittest
from pathlib import Path

from ti_platform.__main__ import classify_ioc
from ti_platform.enrichers.abuseipdb import AbuseIPDB
from ti_platform.enrichers.base import (NOT_APPLICABLE, NOT_FOUND, OK, UNKNOWN,
                                        HttpResponse, RateLimiter, ResultCache,
                                        TransportError)
from ti_platform.enrichers.enrich import enrich_indicators, overall_status
from ti_platform.enrichers.virustotal import VirusTotal

VT_IP_DOUBLE = {"data": {"id": "203.0.113.7", "type": "ip_address", "attributes": {
    "reputation": -5, "country": "ZZ", "as_owner": "TEST-AS",
    "last_analysis_date": 1700000000,
    "last_analysis_stats": {"malicious": 3, "suspicious": 1, "harmless": 60,
                            "undetected": 30, "timeout": 0}}}}
VT_NOT_FOUND = {"error": {"code": "NotFoundError", "message": "not found"}}
ABUSE_DOUBLE = {"data": {"ipAddress": "203.0.113.7", "isPublic": True,
                         "isWhitelisted": False, "abuseConfidenceScore": 42,
                         "countryCode": "ZZ", "isp": "Test ISP",
                         "totalReports": 7, "lastReportedAt": "2026-12-01T10:00:00+00:00"}}
ABUSE_429 = {"errors": [{"detail": "Daily rate limit of 1000 requests exceeded",
                         "status": 429}]}


class FakeTransport:
    """Records each call and returns queued responses (or raises)."""

    def __init__(self, *responses):
        self.responses = list(responses)
        self.calls = []

    def __call__(self, url, headers, timeout):
        self.calls.append((url, headers))
        item = self.responses.pop(0)
        if isinstance(item, Exception):
            raise item
        status, body = item[0], item[1]
        headers_out = item[2] if len(item) > 2 else {}
        return HttpResponse(status, json.dumps(body) if body is not None else "", headers_out)


def ip(value, scope="public"):
    return {"ioc_type": "ipv4", "value": value, "scope": scope}


class VirusTotalTests(unittest.TestCase):
    def test_ip_report_is_parsed(self):
        t = FakeTransport((200, VT_IP_DOUBLE))
        r = VirusTotal(api_key="k", transport=t).lookup("ipv4", "203.0.113.7", "public")
        self.assertEqual(r.status, OK)
        self.assertEqual(r.fields["malicious"], 3)
        self.assertEqual(r.fields["reputation"], -5)
        self.assertEqual(r.fields["last_analysis_date"], "2023-11-14T22:13:20Z")
        self.assertTrue(r.queried_at)
        url, headers = t.calls[0]
        self.assertEqual(url, "https://www.virustotal.com/api/v3/ip_addresses/203.0.113.7")
        self.assertEqual(headers["x-apikey"], "k")

    def test_hash_uses_files_endpoint_and_404_is_not_found(self):
        t = FakeTransport((404, VT_NOT_FOUND))
        r = VirusTotal(api_key="k", transport=t).lookup("md5", "d41d8cd98f00b204e9800998ecf8427e")
        self.assertEqual(r.status, NOT_FOUND)
        self.assertIn("/files/d41d8cd98f00b204e9800998ecf8427e", t.calls[0][0])

    def test_private_ip_is_never_sent(self):
        t = FakeTransport()
        r = VirusTotal(api_key="k", transport=t).lookup("ipv4", "192.168.20.10", "private")
        self.assertEqual(r.status, NOT_APPLICABLE)
        self.assertEqual(t.calls, [])

    def test_missing_key_is_unknown_without_call(self):
        t = FakeTransport()
        r = VirusTotal(api_key="", transport=t).lookup("domain", "example.com")
        self.assertEqual(r.status, UNKNOWN)
        self.assertIn("VT_API_KEY", r.reason)
        self.assertEqual(t.calls, [])

    def test_timeout_and_bad_json_become_unknown(self):
        t = FakeTransport(TransportError("timed out"), (200, None))
        vt = VirusTotal(api_key="k", transport=t)
        self.assertEqual(vt.lookup("domain", "example.com").status, UNKNOWN)
        r = vt.lookup("domain", "example.org")
        self.assertEqual(r.status, UNKNOWN)
        self.assertIn("unexpected response", r.reason)

    def test_server_error_is_unknown(self):
        t = FakeTransport((503, {"error": {"code": "TransientError", "message": "busy"}}))
        r = VirusTotal(api_key="k", transport=t).lookup("domain", "example.com")
        self.assertEqual(r.status, UNKNOWN)
        self.assertIn("503", r.reason)

    def test_bad_key_disables_provider_for_rest_of_run(self):
        t = FakeTransport((401, {"error": {"code": "WrongCredentialsError"}}))
        vt = VirusTotal(api_key="bad", transport=t)
        self.assertEqual(vt.lookup("domain", "example.com").status, UNKNOWN)
        second = vt.lookup("domain", "example.org")
        self.assertEqual(second.status, UNKNOWN)
        self.assertIn("401", second.reason)
        self.assertEqual(len(t.calls), 1)  # no second request


class AbuseIPDBTests(unittest.TestCase):
    def test_check_is_parsed(self):
        t = FakeTransport((200, ABUSE_DOUBLE))
        r = AbuseIPDB(api_key="k", transport=t).lookup("ipv4", "203.0.113.7", "public")
        self.assertEqual(r.status, OK)
        self.assertEqual(r.fields["abuse_confidence_score"], 42)
        self.assertEqual(r.fields["total_reports"], 7)
        self.assertEqual(r.fields["isp"], "Test ISP")
        url, headers = t.calls[0]
        self.assertIn("ipAddress=203.0.113.7", url)
        self.assertEqual(headers["Key"], "k")

    def test_domain_not_supported(self):
        r = AbuseIPDB(api_key="k", transport=FakeTransport()).lookup("domain", "example.com")
        self.assertEqual(r.status, NOT_APPLICABLE)

    def test_429_stops_further_calls(self):
        t = FakeTransport((429, ABUSE_429, {"Retry-After": "3600"}))
        a = AbuseIPDB(api_key="k", transport=t)
        r = a.lookup("ipv4", "203.0.113.7", "public")
        self.assertEqual(r.status, UNKNOWN)
        self.assertIn("3600", r.reason)
        self.assertEqual(a.lookup("ipv4", "198.51.100.1", "public").status, UNKNOWN)
        self.assertEqual(len(t.calls), 1)


class RateLimiterTests(unittest.TestCase):
    def test_waits_between_calls(self):
        now = [100.0]
        slept = []

        def sleep(sec):
            slept.append(sec)
            now[0] += sec

        rl = RateLimiter(15, clock=lambda: now[0], sleep=sleep)
        rl.wait()
        now[0] += 5
        rl.wait()
        self.assertEqual(slept, [10.0])


class PipelineTests(unittest.TestCase):
    def test_overall_status_never_means_harmless(self):
        self.assertEqual(overall_status([]), UNKNOWN)
        from ti_platform.enrichers.base import EnrichmentResult as R
        self.assertEqual(overall_status([R("a", "ipv4", "x", NOT_APPLICABLE)]), "NOT_APPLICABLE")
        self.assertEqual(overall_status([R("a", "ipv4", "x", UNKNOWN),
                                         R("b", "ipv4", "x", NOT_APPLICABLE)]), UNKNOWN)
        self.assertEqual(overall_status([R("a", "ipv4", "x", NOT_FOUND)]), "NO_PROVIDER_RECORD")

    def test_lab_inventory_makes_no_requests(self):
        sample = Path(__file__).resolve().parent.parent / "docs/ti-platform/sample-output/extracted_iocs.json"
        inds = json.loads(sample.read_text("utf-8"))["indicators"]
        t = FakeTransport()
        out = enrich_indicators(inds, [VirusTotal(api_key="k", transport=t),
                                       AbuseIPDB(api_key="k", transport=t)])
        self.assertEqual(t.calls, [])
        self.assertTrue(all(i["enrichment"]["overall_status"] == "NOT_APPLICABLE" for i in out))
        self.assertEqual(out[0]["references"], inds[0]["references"])  # original kept

    def test_cache_and_max_requests(self):
        with tempfile.TemporaryDirectory() as tmp:
            cache = ResultCache(Path(tmp) / "c.sqlite")
            t = FakeTransport((200, VT_IP_DOUBLE))
            vt = VirusTotal(api_key="k", transport=t)
            first = enrich_indicators([ip("203.0.113.7")], [vt], cache)
            self.assertEqual(first[0]["enrichment"]["overall_status"], "ENRICHED")
            again = enrich_indicators([ip("203.0.113.7")], [vt], cache)
            self.assertTrue(again[0]["enrichment"]["providers"]["virustotal"]["cached"])
            self.assertEqual(len(t.calls), 1)
            limited = enrich_indicators([ip("198.51.100.1")], [vt], cache, max_requests=0)
            res = limited[0]["enrichment"]["providers"]["virustotal"]
            self.assertEqual(res["status"], UNKNOWN)
            self.assertIn("max-requests", res["reason"])
            cache.close()

    def test_classify_cli_ioc(self):
        self.assertEqual(classify_ioc("8.8.8.8")["scope"], "public")
        self.assertEqual(classify_ioc("D41D8CD98F00B204E9800998ECF8427E")["ioc_type"], "md5")
        self.assertEqual(classify_ioc("Example.com")["ioc_type"], "domain")
        self.assertIsNone(classify_ioc("not an ioc"))


if __name__ == "__main__":
    unittest.main()
