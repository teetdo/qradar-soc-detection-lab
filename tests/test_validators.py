"""Unit tests for the IOC validators (pure functions, no files)."""
import unittest

from ti_platform.extractors.validators import (
    find_domains, find_hashes, find_ipv4, ipv4_scope, is_valid_domain,
)

# Well-known digests of the empty string (public test vectors, not real IOCs).
MD5_EMPTY = "d41d8cd98f00b204e9800998ecf8427e"
SHA1_EMPTY = "da39a3ee5e6b4b0d3255bfef95601890afd80709"
SHA256_EMPTY = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"


class IPv4Tests(unittest.TestCase):
    def test_real_sshd_line(self):
        line = ("<38>Nov  1 19:08:22 labhost sshd[6041]: Accepted password for "
                "labuser from 192.168.20.10 port 45600 ssh2")
        self.assertEqual(list(find_ipv4(line)), [("192.168.20.10", "private")])

    def test_ip_with_port_and_slash(self):
        line = "ariel_client /192.168.10.103:60244 | [Action] [Search]"
        self.assertEqual([ip for ip, _ in find_ipv4(line)], ["192.168.10.103"])

    def test_ip_at_end_of_sentence(self):
        self.assertEqual([ip for ip, _ in find_ipv4("blocked 8.8.8.8.")], ["8.8.8.8"])

    def test_rejects_invalid_and_lookalikes(self):
        text = ("999.1.1.1 010.0.0.1 0.0.0.0 1.2.3 1.2.3.4.5 "
                "audit(1794194221.687:890) version 10.0.2")
        self.assertEqual(list(find_ipv4(text)), [])

    def test_scopes(self):
        self.assertEqual(ipv4_scope("127.0.0.1"), "loopback")
        self.assertEqual(ipv4_scope("192.168.10.20"), "private")
        self.assertEqual(ipv4_scope("8.8.8.8"), "public")
        self.assertEqual(ipv4_scope("169.254.1.1"), "link_local")
        self.assertIsNone(ipv4_scope("0.0.0.0"))
        self.assertIsNone(ipv4_scope("256.1.1.1"))


class HashTests(unittest.TestCase):
    def test_three_hash_types(self):
        text = f"md5={MD5_EMPTY} sha1={SHA1_EMPTY.upper()} file {SHA256_EMPTY}"
        self.assertEqual(
            list(find_hashes(text)),
            [("md5", MD5_EMPTY), ("sha1", SHA1_EMPTY), ("sha256", SHA256_EMPTY)],
        )

    def test_rejects_wrong_lengths_uuid_and_decimal(self):
        text = ("4b027ae4-8283-45db-8d1d-bdd549ef77e8 "  # UUID from R1 payload
                + "a" * 31 + " " + "b" * 33 + " " + "1" * 32 + " "
                + "x" + MD5_EMPTY)  # glued to a letter
        self.assertEqual(list(find_hashes(text)), [])


class DomainTests(unittest.TestCase):
    def test_finds_domains(self):
        text = "GET http://Malware.Example.com/a.exe and dns query update.evil.vn."
        self.assertEqual(list(find_domains(text)),
                         ["malware.example.com", "update.evil.vn"])

    def test_rejects_lookalikes_from_real_qradar_payloads(self):
        text = ("/console/JSON-RPC/QRadar.auditMenuItemSelected "
                "com.q1labs.core.types.event.mapping.NormalizedEventMappingFactory "
                "0.COUNT 8.0 audit(1794194221.687:890) /etc/rsyslog.conf "
                "admin@192.168.10.2 user@mail.com")
        self.assertEqual(list(find_domains(text)), [])

    def test_is_valid_domain(self):
        self.assertTrue(is_valid_domain("example.org"))
        self.assertFalse(is_valid_domain("localhost"))
        self.assertFalse(is_valid_domain("a" * 64 + ".com"))
        self.assertFalse(is_valid_domain("file.txt"))


if __name__ == "__main__":
    unittest.main()
