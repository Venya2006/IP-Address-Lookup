"""Run from backend/:  python -m unittest discover tests   (no internet or keys needed)"""
import os
import sys
import tempfile
import unittest
from unittest import mock

os.environ["DB_PATH"] = os.path.join(tempfile.mkdtemp(), "test.db")
for name in ("ABUSEIPDB_API_KEY", "VIRUSTOTAL_API_KEY"):
    os.environ[name] = "test"
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import feeds  # noqa: E402
import server  # noqa: E402
import sources  # noqa: E402
import store  # noqa: E402


class Reply:
    def __init__(self, data, status=200):
        self.data, self.status_code, self.ok = data, status, status < 400

    def json(self):
        return self.data


def vt(flagged, clean):
    results = {f"Bad{i}": {"category": "malicious", "result": "malware"} for i in range(flagged)}
    results.update({f"Clean{i}": {"category": "harmless", "result": "clean"} for i in range(clean)})
    return {"data": {"attributes": {"last_analysis_results": results, "network": "8.8.8.0/24", "jarm": "abc123",
                                    "last_https_certificate": {"subject": {"CN": "dns.example"}, "issuer": {"O": "Test CA"}}}}}


class Tests(unittest.TestCase):
    def setUp(self):
        with store.connect() as con:
            for table in ("cache", "notes"):
                con.execute(f"DELETE FROM {table}")
        sources._call_times.clear()
        self.flagged, self.abuse, self.lists = 0, 0, {"hits": {}, "unavailable": [], "stale": []}
        self.client = server.app.test_client()
        for patch in (mock.patch.object(sources.requests, "get", self.fake_get),
                      mock.patch.object(sources.socket, "gethostbyaddr", lambda ip: ("host.example", [], [ip])),
                      mock.patch.object(feeds, "check", lambda ip: self.lists)):
            patch.start()
            self.addCleanup(patch.stop)

    def fake_get(self, url, **kwargs):
        if "virustotal" in url:
            return Reply(vt(self.flagged, 92 - self.flagged))
        if "abuseipdb" in url:
            return Reply({"data": {"abuseConfidenceScore": self.abuse, "totalReports": 4}})
        if "ip-api" in url:
            return Reply({"status": "success", "country": "Testland"})
        return Reply({"name": "TEST-NET"})

    def analyze(self, ip="8.8.8.8"):
        return self.client.post("/api/analyze-ip", json={"ip": ip}).get_json()

    def test_clean_lists_no_vendors(self):
        r = self.analyze()
        self.assertEqual((r["verdict"], r["sources"]["virustotal"]["flagged"], r["sources"]["virustotal"]["total"]), ("Ignore", [], 92))

    def test_only_flagging_vendors_are_listed(self):
        self.flagged = 11
        r = self.analyze()
        self.assertEqual(len(r["sources"]["virustotal"]["flagged"]), 11)
        self.assertEqual(r["verdict"], "Block")

    def test_certificate_jarm_and_cidr(self):
        r = self.analyze()
        found = r["sources"]["virustotal"]
        self.assertEqual((found["jarm"], found["certificate"]["subject"], r["cidr"]), ("abc123", "dns.example", "8.8.8.0/24"))
        self.assertNotIn("communityScore", found)

    def test_one_vendor_means_investigate(self):
        self.flagged = 1
        self.assertEqual(self.analyze()["verdict"], "Investigate")

    def test_missing_data_is_never_ignore(self):
        with mock.patch.object(sources.requests, "get", side_effect=sources.requests.ConnectionError("secret detail")):
            r = self.analyze()
        self.assertEqual(r["verdict"], "Investigate")
        self.assertNotIn("secret detail", str(r))

    def test_missing_blocklist_is_never_ignore(self):
        self.lists = {"hits": {}, "unavailable": ["Spamhaus DROP"], "stale": []}
        self.assertEqual(self.analyze()["verdict"], "Investigate")

    def test_cloud_verdict_dependency_is_not_required(self):
        self.assertFalse(hasattr(feeds, "CLOUDS"))
        self.assertEqual(self.analyze()["verdict"], "Ignore")

    def test_safe_mark_keeps_evidence_visible(self):
        self.abuse = 90
        self.client.post("/api/notes", json={"ip": "8.8.8.8", "mark": "safe", "text": "our DNS"})
        r = self.analyze()
        self.assertEqual(r["verdict"], "Ignore")
        self.assertTrue(any("AbuseIPDB" in c for c in r["cautions"]))

    def test_malicious_mark_blocks(self):
        self.client.post("/api/notes", json={"ip": "8.8.8.8", "mark": "malicious", "text": "seen in incident"})
        self.assertEqual(self.analyze()["verdict"], "Block")

    def test_private_addresses_stay_local(self):
        with mock.patch.object(sources.requests, "get") as get:
            self.assertEqual(self.analyze("192.168.1.1")["verdict"], "Ignore")
            get.assert_not_called()

    def test_bad_input_and_foreign_host(self):
        self.assertEqual(self.client.post("/api/analyze-ip", json={"ip": "abc"}).status_code, 400)
        self.assertEqual(self.client.get("/api/health", headers={"Host": "evil.example"}).status_code, 403)

    def test_history_and_allowlist_are_gone(self):
        for path in ("/api/history", "/api/allowlist"):
            self.assertEqual(self.client.get(path).status_code, 404)
        report = self.analyze()
        self.assertNotIn("seenBefore", report)
        self.assertNotIn("allowed", report)

    def test_two_block_signals_are_critical(self):
        self.flagged, self.abuse = 11, 90
        self.assertEqual(self.analyze()["risk"], "Critical")

    def test_virustotal_limit(self):
        for i in range(5):
            r = self.analyze(f"8.8.4.{i}")
        self.assertTrue(any("free limit" in w for w in r["warnings"]))


class ListMatching(unittest.TestCase):
    def test_ranges(self):
        import ipaddress
        table = feeds._index([["1.2.3.0/24", {"ref": "x"}], ["9.9.9.9", {}], ["2001:db8::/32", {}]])
        self.assertEqual(feeds._match(table, ipaddress.ip_address("1.2.3.200")), {"ref": "x"})
        self.assertEqual(feeds._match(table, ipaddress.ip_address("9.9.9.9")), {})
        self.assertIsNone(feeds._match(table, ipaddress.ip_address("1.2.4.1")))
        self.assertEqual(feeds._match(table, ipaddress.ip_address("2001:db8::5")), {})


if __name__ == "__main__":
    unittest.main()
