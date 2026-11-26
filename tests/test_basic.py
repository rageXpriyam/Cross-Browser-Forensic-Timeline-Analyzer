import os, sys, tempfile, unittest
from datetime import datetime, timezone
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from forensic_tool.demo_data import build_demo
from forensic_tool.pipeline import run_analysis
from forensic_tool.utils import (UTC, dt_to_prtime, dt_to_webkit, parse_search_term,
                                 prtime_to_dt, webkit_to_dt)


class TimestampTests(unittest.TestCase):
    def test_webkit_roundtrip(self):
        dt = datetime(2026, 10, 27, 1, 5, tzinfo=UTC)
        self.assertEqual(webkit_to_dt(dt_to_webkit(dt)), dt)

    def test_prtime_roundtrip(self):
        dt = datetime(2026, 10, 27, 1, 5, tzinfo=UTC)
        self.assertEqual(prtime_to_dt(dt_to_prtime(dt)), dt)

    def test_known_values(self):
        # 2020-01-01 00:00:00 UTC
        self.assertEqual(webkit_to_dt(13222310400000000), datetime(2020, 1, 1, tzinfo=UTC))
        self.assertEqual(prtime_to_dt(1577836800000000), datetime(2020, 1, 1, tzinfo=UTC))

    def test_invalid(self):
        self.assertIsNone(webkit_to_dt(0))
        self.assertIsNone(prtime_to_dt(None))


class SearchParseTests(unittest.TestCase):
    def test_engines(self):
        self.assertEqual(parse_search_term("https://www.google.com/search?q=hello+world"), "hello world")
        self.assertEqual(parse_search_term("https://www.bing.com/search?q=abc"), "abc")
        self.assertEqual(parse_search_term("https://duckduckgo.com/?q=tor"), "tor")
        self.assertEqual(parse_search_term("https://example.com/?q=tor"), "")


class PipelineTests(unittest.TestCase):
    def test_demo_pipeline(self):
        with tempfile.TemporaryDirectory() as d:
            sources = build_demo(d)
            events, clusters, evidence, warnings = run_analysis(sources, UTC, log=lambda *_: None)
        self.assertEqual({e.browser for e in events}, {"Chrome", "Edge", "Firefox"})
        self.assertEqual(sorted(events, key=lambda e: e.timestamp), events)   # unified & ordered
        self.assertGreaterEqual(len(clusters), 1)
        self.assertEqual(clusters[0].severity, "High")
        self.assertTrue(all(ev.verified for ev in evidence))                   # evidence untouched
        dl = [e for e in events if e.etype == "DOWNLOAD" and e.score >= 60]
        self.assertGreaterEqual(len(dl), 4)
        benign = [e for e in events if "Wikipedia" in e.title and e.score]
        self.assertEqual(benign, [])


class NewFeatureTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with tempfile.TemporaryDirectory() as d:
            cls.events, cls.clusters, _, _ = run_analysis(build_demo(d), UTC, log=lambda *_: None)

    def test_http_sites_flagged(self):
        flagged = {e.url for e in self.events if e.is_http_visit}
        self.assertIn("http://neverssl.com/", flagged)
        self.assertIn("http://testphp.vulnweb.com/login.php", flagged)
        self.assertIn("http://old-college-portal.example.org/student/login", flagged)

    def test_https_upgrade_not_flagged(self):
        e = [x for x in self.events if x.url == "http://github.com/"][0]
        self.assertFalse(e.is_insecure)

    def test_https_sites_not_flagged(self):
        self.assertFalse(any(e.is_http_visit for e in self.events if e.url.startswith("https://")))

    def test_virus_downloads_flagged(self):
        virus = {e.extra["filename"] for e in self.events if e.is_virus}
        self.assertEqual(virus, {"eicar_com.zip", "photoshop_crack_keygen.exe",
                                 "invoice_october.pdf.exe"})
        self.assertTrue(all(e.severity == "High" for e in self.events if e.is_virus))

    def test_blocked_virus_state(self):
        e = [x for x in self.events if x.extra.get("filename") == "eicar_com.zip"][0]
        self.assertIn("virus", e.extra["state"].lower())

    def test_clean_download_not_virus(self):
        self.assertFalse(any(e.is_virus for e in self.events
                             if "BleachBit" in e.extra.get("filename", "")))


if __name__ == "__main__":
    unittest.main()
