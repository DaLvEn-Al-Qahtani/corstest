import io
import json
import unittest
from contextlib import redirect_stdout
from unittest import mock

from corstest.cli import main
from corstest.client import Report, ProbeResult
from corstest.probes import Probe, build_probes, classify, origin_url, worst_severity


def probe(name):
    return next(p for p in build_probes("https://api.example.com") if p.name == name)


class BuildProbesTest(unittest.TestCase):
    def test_includes_core_probes(self):
        names = {p.name for p in build_probes("https://api.example.com")}
        self.assertTrue({"reflection", "null-origin", "subdomain-evil", "prefix-match",
                         "suffix-match", "not-secure", "trusted-self"} <= names)

    def test_origin_url(self):
        self.assertEqual(origin_url("https://api.example.com/x?y=1"), "https://api.example.com")
        self.assertEqual(origin_url("example.com:8443/a"), "https://example.com:8443")

    def test_subdomain_and_suffix_origins(self):
        self.assertEqual(probe("subdomain-evil").origin, "https://evil.api.example.com")
        self.assertEqual(probe("suffix-match").origin, "https://evilexample.com")


class ClassifyTest(unittest.TestCase):
    TARGET = "https://api.example.com"

    def test_reflection_with_credentials_is_high(self):
        p = probe("reflection")
        f = classify(p, p.origin, {"Access-Control-Allow-Origin": p.origin,
                                   "Access-Control-Allow-Credentials": "true"}, self.TARGET)
        self.assertEqual(f.severity, "high")

    def test_reflection_without_credentials_is_medium(self):
        p = probe("reflection")
        f = classify(p, p.origin, {"Access-Control-Allow-Origin": p.origin}, self.TARGET)
        self.assertEqual(f.severity, "medium")

    def test_wildcard(self):
        p = probe("reflection")
        f = classify(p, p.origin, {"Access-Control-Allow-Origin": "*"}, self.TARGET)
        self.assertIn("Wildcard", f.title)

    def test_null_origin_allowed(self):
        p = probe("null-origin")
        f = classify(p, "null", {"Access-Control-Allow-Origin": "null",
                                 "Access-Control-Allow-Credentials": "true"}, self.TARGET)
        self.assertEqual(f.severity, "high")

    def test_no_cors_headers_is_none(self):
        p = probe("reflection")
        self.assertIsNone(classify(p, p.origin, {}, self.TARGET))

    def test_allowed_other_origin_not_flagged(self):
        p = probe("reflection")
        # server allows only its own origin, not our evil one
        self.assertIsNone(classify(p, p.origin,
                                   {"Access-Control-Allow-Origin": self.TARGET}, self.TARGET))

    def test_case_insensitive_headers(self):
        p = probe("reflection")
        f = classify(p, p.origin, {"access-control-allow-origin": p.origin,
                                   "access-control-allow-credentials": "true"}, self.TARGET)
        self.assertEqual(f.severity, "high")

    def test_trusted_self_is_info(self):
        p = probe("trusted-self")
        f = classify(p, p.origin, {"Access-Control-Allow-Origin": p.origin}, self.TARGET)
        self.assertEqual(f.severity, "info")


class WorstSeverityTest(unittest.TestCase):
    def test_worst(self):
        from corstest.probes import Finding
        fs = [Finding("a", "low", "", ""), Finding("b", "high", "", "")]
        self.assertEqual(worst_severity(fs), "high")
        self.assertEqual(worst_severity([]), "none")


class CliTest(unittest.TestCase):
    def test_json_and_fail_on(self):
        from corstest.probes import Finding
        rep = Report("https://api.example.com", "https://api.example.com",
                     [ProbeResult(probe("reflection"), 200, "https://evil.example.com", "true")],
                     [Finding("reflection", "high", "Arbitrary Origin reflected", "x", "y")])
        out = io.StringIO()
        with mock.patch("corstest.cli.run", return_value=rep), redirect_stdout(out):
            code = main(["api.example.com", "-f", "json", "--fail-on", "medium"])
        data = json.loads(out.getvalue())[0]
        self.assertEqual(code, 2)
        self.assertEqual(data["worst_severity"], "high")


if __name__ == "__main__":
    unittest.main()
