import json
import unittest
from pathlib import Path

from cve_risk_catalog.models import CpeMatch, Dbms, Severity
from cve_risk_catalog.normalizer import (
    cpe_match_applies,
    normalize_cve_id,
    normalize_nvd_cve,
    select_canonical_cvss,
    severity_from_cvss,
)


FIXTURE = Path(__file__).parents[1] / "examples" / "nvd_cve_fixture.json"


class NvdNormalizerTests(unittest.TestCase):
    def test_selects_highest_precedence_cvss_not_highest_score(self):
        record = json.loads(FIXTURE.read_text(encoding="utf-8"))["vulnerabilities"][0]["cve"]
        canonical = select_canonical_cvss(record["metrics"])
        self.assertIsNotNone(canonical)
        self.assertEqual(canonical.version, "3.1")
        self.assertEqual(canonical.base_score, 9.8)
        self.assertEqual(canonical.severity, Severity.CRITICAL)

    def test_normalizes_cpe_confirmed_mongodb_cve(self):
        record = json.loads(FIXTURE.read_text(encoding="utf-8"))["vulnerabilities"][0]["cve"]
        normalized = normalize_nvd_cve(record, dbms=Dbms.MONGODB, version="7.0.0")
        self.assertEqual(normalized.cve_id, "CVE-2024-00001")
        self.assertEqual(normalized.dbms, Dbms.MONGODB)
        self.assertEqual(normalized.canonical_cvss.base_score, 9.8)

    def test_cpe_range_includes_cassandra_4_1_and_excludes_4_2(self):
        match = CpeMatch(
            criteria="cpe:2.3:a:apache:cassandra:*:*:*:*:*:*:*:*", vulnerable=True,
            version_start_including="4.0.0", version_end_including="4.1.0",
        )
        self.assertTrue(cpe_match_applies(match, dbms=Dbms.CASSANDRA, version="4.1.0"))
        self.assertFalse(cpe_match_applies(match, dbms=Dbms.CASSANDRA, version="4.2.0"))

    def test_rejects_invalid_cve_and_cvss_values(self):
        with self.assertRaises(ValueError):
            normalize_cve_id("not-a-cve")
        with self.assertRaises(ValueError):
            severity_from_cvss(10.1)
