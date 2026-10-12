import unittest

from cve_risk_catalog.models import CvssAssessment, Dbms, NormalizedCve, Severity
from cve_risk_catalog.ranking import build_version_risks, least_vulnerable, most_vulnerable, rank_versions


def cve(cve_id: str, dbms: Dbms, version: str, score: float) -> NormalizedCve:
    severity = Severity.CRITICAL if score >= 9 else Severity.HIGH if score >= 7 else Severity.MEDIUM if score >= 4 else Severity.LOW
    return NormalizedCve(
        cve_id=cve_id,
        dbms=dbms,
        version=version,
        description="fixture",
        canonical_cvss=CvssAssessment("3.1", score, severity, None, "nvd@nist.gov", "Primary"),
        cpe_matches=(),
        nvd_url=f"https://nvd.nist.gov/vuln/detail/{cve_id}",
        published_at=None,
        last_modified_at=None,
        raw_record_hash="fixture",
    )


class CriticalFirstRankingTests(unittest.TestCase):
    def test_critical_count_outranks_many_lower_severity_findings(self):
        risks = build_version_risks(
            [
                cve("CVE-2024-00001", Dbms.MONGODB, "7.0.0", 9.1),
                cve("CVE-2024-00002", Dbms.CASSANDRA, "4.1.0", 8.9),
                cve("CVE-2024-00003", Dbms.CASSANDRA, "4.1.0", 8.8),
                cve("CVE-2024-00004", Dbms.CASSANDRA, "4.1.0", 7.2),
            ]
        )
        ranked = rank_versions(risks)
        self.assertEqual((ranked[0].dbms, ranked[0].version), (Dbms.MONGODB, "7.0.0"))
        self.assertEqual(most_vulnerable(risks), ranked[0])
        self.assertEqual(least_vulnerable(risks), ranked[-1])

    def test_weighted_cvss_breaks_equal_severity_count_ties(self):
        risks = build_version_risks(
            [
                cve("CVE-2024-00005", Dbms.MONGODB, "6.0.0", 9.8),
                cve("CVE-2024-00006", Dbms.CASSANDRA, "4.0.0", 9.1),
            ]
        )
        ranked = rank_versions(risks)
        self.assertEqual((ranked[0].dbms, ranked[0].version), (Dbms.MONGODB, "6.0.0"))
        self.assertAlmostEqual(ranked[0].weighted_cvss, 9.8)

    def test_empty_ranking_has_no_most_or_least_result(self):
        with self.assertRaises(ValueError):
            most_vulnerable(())
        with self.assertRaises(ValueError):
            least_vulnerable(())
