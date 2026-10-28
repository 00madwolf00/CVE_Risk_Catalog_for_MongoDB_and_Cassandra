import unittest

from cve_risk_catalog.models import CvssAssessment, Dbms, NormalizedCve, Severity
from cve_risk_catalog.ranking import (
    build_comparison_report,
    build_version_risks,
    least_vulnerable,
    most_vulnerable,
    rank_versions,
)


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


def unscored_cve(cve_id: str, dbms: Dbms, version: str) -> NormalizedCve:
    return NormalizedCve(
        cve_id=cve_id,
        dbms=dbms,
        version=version,
        description="fixture without an NVD CVSS metric",
        canonical_cvss=None,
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

    def test_weighted_cvss_uses_srs_weights(self):
        # SRS weights: Critical 3, Medium 1 -> (10.0 * 3 + 4.0 * 1) / (3 + 1) = 8.5.
        (risk,) = build_version_risks(
            [
                cve("CVE-2024-00011", Dbms.MONGODB, "5.0.0", 10.0),
                cve("CVE-2024-00012", Dbms.MONGODB, "5.0.0", 4.0),
            ]
        )
        self.assertAlmostEqual(risk.weighted_cvss, 8.5)

    def test_empty_ranking_has_no_most_or_least_result(self):
        with self.assertRaises(ValueError):
            most_vulnerable(())
        with self.assertRaises(ValueError):
            least_vulnerable(())

    def test_report_excludes_unscored_and_missing_versions_with_an_explanation(self):
        report = build_comparison_report(
            [
                cve("CVE-2024-00007", Dbms.MONGODB, "7.0.0", 9.4),
                unscored_cve("CVE-2024-00008", Dbms.CASSANDRA, "4.1.0"),
            ]
        )
        cassandra = next(item for item in report.coverage if (item.dbms, item.version) == (Dbms.CASSANDRA, "4.1.0"))
        absent_mongodb = next(item for item in report.coverage if (item.dbms, item.version) == (Dbms.MONGODB, "4.4.0"))
        self.assertEqual(len(report.coverage), 8)
        self.assertEqual(report.ranked_versions[0].version, "7.0.0")
        self.assertEqual(report.least_vulnerable.version, "7.0.0")
        self.assertFalse(cassandra.has_sufficient_evidence)
        self.assertIn("none has a canonical CVSS", cassandra.evidence_explanation)
        self.assertIn("no CPE-confirmed CVE records", absent_mongodb.evidence_explanation)
        self.assertEqual(len(report.insufficient_evidence), 7)

    def test_report_returns_no_winner_when_every_version_lacks_scored_evidence(self):
        report = build_comparison_report([unscored_cve("CVE-2024-00009", Dbms.MONGODB, "7.0.0")])
        self.assertEqual(report.ranked_versions, ())
        self.assertIsNone(report.most_vulnerable)
        self.assertIsNone(report.least_vulnerable)
