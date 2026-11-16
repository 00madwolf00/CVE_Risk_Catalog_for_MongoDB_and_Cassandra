import json
import unittest
from pathlib import Path

from cve_risk_catalog.models import CpeMatch, Dbms, Severity
from cve_risk_catalog.normalizer import (
    AmbiguousApplicabilityError,
    NotApplicableError,
    cpe_match_applies,
    dbms_from_cpe,
    normalize_cve_id,
    normalize_nvd_cve,
    select_canonical_cvss,
    severity_from_cvss,
)


FIXTURE = Path(__file__).parents[1] / "examples" / "nvd_cve_fixture.json"
EDGE_FIXTURE = Path(__file__).parents[1] / "examples" / "cpe_edge_cases.json"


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

    def test_only_application_cpes_are_classified_as_supported_dbms(self):
        self.assertEqual(
            dbms_from_cpe("cpe:2.3:a:mongodb:mongodb:7.0.0:*:*:*:*:*:*:*"),
            Dbms.MONGODB,
        )
        self.assertIsNone(
            dbms_from_cpe("cpe:2.3:o:mongodb:mongodb:7.0.0:*:*:*:*:*:*:*"),
        )

    def test_and_configuration_requires_every_condition_to_apply(self):
        record = json.loads(FIXTURE.read_text(encoding="utf-8"))["vulnerabilities"][0]["cve"]
        record["configurations"] = [{
            "nodes": [{
                "operator": "AND",
                "cpeMatch": [
                    {"vulnerable": True, "criteria": "cpe:2.3:a:mongodb:mongodb:*:*:*:*:*:*:*:*"},
                    {"vulnerable": True, "criteria": "cpe:2.3:a:apache:cassandra:*:*:*:*:*:*:*:*"},
                ],
            }],
        }]
        with self.assertRaises(ValueError):
            normalize_nvd_cve(record, dbms=Dbms.MONGODB, version="7.0.0")

    def test_rejects_invalid_cve_and_cvss_values(self):
        with self.assertRaises(ValueError):
            normalize_cve_id("not-a-cve")
        with self.assertRaises(ValueError):
            severity_from_cvss(10.1)

    def test_cpe_exclusive_range_excludes_its_endpoints(self):
        raw_match = json.loads(EDGE_FIXTURE.read_text(encoding="utf-8"))["exclusiveRange"]
        match = CpeMatch(
            criteria=raw_match["criteria"],
            vulnerable=raw_match["vulnerable"],
            version_start_excluding=raw_match["versionStartExcluding"],
            version_end_excluding=raw_match["versionEndExcluding"],
        )
        self.assertFalse(cpe_match_applies(match, dbms=Dbms.MONGODB, version="5.0.0"))
        self.assertTrue(cpe_match_applies(match, dbms=Dbms.MONGODB, version="5.0.1"))
        self.assertFalse(cpe_match_applies(match, dbms=Dbms.MONGODB, version="6.0.0"))

    def test_ambiguous_cpe_entries_keep_only_documented_vulnerable_matches(self):
        record = json.loads(EDGE_FIXTURE.read_text(encoding="utf-8"))["ambiguousCve"]
        normalized = normalize_nvd_cve(record, dbms=Dbms.MONGODB, version="7.0.0")
        self.assertEqual(normalized.cve_id, "CVE-2024-00010")
        # The false lookalike and unsupported product are not evidence. Two
        # documented vulnerable MongoDB CPEs are retained for auditability.
        self.assertEqual(len(normalized.cpe_matches), 2)
        self.assertTrue(all(match.vulnerable for match in normalized.cpe_matches))
        self.assertTrue(all("mongodb:mongodb" in match.criteria for match in normalized.cpe_matches))

    def test_pre_release_cpe_update_does_not_confirm_the_exact_release(self):
        record = json.loads(EDGE_FIXTURE.read_text(encoding="utf-8"))["preReleaseCve"]
        # The 3.0.x range is real evidence for 3.0.0.
        normalized = normalize_nvd_cve(record, dbms=Dbms.CASSANDRA, version="3.0.0")
        self.assertEqual(len(normalized.cpe_matches), 1)
        # 4.0.0:beta1 names a pre-release build, so 4.0.0 is flagged rather than counted.
        with self.assertRaises(AmbiguousApplicabilityError):
            normalize_nvd_cve(record, dbms=Dbms.CASSANDRA, version="4.0.0")
        # 4.1.0 is not named at all, so it is simply not applicable, not ambiguous.
        with self.assertRaises(NotApplicableError) as raised:
            normalize_nvd_cve(record, dbms=Dbms.CASSANDRA, version="4.1.0")
        self.assertNotIsInstance(raised.exception, AmbiguousApplicabilityError)

    def test_not_applicable_cpe_version_is_flagged_not_a_wildcard(self):
        record = json.loads(EDGE_FIXTURE.read_text(encoding="utf-8"))["notApplicableVersionCve"]
        match = CpeMatch(criteria="cpe:2.3:a:mongodb:mongodb:-:*:*:*:*:*:*:*", vulnerable=True)
        self.assertFalse(cpe_match_applies(match, dbms=Dbms.MONGODB, version="7.0.0"))
        with self.assertRaises(AmbiguousApplicabilityError):
            normalize_nvd_cve(record, dbms=Dbms.MONGODB, version="7.0.0")

    def test_and_configuration_with_another_application_is_flagged(self):
        record = json.loads(EDGE_FIXTURE.read_text(encoding="utf-8"))["applicationDeploymentCve"]
        with self.assertRaises(AmbiguousApplicabilityError):
            normalize_nvd_cve(record, dbms=Dbms.MONGODB, version="4.4.0")

    def test_and_configuration_with_operating_system_platform_still_confirms(self):
        record = json.loads(EDGE_FIXTURE.read_text(encoding="utf-8"))["operatingSystemPlatformCve"]
        normalized = normalize_nvd_cve(record, dbms=Dbms.MONGODB, version="4.4.0")
        self.assertEqual(normalized.cve_id, "CVE-2024-00014")
        self.assertFalse(normalized.cpe_matches[0].deployment_specific)
