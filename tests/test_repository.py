import json
import unittest
from dataclasses import replace
from pathlib import Path

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from cve_risk_catalog.config import SUPPORTED_VERSIONS
from cve_risk_catalog.db import (
    AffectedCpeMatch,
    AffectedVersion,
    Cve,
    CvssAssessmentRow,
    create_engine_for,
    init_db,
    seed_supported_versions,
)
from cve_risk_catalog.models import CpeMatch, CvssAssessment, Dbms, NormalizedCve, Severity
from cve_risk_catalog.normalizer import normalize_nvd_cve
from cve_risk_catalog.ranking import build_comparison_report
from cve_risk_catalog.repository import CatalogRepository, ImportResult, UnsupportedVersionError


FIXTURE = Path(__file__).parents[1] / "examples" / "nvd_cve_fixture.json"


def normalize_fixture() -> list[NormalizedCve]:
    """Normalize every fixture CVE against every SRS version, keeping confirmed pairs."""
    # Build the same per-version records the repository receives during ingestion.
    records = [item["cve"] for item in json.loads(FIXTURE.read_text(encoding="utf-8"))["vulnerabilities"]]
    normalized = []
    for record in records:
        for dbms, versions in SUPPORTED_VERSIONS.items():
            for version in versions:
                try:
                    normalized.append(normalize_nvd_cve(record, dbms=dbms, version=version))
                except ValueError:
                    continue
    return normalized


class CatalogTestCase(unittest.TestCase):
    """Fresh in-memory catalog with the eight SRS versions seeded."""

    def setUp(self):
        self.engine = create_engine_for("sqlite://")
        init_db(self.engine)
        self.session = Session(self.engine)
        seed_supported_versions(self.session)
        self.repository = CatalogRepository(self.session)
        self.normalized = normalize_fixture()

    def tearDown(self):
        self.session.close()
        self.engine.dispose()

    def count(self, model) -> int:
        return self.session.scalar(select(func.count()).select_from(model))


class CatalogRepositoryTests(CatalogTestCase):
    def test_stores_each_cve_once_with_one_link_per_affected_version(self):
        # CVE-2024-00001 affects MongoDB 7.0.0; CVE-2024-00002 affects Cassandra 4.0.0 and 4.1.0.
        self.assertEqual(len(self.normalized), 3)
        self.repository.add_normalized(self.normalized)
        self.assertEqual(self.count(Cve), 2)
        self.assertEqual(self.count(AffectedVersion), 3)
        self.assertEqual(self.count(CvssAssessmentRow), 2)

    def test_round_trip_returns_identical_domain_records(self):
        self.repository.add_normalized(self.normalized)
        self.session.expire_all()  # read back from the database, not the session cache
        stored = self.repository.all_affected()
        self.assertEqual(sorted(stored, key=_key), sorted(self.normalized, key=_key))

    def test_exact_version_lookup_returns_only_that_version(self):
        self.repository.add_normalized(self.normalized)
        cassandra = self.repository.cves_for_version(Dbms.CASSANDRA, "4.1.0")
        self.assertEqual([item.cve_id for item in cassandra], ["CVE-2024-00002"])
        self.assertEqual(cassandra[0].canonical_cvss.version, "4.0")
        self.assertEqual(self.repository.cves_for_version(Dbms.MONGODB, "4.4.0"), ())

    def test_unscored_cve_is_stored_without_an_assessment(self):
        unscored = replace(self.normalized[0], cve_id="CVE-2024-00099", canonical_cvss=None)
        self.repository.add_normalized([unscored])
        self.session.expire_all()
        (stored,) = self.repository.cves_for_version(Dbms.MONGODB, "7.0.0")
        self.assertIsNone(stored.canonical_cvss)
        self.assertEqual(self.count(CvssAssessmentRow), 0)

    def test_rejects_versions_outside_the_srs_targets(self):
        unsupported = replace(self.normalized[0], version="7.0.1")
        with self.assertRaises(UnsupportedVersionError):
            self.repository.add_normalized([unsupported])
        with self.assertRaises(UnsupportedVersionError):
            self.repository.cves_for_version(Dbms.CASSANDRA, "5.0.0")

    def test_snapshot_provenance_is_linked_to_stored_cves(self):
        snapshot = self.repository.record_snapshot(
            source_kind="fixture",
            source_ref="examples/nvd_cve_fixture.json",
            retrieved_at="2026-10-27T00:00:00Z",
            nvd_timestamp="2026-10-26T22:34:37.222",
        )
        self.repository.add_normalized(self.normalized, snapshot=snapshot)
        cve = self.session.scalar(select(Cve).where(Cve.cve_id == "CVE-2024-00002"))
        self.assertEqual(cve.snapshot.nvd_timestamp, "2026-10-26T22:34:37.222")

    def test_ranking_from_database_matches_ranking_in_memory(self):
        self.repository.add_normalized(self.normalized)
        self.session.expire_all()
        self.assertEqual(
            build_comparison_report(self.repository.all_affected()),
            build_comparison_report(self.normalized),
        )


class IdempotentImportTests(CatalogTestCase):
    def setUp(self):
        super().setUp()
        self.first = self.repository.add_normalized(self.normalized)

    def test_first_import_reports_distinct_cves_and_links(self):
        self.assertEqual(self.first, ImportResult(inserted=2, updated=0, unchanged=0, links_added=3))

    def test_reimporting_the_same_snapshot_changes_nothing(self):
        second = self.repository.add_normalized(self.normalized)
        self.assertEqual(second, ImportResult(inserted=0, updated=0, unchanged=2, links_added=0))
        self.assertEqual(self.count(Cve), 2)
        self.assertEqual(self.count(AffectedVersion), 3)
        self.assertEqual(self.count(CvssAssessmentRow), 2)
        self.assertEqual(self.count(AffectedCpeMatch), 3)

    def test_modified_nvd_record_is_updated_in_place(self):
        original = next(item for item in self.normalized if item.cve_id == "CVE-2024-00001")
        rescored = replace(
            original,
            last_modified_at="2026-10-27T00:00:00.000",
            canonical_cvss=CvssAssessment("3.1", 7.5, Severity.HIGH, None, "nvd@nist.gov", "Primary"),
            cpe_matches=(CpeMatch(criteria="cpe:2.3:a:mongodb:mongodb:*:*:*:*:*:*:*:*", vulnerable=True,
                                  version_start_including="7.0.0", version_end_excluding="7.0.5"),),
            raw_record_hash="1" * 64,
        )
        result = self.repository.add_normalized([rescored])
        self.assertEqual(result, ImportResult(inserted=0, updated=1, unchanged=0, links_added=0))
        self.assertEqual(self.count(Cve), 2)
        self.assertEqual(self.count(CvssAssessmentRow), 2)
        self.assertEqual(self.count(AffectedCpeMatch), 3)
        self.session.expire_all()
        (stored,) = self.repository.cves_for_version(Dbms.MONGODB, "7.0.0")
        self.assertEqual(stored, rescored)

    def test_new_version_for_a_known_cve_adds_only_a_link(self):
        known = next(item for item in self.normalized if item.cve_id == "CVE-2024-00001")
        result = self.repository.add_normalized([replace(known, version="6.0.0")])
        self.assertEqual(result, ImportResult(inserted=0, updated=0, unchanged=1, links_added=1))
        self.assertEqual(self.count(Cve), 2)
        self.assertEqual(self.count(AffectedVersion), 4)

    def test_partial_reimport_keeps_previously_accepted_links(self):
        cassandra_only = [item for item in self.normalized if item.dbms is Dbms.CASSANDRA]
        self.repository.add_normalized(cassandra_only)
        self.assertEqual(self.count(AffectedVersion), 3)


def _key(item: NormalizedCve) -> tuple[str, str, str]:
    return (item.cve_id, item.dbms.value, item.version)
