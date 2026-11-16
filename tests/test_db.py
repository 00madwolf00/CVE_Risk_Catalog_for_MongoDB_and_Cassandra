import unittest

from sqlalchemy import func, inspect, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from cve_risk_catalog.config import SUPPORTED_VERSIONS
from cve_risk_catalog.db import (
    AffectedCpeMatch,
    AffectedVersion,
    Cve,
    CvssAssessmentRow,
    DbmsProduct,
    ProductVersion,
    create_engine_for,
    init_db,
    seed_supported_versions,
)


def cve_row(cve_id: str = "CVE-2024-00001") -> Cve:
    return Cve(
        cve_id=cve_id,
        description="fixture",
        nvd_url=f"https://nvd.nist.gov/vuln/detail/{cve_id}",
        published_at=None,
        last_modified_at=None,
        raw_record_hash="0" * 64,
    )


def assessment(score: float = 9.8, severity: str = "critical", canonical: bool = True) -> CvssAssessmentRow:
    return CvssAssessmentRow(
        cvss_version="3.1",
        base_score=score,
        severity=severity,
        vector=None,
        source="nvd@nist.gov",
        assessment_type="Primary",
        is_canonical=canonical,
    )


class CatalogSchemaTests(unittest.TestCase):
    def setUp(self):
        # Use a fresh schema so prior rows cannot influence the constraint checks.
        self.engine = create_engine_for("sqlite://")
        init_db(self.engine)
        self.session = Session(self.engine)
        seed_supported_versions(self.session)

    def tearDown(self):
        self.session.close()
        self.engine.dispose()

    def test_creates_every_catalog_table(self):
        self.assertEqual(
            set(inspect(self.engine).get_table_names()),
            {
                "alembic_version",  # migration bookkeeping
                "dbms_product",
                "product_version",
                "source_snapshot",
                "ingestion_run",
                "ingestion_diagnostic",
                "cve",
                "cvss_assessment",
                "affected_version",
                "affected_cpe_match",
            },
        )

    def test_seeds_exactly_the_eight_srs_versions_and_is_repeatable(self):
        seed_supported_versions(self.session)
        rows = self.session.execute(
            select(DbmsProduct.name, ProductVersion.version).join(ProductVersion.product)
        ).all()
        expected = {(dbms.value, version) for dbms, versions in SUPPORTED_VERSIONS.items() for version in versions}
        self.assertEqual(len(rows), 8)
        self.assertEqual(set(rows), expected)

    def test_cve_id_is_unique(self):
        self.session.add_all([cve_row(), cve_row()])
        with self.assertRaises(IntegrityError):
            self.session.flush()

    def test_cvss_score_outside_zero_to_ten_is_rejected(self):
        cve = cve_row()
        cve.assessments.append(assessment(score=10.1))
        self.session.add(cve)
        with self.assertRaises(IntegrityError):
            self.session.flush()

    def test_only_one_canonical_assessment_per_cve(self):
        cve = cve_row()
        cve.assessments.extend([assessment(canonical=False), assessment(score=7.5, severity="high", canonical=False)])
        self.session.add(cve)
        self.session.flush()  # several non-canonical assessments are preserved for provenance
        cve.assessments.extend([assessment(), assessment(score=8.0, severity="high")])
        with self.assertRaises(IntegrityError):
            self.session.flush()

    def test_affected_version_link_is_unique_and_keeps_cpe_evidence(self):
        version = self.session.scalar(select(ProductVersion).where(ProductVersion.version == "7.0.0"))
        cve = cve_row()
        link = AffectedVersion(version=version)
        link.cpe_matches.append(
            AffectedCpeMatch(criteria="cpe:2.3:a:mongodb:mongodb:7.0.0:*:*:*:*:*:*:*", vulnerable=True)
        )
        cve.affected_versions.append(link)
        self.session.add(cve)
        self.session.flush()
        self.assertEqual(self.session.scalar(select(func.count()).select_from(AffectedCpeMatch)), 1)

        cve_pk, version_pk = cve.id, version.id
        self.session.expunge_all()  # test the database constraint, not the session's identity map
        self.session.add(AffectedVersion(cve_pk=cve_pk, version_pk=version_pk))
        with self.assertRaises(IntegrityError):
            self.session.flush()

    def test_link_to_unknown_version_violates_foreign_key(self):
        cve = cve_row()
        self.session.add(cve)
        self.session.flush()
        self.session.add(AffectedVersion(cve_pk=cve.id, version_pk=9999))
        with self.assertRaises(IntegrityError):
            self.session.flush()
