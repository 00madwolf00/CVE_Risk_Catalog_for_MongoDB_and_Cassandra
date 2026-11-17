import json
import unittest
from dataclasses import replace
from datetime import UTC, datetime
from pathlib import Path
from tempfile import TemporaryDirectory

from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from cve_risk_catalog.api import create_app
from cve_risk_catalog.db import create_engine_for, init_db, seed_supported_versions
from cve_risk_catalog.ingestion import IngestionService
from cve_risk_catalog.models import Dbms
from cve_risk_catalog.normalizer import normalize_nvd_cve
from cve_risk_catalog.report import build_report, render_text
from cve_risk_catalog.repository import CatalogRepository

FIXTURE = Path(__file__).parents[1] / "examples" / "nvd_cve_fixture.json"
NOW = datetime(2026, 11, 16, 12, 0, tzinfo=UTC)


class ReportTestCase(unittest.TestCase):
    """Fixture catalog: MongoDB 7.0.0 has one Critical (9.8); Cassandra 4.0.0 and 4.1.0 one High (8.7) each."""

    def setUp(self):
        # A file database, because TestClient serves requests on another thread.
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.engine = create_engine_for(f"sqlite:///{directory.name}/catalog.sqlite3")
        self.addCleanup(self.engine.dispose)
        init_db(self.engine)
        with Session(self.engine) as session, session.begin():
            seed_supported_versions(session)
        service = IngestionService(self.engine)
        service.ingest_fixture(FIXTURE, Dbms.MONGODB, "7.0.0")
        service.ingest_fixture(FIXTURE, Dbms.CASSANDRA, "4.0.0")
        service.ingest_fixture(FIXTURE, Dbms.CASSANDRA, "4.1.0")

    def report(self):
        with Session(self.engine) as session:
            return build_report(CatalogRepository(session), now=NOW)

    def rows(self, report):
        return {(row.dbms.value, row.version): row for row in report.rows}


class BuildReportTests(ReportTestCase):
    def test_report_covers_all_eight_versions_in_rank_order(self):
        report = self.report()
        self.assertEqual(len(report.rows), 8)
        self.assertEqual(
            [(row.rank, row.dbms.value, row.version) for row in report.rows[:3]],
            [(1, "mongodb", "7.0.0"), (2, "cassandra", "4.0.0"), (2, "cassandra", "4.1.0")],
        )
        # The five versions without scored CVEs follow, unranked.
        self.assertTrue(all(row.rank is None and not row.eligible for row in report.rows[3:]))
        self.assertEqual(report.generated_at, "2026-11-16T12:00:00+00:00")

    def test_rows_carry_req10_counts_and_weighted_average(self):
        mongodb = self.rows(self.report())[("mongodb", "7.0.0")]
        self.assertEqual(
            (mongodb.cve_total, mongodb.critical, mongodb.high, mongodb.medium, mongodb.low, mongodb.unscored),
            (1, 1, 0, 0, 0, 0),
        )
        self.assertAlmostEqual(mongodb.weighted_cvss, 9.8)

    def test_identical_versions_share_a_tied_rank(self):
        report = self.report()
        rows = self.rows(report)
        self.assertTrue(rows[("cassandra", "4.0.0")].tied and rows[("cassandra", "4.1.0")].tied)
        self.assertFalse(rows[("mongodb", "7.0.0")].tied)
        # Display order breaks the tie by DBMS and version; the report says it is a tie.
        self.assertEqual((report.least_vulnerable.version, report.least_vulnerable.tied), ("4.1.0", True))
        self.assertIn("tied with cassandra 4.0.0", render_text(report))

    def test_version_without_scored_cves_is_never_least_vulnerable(self):
        record = json.loads(FIXTURE.read_text(encoding="utf-8"))["vulnerabilities"][0]["cve"]
        unscored = replace(
            normalize_nvd_cve(record, dbms=Dbms.MONGODB, version="7.0.0"),
            cve_id="CVE-2024-00099", version="4.4.0", canonical_cvss=None,
        )
        with Session(self.engine) as session, session.begin():
            CatalogRepository(session).add_normalized([unscored])

        report = self.report()
        row = self.rows(report)[("mongodb", "4.4.0")]
        self.assertEqual((row.cve_total, row.unscored, row.rank, row.weighted_cvss), (1, 1, None, None))
        self.assertIn("none has a canonical CVSS", row.explanation)
        self.assertEqual(report.least_vulnerable.dbms, Dbms.CASSANDRA)

    def test_empty_catalog_names_no_most_or_least(self):
        engine = create_engine_for("sqlite://")
        self.addCleanup(engine.dispose)
        init_db(engine)
        with Session(engine) as session, session.begin():
            seed_supported_versions(session)
        with Session(engine) as session:
            report = build_report(CatalogRepository(session), now=NOW)
        self.assertEqual(len(report.rows), 8)
        self.assertIsNone(report.most_vulnerable)
        self.assertIsNone(report.least_vulnerable)
        self.assertIn("not determined", render_text(report))

    def test_each_version_reports_its_latest_snapshot(self):
        rows = self.rows(self.report())
        source = rows[("mongodb", "7.0.0")].source
        self.assertEqual((source.snapshot.source_kind, source.snapshot.source_ref), ("fixture", "nvd_cve_fixture.json"))
        self.assertIsNone(rows[("mongodb", "4.4.0")].source)

        self.assertIsNotNone(source.finished_at)


class RenderTextTests(ReportTestCase):
    def test_text_report_shows_req12_content(self):
        text = render_text(self.report())
        for version in ("4.4.0", "5.0.0", "6.0.0", "7.0.0", "3.0.0", "3.11.0", "4.1.0"):
            self.assertIn(version, text)
        self.assertIn("Most vulnerable:  mongodb 7.0.0 (1 Critical, 0 High, 0 Medium, 0 Low; weighted CVSS 9.80)", text)
        self.assertIn("Unscored", text)
        self.assertIn("2=", text)
        self.assertIn("fixture nvd_cve_fixture.json, retrieved", text)
        self.assertIn("mongodb 4.4.0: no successful ingestion recorded", text)
        self.assertIn("Weighted CVSS = sum(score x weight) / sum(weight)", text)


class ReportApiTests(ReportTestCase):
    def setUp(self):
        super().setUp()
        self.client = TestClient(create_app(self.engine))

    def test_json_report(self):
        response = self.client.get("/api/v1/report")
        self.assertEqual(response.status_code, 200)
        body = response.json()
        self.assertEqual(body["most_vulnerable"], {"dbms": "mongodb", "version": "7.0.0", "rank": 1, "tied": False})
        self.assertEqual(body["least_vulnerable"], {"dbms": "cassandra", "version": "4.1.0", "rank": 2, "tied": True})
        self.assertEqual(len(body["versions"]), 8)
        first = body["versions"][0]
        self.assertEqual((first["critical"], first["unscored"], first["weighted_cvss"]), (1, 0, 9.8))
        self.assertEqual(first["source"]["source_ref"], "nvd_cve_fixture.json")
        self.assertTrue(body["method"])

    def test_text_report(self):
        response = self.client.get("/api/v1/report/text")
        self.assertEqual(response.status_code, 200)
        self.assertTrue(response.headers["content-type"].startswith("text/plain"))
        self.assertIn("Most vulnerable:  mongodb 7.0.0", response.text)
