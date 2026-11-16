import json
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import Mock, patch

from sqlalchemy import select
from sqlalchemy.orm import Session

from cve_risk_catalog.db import IngestionRun, SourceSnapshot, create_engine_for, init_db, seed_supported_versions
from cve_risk_catalog.ingestion import IngestionService
from cve_risk_catalog.models import Dbms
from cve_risk_catalog.nvd_client import NvdClient, NvdClientError
from cve_risk_catalog.repository import CatalogRepository

FIXTURE = Path(__file__).parents[1] / "examples" / "nvd_cve_fixture.json"


class IngestionServiceTests(unittest.TestCase):
    def setUp(self):
        # Keep real SQLite transactions in these tests and substitute only the live data source.
        self.engine = create_engine_for("sqlite://")
        self.addCleanup(self.engine.dispose)
        init_db(self.engine)
        with Session(self.engine) as session, session.begin():
            seed_supported_versions(session)
        self.client = Mock(spec=NvdClient)
        self.service = IngestionService(self.engine, client=self.client)

    def test_fixture_import_is_idempotent_for_cves_and_links(self):
        first = self.service.ingest_fixture(FIXTURE, Dbms.CASSANDRA, "4.1.0")
        repeated = self.service.ingest_fixture(FIXTURE, Dbms.CASSANDRA, "4.1.0")

        # The MongoDB-only CVE is valid data that does not affect Cassandra: not applicable, not rejected.
        self.assertEqual((first.accepted, first.rejected, first.flagged, first.not_applicable), (1, 0, 0, 1))
        self.assertEqual(self.service.get_run(first.run_id).diagnostics, [])
        self.assertEqual((first.changes.inserted, first.changes.links_added), (1, 1))
        self.assertEqual((repeated.changes.unchanged, repeated.changes.links_added), (1, 0))
        self.assertEqual(self.service.get_run(repeated.run_id).duplicate_count, 1)
        with Session(self.engine) as session:
            records = CatalogRepository(session).all_affected()
        self.assertEqual([(record.cve_id, record.version) for record in records], [
            ("CVE-2024-00002", "4.1.0")
        ])
        self.client.iter_pages.assert_not_called()

    def test_live_pages_keep_provenance_and_exclude_ambiguous_and_malformed_entries(self):
        payload = json.loads(FIXTURE.read_text(encoding="utf-8"))
        valid = payload["vulnerabilities"][0]
        valid["cve"].pop("metrics")
        ambiguous = json.loads(json.dumps(valid))
        ambiguous["cve"]["id"] = "CVE-2024-00003"
        match = ambiguous["cve"]["configurations"][0]["nodes"][0]["cpeMatch"][0]
        match["criteria"] = match["criteria"].replace(":7.0.0:", ":-:")
        self.client.iter_pages.return_value = iter([
            {"timestamp": "2026-10-26T00:00:00", "vulnerabilities": [valid]},
            {"vulnerabilities": [ambiguous, {}, valid]},
        ])

        result = self.service.ingest_live(Dbms.MONGODB, "7.0.0")

        self.assertEqual((result.accepted, result.rejected, result.flagged), (1, 1, 1))
        run = self.service.get_run(result.run_id)
        self.assertEqual((run.status, run.processed_count, run.duplicate_count), ("succeeded", 4, 1))
        self.assertIsNotNone(run.finished_at)
        self.assertEqual([(item.record_number, item.status, item.cve_id) for item in run.diagnostics], [
            (2, "flagged", "CVE-2024-00003"), (3, "rejected", None),
        ])
        self.client.iter_pages.assert_called_once_with(Dbms.MONGODB, "7.0.0")
        with Session(self.engine) as session:
            (record,) = CatalogRepository(session).all_affected()
            snapshot = session.scalars(select(SourceSnapshot)).one()
            self.assertEqual(snapshot.nvd_timestamp, "2026-10-26T00:00:00")
            self.assertEqual(snapshot.source_kind, "nvd_api")
        self.assertEqual(record.cve_id, "CVE-2024-00001")
        self.assertIsNone(record.canonical_cvss)

    def test_late_retrieval_failure_preserves_catalog(self):
        self.service.ingest_fixture(FIXTURE, Dbms.CASSANDRA, "4.1.0")
        first_page = json.loads(FIXTURE.read_text(encoding="utf-8"))

        def interrupted_pages():
            with Session(self.engine) as session:
                run = session.scalars(select(IngestionRun).where(IngestionRun.status == "running")).one()
                self.assertIsNone(run.finished_at)
            yield first_page
            raise NvdClientError("NVD unavailable: sensitive detail")

        self.client.iter_pages.return_value = interrupted_pages()
        with self.assertRaises(NvdClientError):
            self.service.ingest_live(Dbms.MONGODB, "7.0.0")
        with Session(self.engine) as session:
            (record,) = CatalogRepository(session).all_affected()
            self.assertEqual(record.cve_id, "CVE-2024-00002")
            self.assertEqual(len(session.scalars(select(SourceSnapshot)).all()), 1)
            failed = session.scalars(select(IngestionRun).where(IngestionRun.status == "failed")).one()
            self.assertEqual(failed.accepted_count, 0)
            self.assertEqual(failed.processed_count, 2)
            self.assertEqual(failed.failure_reason, "NVD retrieval failed")
            self.assertIsNone(failed.snapshot_id)

    def test_invalid_fixture_envelope_creates_no_snapshot(self):
        with TemporaryDirectory() as directory:
            fixture = Path(directory) / "invalid.json"
            fixture.write_text('{"vulnerabilities": {}}', encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "vulnerabilities list"):
                self.service.ingest_fixture(fixture, Dbms.MONGODB, "7.0.0")
        with Session(self.engine) as session:
            self.assertIsNone(session.scalar(select(SourceSnapshot)))
            self.assertEqual(session.scalars(select(IngestionRun)).one().status, "failed")

    def test_catalog_write_failure_rolls_back_catalog_and_persists_failed_status(self):
        add_normalized = CatalogRepository.add_normalized

        def fail_after_write(repository, *args, **kwargs):
            # Finish the repository write first so this exercises rollback after a flush.
            add_normalized(repository, *args, **kwargs)
            raise RuntimeError("write failure")

        with patch.object(CatalogRepository, "add_normalized", fail_after_write):
            with self.assertRaisesRegex(RuntimeError, "write failure"):
                self.service.ingest_fixture(FIXTURE, Dbms.MONGODB, "7.0.0")
        with Session(self.engine) as session:
            self.assertEqual(CatalogRepository(session).all_affected(), ())
            self.assertIsNone(session.scalar(select(SourceSnapshot)))
            failed = session.scalars(select(IngestionRun)).one()
            self.assertEqual((failed.status, failed.failure_reason), ("failed", "Catalog transaction failed"))
