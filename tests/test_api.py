import json
import unittest
from dataclasses import replace
from pathlib import Path
from tempfile import TemporaryDirectory

from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from cve_risk_catalog.api import create_app
from cve_risk_catalog.db import create_engine_for, init_db, seed_supported_versions
from cve_risk_catalog.ingestion import IngestionService
from cve_risk_catalog.models import Dbms
from cve_risk_catalog.normalizer import normalize_nvd_cve
from cve_risk_catalog.repository import CatalogRepository

FIXTURE = Path(__file__).parents[1] / "examples" / "nvd_cve_fixture.json"
CVES = "/api/v1/dbms/{dbms}/versions/{version}/cves"


class VersionLookupApiTests(unittest.TestCase):
    def setUp(self):
        # A file database: TestClient serves requests on another thread, and an
        # in-memory SQLite database is private to one connection.
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.engine = create_engine_for(f"sqlite:///{directory.name}/catalog.sqlite3")
        self.addCleanup(self.engine.dispose)
        init_db(self.engine)
        with Session(self.engine) as session, session.begin():
            seed_supported_versions(session)
        service = IngestionService(self.engine)
        # CVE-2024-00001 affects MongoDB 7.0.0; CVE-2024-00002 affects Cassandra 4.0.0 and 4.1.0.
        service.ingest_fixture(FIXTURE, Dbms.MONGODB, "7.0.0")
        service.ingest_fixture(FIXTURE, Dbms.CASSANDRA, "3.0.0")
        self.client = TestClient(create_app(self.engine))

    def get(self, dbms, version, **params):
        return self.client.get(CVES.format(dbms=dbms, version=version), params=params)

    def assert_error(self, response, status, code):
        self.assertEqual(response.status_code, status, response.text)
        self.assertEqual(response.json()["error"]["code"], code)

    def test_lookup_returns_every_req7_field(self):
        response = self.get("mongodb", "7.0.0")
        self.assertEqual(response.status_code, 200)
        body = response.json()
        self.assertEqual((body["dbms"], body["version"], body["count"]), ("mongodb", "7.0.0", 1))
        (cve,) = body["results"]
        self.assertEqual(cve["cve_id"], "CVE-2024-00001")
        self.assertEqual(cve["description"], "Fixture vulnerability affecting MongoDB 7.0.0.")
        self.assertEqual(
            cve["cvss"],
            {"score": 9.8, "severity": "critical", "cvss_version": "3.1",
             "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "source": "nvd@nist.gov"},
        )
        self.assertEqual((cve["affected_dbms"], cve["affected_version"]), ("mongodb", "7.0.0"))
        self.assertEqual(cve["cpe_evidence"][0]["criteria"], "cpe:2.3:a:mongodb:mongodb:7.0.0:*:*:*:*:*:*:*")
        provenance = cve["provenance"]
        self.assertEqual(provenance["nvd_url"], "https://nvd.nist.gov/vuln/detail/CVE-2024-00001")
        self.assertEqual((provenance["source_kind"], provenance["source_ref"]), ("fixture", "nvd_cve_fixture.json"))
        self.assertIsNotNone(provenance["retrieved_at"])

    def test_ingested_version_without_matches_is_a_successful_empty_result(self):
        response = self.get("cassandra", "3.0.0")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["results"], [])

    def test_version_never_ingested_is_catalog_unavailable(self):
        self.assert_error(self.get("mongodb", "4.4.0"), 503, "catalog_unavailable")

    def test_unsupported_dbms_and_version_are_distinguished(self):
        self.assert_error(self.get("redis", "7.0.0"), 404, "unsupported_dbms")
        self.assert_error(self.get("mongodb", "7.0.1"), 404, "unsupported_version")

    def test_invalid_filters_are_invalid_requests(self):
        self.assert_error(self.get("mongodb", "7.0.0", severity="extreme"), 422, "invalid_request")
        self.assert_error(self.get("mongodb", "7.0.0", source="website"), 422, "invalid_request")
        self.assert_error(self.get("mongodb", "7.0.0", cve_id="not-a-cve"), 422, "invalid_request")

    def test_req8_filters(self):
        def ids(**params):
            return [item["cve_id"] for item in self.get("mongodb", "7.0.0", **params).json()["results"]]

        self.assertEqual(ids(severity="critical"), ["CVE-2024-00001"])
        self.assertEqual(ids(severity="high"), [])
        self.assertEqual(ids(cve_id="cve-2024-00001"), ["CVE-2024-00001"])
        self.assertEqual(ids(cve_id="CVE-2024-99999"), [])
        self.assertEqual(ids(source="fixture"), ["CVE-2024-00001"])
        self.assertEqual(ids(source="nvd_api"), [])
        # DBMS names are case-insensitive in the path.
        self.assertEqual(self.get("MongoDB", "7.0.0").status_code, 200)

    def test_unscored_cve_is_null_never_zero(self):
        record = json.loads(FIXTURE.read_text(encoding="utf-8"))["vulnerabilities"][0]["cve"]
        unscored = replace(
            normalize_nvd_cve(record, dbms=Dbms.MONGODB, version="7.0.0"),
            cve_id="CVE-2024-00099", canonical_cvss=None,
        )
        with Session(self.engine) as session, session.begin():
            CatalogRepository(session).add_normalized([unscored])

        response = self.get("mongodb", "7.0.0", severity="unscored")
        (cve,) = response.json()["results"]
        self.assertEqual(cve["cve_id"], "CVE-2024-00099")
        self.assertIsNone(cve["cvss"])

    def test_supported_versions_lists_the_eight_srs_targets(self):
        body = self.client.get("/api/v1/versions").json()
        self.assertEqual(
            {(item["dbms"], version) for item in body for version in item["versions"]},
            {("mongodb", v) for v in ("4.4.0", "5.0.0", "6.0.0", "7.0.0")}
            | {("cassandra", v) for v in ("3.0.0", "3.11.0", "4.0.0", "4.1.0")},
        )

    def test_database_failure_is_reported_without_internal_details(self):
        broken = create_engine_for("sqlite:////nonexistent-directory/catalog.sqlite3")
        self.addCleanup(broken.dispose)
        response = TestClient(create_app(broken)).get(CVES.format(dbms="mongodb", version="7.0.0"))
        self.assert_error(response, 503, "catalog_unavailable")
        self.assertNotIn("nonexistent-directory", response.text)
