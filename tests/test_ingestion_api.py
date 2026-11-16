import json
import shutil
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import Mock

from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from cve_risk_catalog.api import create_app
from cve_risk_catalog.db import create_engine_for, init_db, seed_supported_versions
from cve_risk_catalog.models import Dbms
from cve_risk_catalog.nvd_client import NvdClient, NvdClientError

FIXTURE = Path(__file__).parents[1] / "examples" / "nvd_cve_fixture.json"
TOKEN = "test-operator-token"
OPERATOR = {"X-Operator-Token": TOKEN}


class IngestionApiTests(unittest.TestCase):
    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        root = Path(directory.name)
        self.engine = create_engine_for(f"sqlite:///{root}/catalog.sqlite3")
        self.addCleanup(self.engine.dispose)
        init_db(self.engine)
        with Session(self.engine) as session, session.begin():
            seed_supported_versions(session)
        self.fixture_dir = root / "fixtures"
        self.fixture_dir.mkdir()
        shutil.copy(FIXTURE, self.fixture_dir / "sample.json")
        # A file next to the fixture directory that a path-traversal request would try to read.
        (root / "secret.json").write_text("{}", encoding="utf-8")
        self.nvd = Mock(spec=NvdClient)
        self.client = TestClient(create_app(
            self.engine, operator_token=TOKEN, fixture_dir=self.fixture_dir, nvd_client=self.nvd
        ))

    def start(self, headers=OPERATOR, **body):
        return self.client.post("/api/v1/ingestions", json=body, headers=headers)

    def assert_error(self, response, status, code):
        self.assertEqual(response.status_code, status, response.text)
        self.assertEqual(response.json()["error"]["code"], code)

    def test_fixture_ingestion_runs_in_background_and_reports_status(self):
        response = self.start(dbms="mongodb", version="7.0.0", source="fixture", fixture="sample.json")

        self.assertEqual(response.status_code, 202, response.text)
        started = response.json()
        # The response is the run as recorded before the import began.
        self.assertEqual((started["status"], started["source_kind"], started["source_ref"]),
                         ("running", "fixture", "sample.json"))
        location = response.headers["Location"]
        self.assertEqual(location, f"/api/v1/ingestions/{started['id']}")

        # TestClient finishes background tasks before returning, so the run is complete here.
        run = self.client.get(location).json()
        self.assertEqual((run["status"], run["accepted"], run["processed"]), ("succeeded", 1, 2))
        self.assertIsNotNone(run["finished_at"])
        # The imported CVE is now visible through the lookup endpoint.
        lookup = self.client.get("/api/v1/dbms/mongodb/versions/7.0.0/cves").json()
        self.assertEqual([item["cve_id"] for item in lookup["results"]], ["CVE-2024-00001"])

    def test_live_ingestion_uses_the_nvd_client(self):
        page = json.loads(FIXTURE.read_text(encoding="utf-8"))
        self.nvd.iter_pages.return_value = iter([page])

        response = self.start(dbms="cassandra", version="4.1.0")

        self.assertEqual(response.status_code, 202, response.text)
        self.nvd.iter_pages.assert_called_once_with(Dbms.CASSANDRA, "4.1.0")
        run = self.client.get(response.headers["Location"]).json()
        self.assertEqual((run["status"], run["source_kind"], run["accepted"]), ("succeeded", "nvd_api", 1))

    def test_failed_retrieval_is_recorded_without_provider_details(self):
        self.nvd.iter_pages.side_effect = NvdClientError("upstream said: internal detail")

        response = self.start(dbms="mongodb", version="7.0.0")

        self.assertEqual(response.status_code, 202)
        run = self.client.get(response.headers["Location"]).json()
        self.assertEqual((run["status"], run["failure_reason"]), ("failed", "NVD retrieval failed"))
        self.assertNotIn("internal detail", json.dumps(run))
        # The server keeps serving after a failed background task.
        self.assertEqual(self.client.get("/api/v1/versions").status_code, 200)

    def test_starting_requires_a_valid_operator_token(self):
        body = {"dbms": "mongodb", "version": "7.0.0"}
        self.assert_error(self.start(headers={}, **body), 401, "unauthorized")
        self.assert_error(self.start(headers={"X-Operator-Token": "wrong"}, **body), 401, "unauthorized")
        self.nvd.iter_pages.assert_not_called()
        self.assertEqual(self.client.get("/api/v1/ingestions").json(), [])

    def test_ingestion_is_disabled_without_a_configured_token(self):
        client = TestClient(create_app(self.engine, operator_token="", fixture_dir=self.fixture_dir, nvd_client=self.nvd))
        response = client.post("/api/v1/ingestions", json={"dbms": "mongodb", "version": "7.0.0"}, headers=OPERATOR)
        self.assert_error(response, 403, "ingestion_disabled")
        # Read-only endpoints need no token.
        self.assertEqual(client.get("/api/v1/ingestions").status_code, 200)

    def test_fixture_name_cannot_leave_the_fixture_directory(self):
        for name in ("../secret.json", "fixtures/sample.json", "/etc/passwd", ".hidden.json", "sample.txt"):
            with self.subTest(name=name):
                response = self.start(dbms="mongodb", version="7.0.0", source="fixture", fixture=name)
                self.assert_error(response, 422, "invalid_request")
        missing = self.start(dbms="mongodb", version="7.0.0", source="fixture", fixture="missing.json")
        self.assert_error(missing, 404, "fixture_not_found")
        self.assertNotIn(str(self.fixture_dir), missing.text)

    def test_invalid_requests_are_rejected_before_a_run_is_recorded(self):
        self.assert_error(self.start(dbms="mongodb", version="7.0.0", source="fixture"), 422, "invalid_request")
        self.assert_error(self.start(dbms="mongodb", version="7.0.0", fixture="sample.json"), 422, "invalid_request")
        self.assert_error(self.start(dbms="mongodb", version="7.0.0", extra=1), 422, "invalid_request")
        self.assert_error(self.start(dbms="mongodb", version="7.0.1"), 404, "unsupported_version")
        self.assert_error(self.start(dbms="redis", version="7.0.0"), 404, "unsupported_dbms")
        self.assertEqual(self.client.get("/api/v1/ingestions").json(), [])

    def test_unknown_run_is_not_found(self):
        self.assert_error(self.client.get("/api/v1/ingestions/999"), 404, "run_not_found")

    def test_runs_are_listed_newest_first(self):
        first = self.start(dbms="mongodb", version="7.0.0", source="fixture", fixture="sample.json").json()
        second = self.start(dbms="cassandra", version="4.1.0", source="fixture", fixture="sample.json").json()
        runs = self.client.get("/api/v1/ingestions", params={"limit": 1}).json()
        self.assertEqual([run["id"] for run in runs], [second["id"]])
        self.assertLess(first["id"], second["id"])
        self.assertNotIn("diagnostics", runs[0])
