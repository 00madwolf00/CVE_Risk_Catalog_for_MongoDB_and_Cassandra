"""End-to-end check of the eight-version comparison, driven only through the HTTP API.

examples/eight_version_fixture.json is designed so every SRS ranking rule is
exercised; see the expected table below.
"""

import time
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from cve_risk_catalog.api import create_app
from cve_risk_catalog.config import SUPPORTED_VERSIONS
from cve_risk_catalog.db import create_engine_for, init_db, seed_supported_versions

EXAMPLES = Path(__file__).parents[1] / "examples"
FIXTURE = "eight_version_fixture.json"
OPERATOR = {"X-Operator-Token": "e2e-token"}

# (rank, tied, critical, high, medium, low, unscored, weighted CVSS) in report order.
EXPECTED_REPORT = [
    ("mongodb", "7.0.0", 1, False, 2, 1, 0, 0, 0, 8.9625),  # most Critical CVEs
    ("mongodb", "6.0.0", 2, False, 1, 2, 0, 0, 0, 8.8571),  # fewer Criticals than 7.0.0 outweighs more Highs
    ("mongodb", "5.0.0", 3, False, 1, 1, 1, 0, 0, 8.5667),  # same counts as 4.4.0: higher weighted
    ("mongodb", "4.4.0", 4, False, 1, 1, 1, 0, 0, 7.9000),  #   CVSS ranks it more vulnerable
    ("cassandra", "4.0.0", 5, True, 0, 1, 1, 1, 0, 5.5000),  # exact tie: shared rank
    ("cassandra", "4.1.0", 5, True, 0, 1, 1, 1, 1, 5.5000),  # unscored CVE excluded from the average
    ("cassandra", "3.11.0", 7, False, 0, 0, 1, 0, 0, 5.0000),  # least vulnerable
    ("cassandra", "3.0.0", None, False, 0, 0, 0, 0, 1, None),  # unscored only: never least
]

# Per-run counts for one ingestion: (accepted, flagged, rejected); 15 records each run.
EXPECTED_RUNS = {
    ("mongodb", "4.4.0"): (3, 1, 1),
    ("mongodb", "5.0.0"): (3, 1, 1),
    ("mongodb", "6.0.0"): (3, 1, 1),
    ("mongodb", "7.0.0"): (3, 1, 1),  # CVE-2099-0009 has a '-' version: flagged for every MongoDB target
    ("cassandra", "3.0.0"): (1, 0, 1),
    ("cassandra", "3.11.0"): (1, 0, 1),
    ("cassandra", "4.0.0"): (3, 1, 1),  # CVE-2099-0014 names only 4.0.0:beta1: flagged
    ("cassandra", "4.1.0"): (4, 0, 1),
}


class EightVersionEndToEndTests(unittest.TestCase):
    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        engine = create_engine_for(f"sqlite:///{directory.name}/catalog.sqlite3")
        self.addCleanup(engine.dispose)
        init_db(engine)
        with Session(engine) as session, session.begin():
            seed_supported_versions(session)
        self.client = TestClient(create_app(engine, operator_token=OPERATOR["X-Operator-Token"], fixture_dir=EXAMPLES))

    def ingest_all(self):
        runs = {}
        for dbms, versions in SUPPORTED_VERSIONS.items():
            for version in versions:
                started = self.client.post(
                    "/api/v1/ingestions", headers=OPERATOR,
                    json={"dbms": dbms.value, "version": version, "source": "fixture", "fixture": FIXTURE},
                )
                self.assertEqual(started.status_code, 202, started.text)
                runs[(dbms.value, version)] = self.client.get(started.headers["Location"]).json()
        return runs

    def test_eight_version_comparison(self):
        runs = self.ingest_all()

        for target, (accepted, flagged, rejected) in EXPECTED_RUNS.items():
            with self.subTest(run=target):
                run = runs[target]
                self.assertEqual(run["status"], "succeeded")
                self.assertEqual((run["processed"], run["accepted"], run["flagged"], run["rejected"]),
                                 (15, accepted, flagged, rejected))
                # The review list holds only flagged and invalid records, never other versions' CVEs.
                self.assertEqual(len(run["diagnostics"]), flagged + rejected)

        lookup = self.client.get("/api/v1/dbms/cassandra/versions/4.1.0/cves").json()
        self.assertEqual([item["cve_id"] for item in lookup["results"]],
                         ["CVE-2099-0010", "CVE-2099-0011", "CVE-2099-0012", "CVE-2099-0013"])
        self.assertIsNone(lookup["results"][3]["cvss"])  # unscored is null, never 0

        started = time.perf_counter()
        report = self.client.get("/api/v1/report").json()
        self.assertLess(time.perf_counter() - started, 2.0)  # SRS performance budget

        actual = [
            (row["dbms"], row["version"], row["rank"], row["tied"], row["critical"], row["high"], row["medium"],
             row["low"], row["unscored"], None if row["weighted_cvss"] is None else round(row["weighted_cvss"], 4))
            for row in report["versions"]
        ]
        self.assertEqual(actual, EXPECTED_REPORT)
        self.assertEqual(report["most_vulnerable"], {"dbms": "mongodb", "version": "7.0.0", "rank": 1, "tied": False})
        self.assertEqual(report["least_vulnerable"],
                         {"dbms": "cassandra", "version": "3.11.0", "rank": 7, "tied": False})
        self.assertTrue(all(row["source"]["nvd_timestamp"] == "2026-11-16T00:00:00.000"
                            for row in report["versions"]))

        text = self.client.get("/api/v1/report/text").text
        self.assertIn("Least vulnerable: cassandra 3.11.0", text)
        self.assertIn("5=", text)
        self.assertIn("cassandra 3.0.0: 1 CPE-confirmed CVE(s), but none has a canonical CVSS", text)

    def test_reingesting_every_version_leaves_the_report_unchanged(self):
        self.ingest_all()
        first = self.client.get("/api/v1/report").json()
        runs = self.ingest_all()
        second = self.client.get("/api/v1/report").json()

        def comparable(report):
            # Generation and retrieval times differ between runs; the analysis must not.
            return [{key: value for key, value in row.items() if key != "source"} for row in report["versions"]]

        self.assertEqual(comparable(second), comparable(first))
        for target, (accepted, _, _) in EXPECTED_RUNS.items():
            with self.subTest(run=target):
                self.assertEqual(runs[target]["duplicate"], accepted)
