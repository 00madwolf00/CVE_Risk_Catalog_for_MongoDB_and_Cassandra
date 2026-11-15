import time
import unittest

from sqlalchemy import event
from sqlalchemy.orm import Session

from cve_risk_catalog.db import create_engine_for, init_db, seed_supported_versions
from cve_risk_catalog.models import CpeMatch, CvssAssessment, Dbms, NormalizedCve, Severity
from cve_risk_catalog.ranking import build_comparison_report
from cve_risk_catalog.repository import CatalogRepository


CVE_COUNT = 2000


def synthetic_cve(index: int) -> NormalizedCve:
    score = (7.5, 9.8, 5.3)[index % 3]
    severity = (Severity.HIGH, Severity.CRITICAL, Severity.MEDIUM)[index % 3]
    return NormalizedCve(
        cve_id=f"CVE-2024-{10000 + index}",
        dbms=Dbms.MONGODB,
        version="7.0.0",
        description="synthetic benchmark CVE",
        canonical_cvss=CvssAssessment("3.1", score, severity, None, "nvd@nist.gov", "Primary"),
        cpe_matches=(CpeMatch("cpe:2.3:a:mongodb:mongodb:7.0.0:*:*:*:*:*:*:*", True),),
        nvd_url=f"https://nvd.nist.gov/vuln/detail/CVE-2024-{10000 + index}",
        published_at=None,
        last_modified_at=None,
        raw_record_hash=f"{index:064d}",
    )


class ExactVersionLookupPerformanceTests(unittest.TestCase):
    """Benchmark on a catalog far larger than the real NVD data (215 links)."""

    @classmethod
    def setUpClass(cls):
        # Seed once so the timed checks measure reads without including catalog setup.
        cls.engine = create_engine_for("sqlite://")
        init_db(cls.engine)
        cls.session = Session(cls.engine)
        seed_supported_versions(cls.session)
        cls.repository = CatalogRepository(cls.session)
        cls.repository.add_normalized(synthetic_cve(index) for index in range(CVE_COUNT))
        cls.session.commit()

    @classmethod
    def tearDownClass(cls):
        cls.session.close()
        cls.engine.dispose()

    def setUp(self):
        self.session.expire_all()  # measure database reads, not the session cache

    def capture_sql(self, action):
        statements: list[tuple[str, object]] = []

        def record(conn, cursor, statement, parameters, context, executemany):
            statements.append((statement, parameters))

        event.listen(self.engine, "before_cursor_execute", record)
        try:
            result = action()
        finally:
            event.remove(self.engine, "before_cursor_execute", record)
        return result, statements

    def test_exact_version_lookup_uses_the_version_index(self):
        # Explain the actual query and parameters used by the repository.
        _, statements = self.capture_sql(lambda: self.repository.cves_for_version(Dbms.MONGODB, "7.0.0"))
        statement, parameters = next(
            (sql, params) for sql, params in statements if "FROM affected_version JOIN cve" in sql
        )
        with self.engine.connect() as connection:
            plan = " ".join(row[3] for row in connection.exec_driver_sql(f"EXPLAIN QUERY PLAN {statement}", parameters))
        self.assertIn("ix_affected_version_version_pk", plan)

    def test_lookup_query_count_does_not_grow_with_each_cve(self):
        results, statements = self.capture_sql(lambda: self.repository.cves_for_version(Dbms.MONGODB, "7.0.0"))
        self.assertEqual(len(results), CVE_COUNT)
        # Eager loading fetches related rows in batches; lazy loading would issue
        # about three queries per CVE (over 6,000 here).
        self.assertLess(len(statements), 50)

    def test_lookup_and_report_meet_the_srs_two_second_budget(self):
        # SRS performance requirement: exact-version lookup and full ranking report
        # each complete within two seconds.  The margin here is very large.
        start = time.perf_counter()
        self.repository.cves_for_version(Dbms.MONGODB, "7.0.0")
        lookup_seconds = time.perf_counter() - start

        start = time.perf_counter()
        report = build_comparison_report(self.repository.all_affected())
        report_seconds = time.perf_counter() - start

        self.assertEqual(report.most_vulnerable.version, "7.0.0")
        self.assertLess(lookup_seconds, 2.0)
        self.assertLess(report_seconds, 2.0)
