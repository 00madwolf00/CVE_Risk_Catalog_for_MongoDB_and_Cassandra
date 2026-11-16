import unittest

from alembic import command
from alembic.autogenerate import compare_metadata
from alembic.migration import MigrationContext
from alembic.script import ScriptDirectory
from sqlalchemy import inspect, select, text
from sqlalchemy.orm import Session

from cve_risk_catalog.db import (
    INITIAL_REVISION,
    Base,
    DbmsProduct,
    IngestionDiagnostic,
    IngestionRun,
    alembic_config,
    create_engine_for,
    init_db,
    seed_supported_versions,
)


class MigrationTests(unittest.TestCase):
    def setUp(self):
        self.engine = create_engine_for("sqlite://")
        self.addCleanup(self.engine.dispose)

    def revision(self):
        with self.engine.connect() as connection:
            return MigrationContext.configure(connection).get_current_revision()

    def test_migrations_match_the_models(self):
        """Fails when a model changes without a new migration (alembic revision --autogenerate)."""
        init_db(self.engine)
        with self.engine.connect() as connection:
            differences = compare_metadata(MigrationContext.configure(connection), Base.metadata)
        self.assertEqual(differences, [])

    def test_history_is_linear(self):
        heads = ScriptDirectory.from_config(alembic_config()).get_heads()
        self.assertEqual(len(heads), 1, f"Merge the migration branches: {heads}")

    def test_init_db_is_repeatable(self):
        init_db(self.engine)
        head = self.revision()
        init_db(self.engine)
        self.assertEqual(self.revision(), head)

    def test_catalog_created_before_migrations_is_adopted_with_its_data(self):
        # An older catalog: create_all without the ingestion tables, and no alembic_version.
        legacy = [table for name, table in Base.metadata.tables.items()
                  if name not in {IngestionRun.__tablename__, IngestionDiagnostic.__tablename__}]
        Base.metadata.create_all(self.engine, tables=legacy)
        with Session(self.engine) as session, session.begin():
            seed_supported_versions(session)

        init_db(self.engine)

        tables = set(inspect(self.engine).get_table_names())
        self.assertTrue({"ingestion_run", "ingestion_diagnostic", "alembic_version"} <= tables)
        self.assertEqual(self.revision(), INITIAL_REVISION)
        with Session(self.engine) as session:
            self.assertEqual(sorted(session.scalars(select(DbmsProduct.name))), ["cassandra", "mongodb"])

    def test_downgrade_and_upgrade_round_trip(self):
        init_db(self.engine)
        config = alembic_config()
        with self.engine.begin() as connection:
            config.attributes["connection"] = connection
            command.downgrade(config, "base")
            remaining = set(inspect(connection).get_table_names())
            self.assertEqual(remaining, {"alembic_version"})
            command.upgrade(config, "head")
            self.assertEqual(connection.execute(text("SELECT count(*) FROM cve")).scalar(), 0)
