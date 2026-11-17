"""Alembic environment for the CVE catalog.

``db.init_db`` runs migrations programmatically and passes its own connection
in ``config.attributes["connection"]``. From the command line (``alembic
upgrade head``), the URL comes from CVE_CATALOG_DATABASE_URL.
"""

from __future__ import annotations

import os
from logging.config import fileConfig

from alembic import context
from sqlalchemy.engine import Connection

from cve_risk_catalog.db import DEFAULT_DATABASE_URL, Base, create_engine_for

config = context.config
if config.config_file_name is not None:
    # Command-line runs read logging settings from alembic.ini; init_db has no file.
    fileConfig(config.config_file_name, disable_existing_loggers=False)
target_metadata = Base.metadata


def run_migrations(connection: Connection) -> None:
    # Batch mode lets later migrations alter SQLite tables (SQLite has limited ALTER TABLE).
    context.configure(connection=connection, target_metadata=target_metadata, render_as_batch=True)
    with context.begin_transaction():
        context.run_migrations()


if context.is_offline_mode():
    raise SystemExit("Offline (--sql) migrations are not supported; run against a database.")

connection = config.attributes.get("connection")
if connection is not None:
    run_migrations(connection)
else:
    engine = create_engine_for(os.environ.get("CVE_CATALOG_DATABASE_URL", DEFAULT_DATABASE_URL))
    try:
        with engine.begin() as connection:
            run_migrations(connection)
    finally:
        engine.dispose()
