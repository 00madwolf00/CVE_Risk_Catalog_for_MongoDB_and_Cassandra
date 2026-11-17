"""SQLAlchemy relational schema for the CVE catalog (SQLite for local development)."""

from __future__ import annotations

from sqlalchemy import (
    Boolean,
    CheckConstraint,
    Engine,
    Float,
    ForeignKey,
    ForeignKeyConstraint,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
    create_engine,
    event,
    select,
    text,
)
from sqlalchemy.orm import DeclarativeBase, Mapped, Session, mapped_column, relationship

from .config import SUPPORTED_VERSIONS
from .models import Dbms, Severity

DEFAULT_DATABASE_URL = "sqlite:///cve_catalog.sqlite3"

# The documented CPE vendor/product pair for each DBMS (see normalizer._PRODUCTS).
CPE_PRODUCTS: dict[Dbms, tuple[str, str]] = {
    Dbms.MONGODB: ("mongodb", "mongodb"),
    Dbms.CASSANDRA: ("apache", "cassandra"),
}

_SEVERITIES = ", ".join(f"'{severity.value}'" for severity in Severity)


class Base(DeclarativeBase):
    pass


class DbmsProduct(Base):
    """A supported DBMS and the CPE identity used to confirm applicability."""

    __tablename__ = "dbms_product"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(32), unique=True)
    cpe_vendor: Mapped[str] = mapped_column(String(64))
    cpe_product: Mapped[str] = mapped_column(String(64))

    versions: Mapped[list[ProductVersion]] = relationship(back_populates="product")


class ProductVersion(Base):
    """One exact release from SRS Appendix B."""

    __tablename__ = "product_version"
    __table_args__ = (UniqueConstraint("product_id", "version"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    product_id: Mapped[int] = mapped_column(ForeignKey("dbms_product.id"))
    version: Mapped[str] = mapped_column(String(32))

    product: Mapped[DbmsProduct] = relationship(back_populates="versions")


class SourceSnapshot(Base):
    """Provenance for one retrieval: where NVD data came from and when."""

    __tablename__ = "source_snapshot"
    __table_args__ = (CheckConstraint("source_kind IN ('nvd_api', 'fixture')"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    source_kind: Mapped[str] = mapped_column(String(16))
    # The NVD request URL or the fixture path; never contains an API key.
    source_ref: Mapped[str] = mapped_column(String(512))
    retrieved_at: Mapped[str] = mapped_column(String(32))
    # The "timestamp" field NVD includes in each API response.
    nvd_timestamp: Mapped[str | None] = mapped_column(String(32))


class IngestionRun(Base):
    """Durable status and counts for one attempt to import a target version."""

    __tablename__ = "ingestion_run"
    __table_args__ = (CheckConstraint("status IN ('running', 'succeeded', 'failed')"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    dbms: Mapped[str] = mapped_column(String(32))
    version: Mapped[str] = mapped_column(String(32))
    source_kind: Mapped[str] = mapped_column(String(16))
    source_ref: Mapped[str] = mapped_column(String(512))
    # Only a successful catalog transaction attaches a snapshot to the run.
    snapshot_id: Mapped[int | None] = mapped_column(ForeignKey("source_snapshot.id"))
    started_at: Mapped[str] = mapped_column(String(32))
    finished_at: Mapped[str | None] = mapped_column(String(32))
    status: Mapped[str] = mapped_column(String(16), default="running")
    processed_count: Mapped[int] = mapped_column(default=0)
    accepted_count: Mapped[int] = mapped_column(default=0)
    duplicate_count: Mapped[int] = mapped_column(default=0)
    rejected_count: Mapped[int] = mapped_column(default=0)
    flagged_count: Mapped[int] = mapped_column(default=0)
    failure_reason: Mapped[str | None] = mapped_column(String(128))

    diagnostics: Mapped[list[IngestionDiagnostic]] = relationship(
        order_by="IngestionDiagnostic.record_number",
        cascade="all, delete-orphan",
    )


class IngestionDiagnostic(Base):
    """A rejected or ambiguous input record and its review reason."""

    __tablename__ = "ingestion_diagnostic"
    __table_args__ = (CheckConstraint("status IN ('rejected', 'flagged')"),)

    run_id: Mapped[int] = mapped_column(ForeignKey("ingestion_run.id"), primary_key=True)
    # Use the input position because a rejected record may have no usable CVE ID.
    record_number: Mapped[int] = mapped_column(primary_key=True)
    cve_id: Mapped[str | None] = mapped_column(String(32))
    status: Mapped[str] = mapped_column(String(16))
    reason: Mapped[str] = mapped_column(String(128))


class Cve(Base):
    """One NVD CVE record, stored once however many versions it affects."""

    __tablename__ = "cve"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    cve_id: Mapped[str] = mapped_column(String(32), unique=True)
    description: Mapped[str] = mapped_column(Text)
    nvd_url: Mapped[str] = mapped_column(String(256))
    published_at: Mapped[str | None] = mapped_column(String(32))
    last_modified_at: Mapped[str | None] = mapped_column(String(32))
    raw_record_hash: Mapped[str] = mapped_column(String(64))
    snapshot_id: Mapped[int | None] = mapped_column(ForeignKey("source_snapshot.id"))

    assessments: Mapped[list[CvssAssessmentRow]] = relationship(
        back_populates="cve", cascade="all, delete-orphan"
    )
    affected_versions: Mapped[list[AffectedVersion]] = relationship(
        back_populates="cve", cascade="all, delete-orphan"
    )
    snapshot: Mapped[SourceSnapshot | None] = relationship()


class CvssAssessmentRow(Base):
    """A CVSS assessment; exactly one per scored CVE is canonical. No row means unscored."""

    __tablename__ = "cvss_assessment"
    __table_args__ = (
        CheckConstraint("base_score >= 0.0 AND base_score <= 10.0"),
        CheckConstraint(f"severity IN ({_SEVERITIES})"),
        CheckConstraint("cvss_version IN ('4.0', '3.1', '3.0', '2.0')"),
        # Each CVE contributes at most one canonical score (SRS canonical CVSS selection).
        Index(
            "uq_cvss_assessment_canonical",
            "cve_pk",
            unique=True,
            sqlite_where=text("is_canonical = 1"),
        ),
        # Loading a CVE's assessments filters by cve_pk alone, which the partial
        # index above cannot serve.
        Index("ix_cvss_assessment_cve_pk", "cve_pk"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    cve_pk: Mapped[int] = mapped_column(ForeignKey("cve.id", ondelete="CASCADE"))
    cvss_version: Mapped[str] = mapped_column(String(8))
    base_score: Mapped[float] = mapped_column(Float)
    severity: Mapped[str] = mapped_column(String(16))
    vector: Mapped[str | None] = mapped_column(String(256))
    source: Mapped[str | None] = mapped_column(String(128))
    assessment_type: Mapped[str | None] = mapped_column(String(32))
    is_canonical: Mapped[bool] = mapped_column(Boolean, default=False)

    cve: Mapped[Cve] = relationship(back_populates="assessments")


class AffectedVersion(Base):
    """Many-to-many link: a CVE confirmed by CPE evidence to affect one exact version."""

    __tablename__ = "affected_version"
    __table_args__ = (
        # The primary key (cve_pk, version_pk) serves "versions of a CVE"; exact
        # version lookups need the reverse order.
        Index("ix_affected_version_version_pk", "version_pk", "cve_pk"),
    )

    cve_pk: Mapped[int] = mapped_column(ForeignKey("cve.id", ondelete="CASCADE"), primary_key=True)
    version_pk: Mapped[int] = mapped_column(ForeignKey("product_version.id"), primary_key=True)

    cve: Mapped[Cve] = relationship(back_populates="affected_versions")
    version: Mapped[ProductVersion] = relationship()
    cpe_matches: Mapped[list[AffectedCpeMatch]] = relationship(
        back_populates="affected_version", cascade="all, delete-orphan"
    )


class AffectedCpeMatch(Base):
    """The NVD CPE criterion that justified one affected-version link."""

    __tablename__ = "affected_cpe_match"
    __table_args__ = (
        ForeignKeyConstraint(
            ["cve_pk", "version_pk"],
            ["affected_version.cve_pk", "affected_version.version_pk"],
            ondelete="CASCADE",
        ),
        Index("ix_affected_cpe_match_link", "cve_pk", "version_pk"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    cve_pk: Mapped[int] = mapped_column(Integer)
    version_pk: Mapped[int] = mapped_column(Integer)
    criteria: Mapped[str] = mapped_column(String(256))
    vulnerable: Mapped[bool] = mapped_column(Boolean)
    version_start_including: Mapped[str | None] = mapped_column(String(32))
    version_start_excluding: Mapped[str | None] = mapped_column(String(32))
    version_end_including: Mapped[str | None] = mapped_column(String(32))
    version_end_excluding: Mapped[str | None] = mapped_column(String(32))

    affected_version: Mapped[AffectedVersion] = relationship(back_populates="cpe_matches")


def create_engine_for(url: str = DEFAULT_DATABASE_URL) -> Engine:
    """Create an engine; SQLite enforces foreign keys only when asked per connection."""
    engine = create_engine(url)
    if engine.dialect.name == "sqlite":
        event.listen(engine, "connect", _enable_sqlite_foreign_keys)
    return engine


def _enable_sqlite_foreign_keys(dbapi_connection, _connection_record) -> None:
    cursor = dbapi_connection.cursor()
    cursor.execute("PRAGMA foreign_keys=ON")
    cursor.close()


INITIAL_REVISION = "0001"


def alembic_config():
    """Alembic settings that locate the migrations inside this package."""
    from alembic.config import Config

    config = Config()
    config.set_main_option("script_location", "cve_risk_catalog:migrations")
    return config


def init_db(engine: Engine) -> None:
    """Upgrade the schema to the latest migration, creating it in an empty database.

    A catalog created before migrations existed (by ``create_all``) has tables but
    no ``alembic_version`` table. Its missing tables are added, it is marked as
    the initial revision, and later migrations then apply normally.
    """
    from alembic import command
    from sqlalchemy import inspect

    config = alembic_config()
    with engine.begin() as connection:
        config.attributes["connection"] = connection
        tables = set(inspect(connection).get_table_names())
        if tables and "alembic_version" not in tables:
            Base.metadata.create_all(connection)
            command.stamp(config, INITIAL_REVISION)
        command.upgrade(config, "head")


def seed_supported_versions(session: Session) -> None:
    """Insert the two DBMS products and their eight SRS versions; safe to run repeatedly."""
    for dbms, versions in SUPPORTED_VERSIONS.items():
        product = session.scalar(select(DbmsProduct).where(DbmsProduct.name == dbms.value))
        if product is None:
            vendor, cpe_product = CPE_PRODUCTS[dbms]
            product = DbmsProduct(name=dbms.value, cpe_vendor=vendor, cpe_product=cpe_product)
            session.add(product)
        existing = {item.version for item in product.versions}
        for version in versions:
            if version not in existing:
                product.versions.append(ProductVersion(version=version))
    session.flush()
