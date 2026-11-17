"""Versioned HTTP JSON API: ingestion, run status, CVE lookup, and the comparison report.

Run locally with ``uvicorn --factory cve_risk_catalog.api:create_app``.
Settings come from the environment:

- ``CVE_CATALOG_DATABASE_URL``: catalog database (default: the local SQLite file).
- ``CVE_CATALOG_OPERATOR_TOKEN``: required in the ``X-Operator-Token`` header to
  start an ingestion. When unset, starting an ingestion is disabled; every
  read-only endpoint stays open.
- ``CVE_CATALOG_FIXTURE_DIR``: the only directory fixture ingestion may read
  (default ``data/nvd``).

Every error response has the same shape,
``{"error": {"code": ..., "message": ...}}``, so clients can tell apart the
outcomes required by SRS REQ-9:

=====================  ======  =============================================
Outcome                Status  Code
=====================  ======  =============================================
CVEs found             200     (results list)
No matching CVEs       200     (empty results list)
Invalid request        422     ``invalid_request``
Unsupported DBMS       404     ``unsupported_dbms``
Unsupported version    404     ``unsupported_version``
Catalog unavailable    503     ``catalog_unavailable``
Missing/wrong token    401     ``unauthorized``
Ingestion disabled     403     ``ingestion_disabled``
Unknown run            404     ``run_not_found``
Unknown fixture file   404     ``fixture_not_found``
=====================  ======  =============================================
"""

from __future__ import annotations

import hmac
import logging
import os
import re
from collections.abc import Iterator
from pathlib import Path
from typing import Annotated, Literal

from fastapi import BackgroundTasks, Depends, FastAPI, Header, Query, Request, Response
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse, PlainTextResponse
from pydantic import BaseModel, ConfigDict
from sqlalchemy import Engine, select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session, selectinload

from .config import SUPPORTED_VERSIONS
from .db import DEFAULT_DATABASE_URL, IngestionRun, create_engine_for, init_db, seed_supported_versions
from .ingestion import IngestionService, PreparedIngestion
from .models import Dbms, Severity
from .nvd_client import NvdClient
from .report import METHOD_NOTES, ComparisonReport, VersionReportRow, build_report, render_text
from .repository import CatalogEntry, CatalogRepository

API_PREFIX = "/api/v1"
DEFAULT_FIXTURE_DIR = "data/nvd"
logger = logging.getLogger(__name__)
_CVE_ID = re.compile(r"^CVE-\d{4}-\d{4,}$", re.IGNORECASE)


class ApiError(Exception):
    """An expected failure that maps to one documented status code and error code."""

    def __init__(self, status_code: int, code: str, message: str) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.code = code
        self.message = message


# ---------- response schemas ----------

class CvssOut(BaseModel):
    score: float
    severity: Severity
    cvss_version: str
    vector: str | None
    source: str | None


class CpeEvidenceOut(BaseModel):
    criteria: str
    version_start_including: str | None
    version_start_excluding: str | None
    version_end_including: str | None
    version_end_excluding: str | None


class ProvenanceOut(BaseModel):
    nvd_url: str
    source_kind: str | None
    source_ref: str | None
    retrieved_at: str | None
    nvd_timestamp: str | None


class CveOut(BaseModel):
    cve_id: str
    description: str
    # None means NVD supplied no CVSS score; it is never reported as zero.
    cvss: CvssOut | None
    affected_dbms: Dbms
    affected_version: str
    cpe_evidence: list[CpeEvidenceOut]
    published_at: str | None
    last_modified_at: str | None
    provenance: ProvenanceOut


class VersionCvesOut(BaseModel):
    dbms: Dbms
    version: str
    count: int
    results: list[CveOut]


class SupportedVersionsOut(BaseModel):
    dbms: Dbms
    versions: list[str]


class VersionSourceOut(BaseModel):
    source_kind: str
    source_ref: str
    retrieved_at: str
    nvd_timestamp: str | None
    flagged_for_review: int


class VersionReportOut(BaseModel):
    dbms: Dbms
    version: str
    cve_total: int
    critical: int
    high: int
    medium: int
    low: int
    unscored: int
    weighted_cvss: float | None
    # None when the version has no scored CVEs and is excluded from the ranking.
    rank: int | None
    tied: bool
    eligible: bool
    explanation: str
    source: VersionSourceOut | None


class VersionRefOut(BaseModel):
    dbms: Dbms
    version: str
    rank: int
    tied: bool


class ComparisonReportOut(BaseModel):
    generated_at: str
    most_vulnerable: VersionRefOut | None
    least_vulnerable: VersionRefOut | None
    versions: list[VersionReportOut]
    method: list[str]


class IngestionRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    dbms: str
    version: str
    source: Literal["nvd_api", "fixture"] = "nvd_api"
    # A file name inside CVE_CATALOG_FIXTURE_DIR; required when source is "fixture".
    fixture: str | None = None


class IngestionRunSummaryOut(BaseModel):
    id: int
    dbms: str
    version: str
    source_kind: str
    source_ref: str
    status: Literal["running", "succeeded", "failed"]
    started_at: str
    finished_at: str | None
    processed: int
    accepted: int
    duplicate: int
    rejected: int
    flagged: int
    failure_reason: str | None


class DiagnosticOut(BaseModel):
    record_number: int
    cve_id: str | None
    status: Literal["rejected", "flagged"]
    reason: str


class IngestionRunOut(IngestionRunSummaryOut):
    diagnostics: list[DiagnosticOut]


def get_session(request: Request) -> Iterator[Session]:
    """One session per request, on the engine the app was created with."""
    with Session(request.app.state.engine) as session:
        yield session


SessionDep = Annotated[Session, Depends(get_session)]


# ---------- application ----------

def create_app(
    engine: Engine | None = None,
    *,
    operator_token: str | None = None,
    fixture_dir: Path | None = None,
    nvd_client: NvdClient | None = None,
) -> FastAPI:
    """Build the API around one engine. Arguments left as None come from the environment."""
    if operator_token is None:
        operator_token = os.environ.get("CVE_CATALOG_OPERATOR_TOKEN", "")
    if fixture_dir is None:
        fixture_dir = Path(os.environ.get("CVE_CATALOG_FIXTURE_DIR", DEFAULT_FIXTURE_DIR))
    if engine is None:
        engine = create_engine_for(os.environ.get("CVE_CATALOG_DATABASE_URL", DEFAULT_DATABASE_URL))
        init_db(engine)
        with Session(engine) as session, session.begin():
            seed_supported_versions(session)

    app = FastAPI(title="CVE Risk Catalog", version="1.0.0")
    app.state.engine = engine
    ingestion = IngestionService(engine, client=nvd_client)

    def require_operator(x_operator_token: Annotated[str | None, Header()] = None) -> None:
        """Only operators may start an ingestion (it changes the catalog)."""
        if not operator_token:
            raise ApiError(
                403, "ingestion_disabled",
                "Starting an ingestion is disabled; set CVE_CATALOG_OPERATOR_TOKEN on the server to enable it",
            )
        # compare_digest takes the same time however much of the token matches.
        if x_operator_token is None or not hmac.compare_digest(
            x_operator_token.encode("utf-8"), operator_token.encode("utf-8")
        ):
            raise ApiError(401, "unauthorized", "A valid X-Operator-Token header is required")

    @app.exception_handler(ApiError)
    async def handle_api_error(_request: Request, error: ApiError) -> JSONResponse:
        return _error(error.status_code, error.code, error.message)

    @app.exception_handler(RequestValidationError)
    async def handle_validation_error(_request: Request, error: RequestValidationError) -> JSONResponse:
        problems = "; ".join(
            f"{'.'.join(str(part) for part in item['loc'][1:])}: {item['msg']}" for item in error.errors()
        )
        return _error(422, "invalid_request", problems or "Invalid request")

    @app.exception_handler(SQLAlchemyError)
    async def handle_database_error(_request: Request, _exc: SQLAlchemyError) -> JSONResponse:
        # Never echo database details to clients.
        return _error(503, "catalog_unavailable", "The CVE catalog is temporarily unavailable")

    @app.get(f"{API_PREFIX}/versions", response_model=list[SupportedVersionsOut])
    def supported_versions() -> list[SupportedVersionsOut]:
        """The eight SRS comparison targets."""
        return [SupportedVersionsOut(dbms=dbms, versions=list(versions)) for dbms, versions in SUPPORTED_VERSIONS.items()]

    @app.get(f"{API_PREFIX}/dbms/{{dbms}}/versions/{{version}}/cves", response_model=VersionCvesOut)
    def version_cves(
        dbms: str,
        version: str,
        session: SessionDep,
        severity: Annotated[Severity | Literal["unscored"] | None, Query(description="Filter by canonical CVSS severity")] = None,
        cve_id: Annotated[str | None, Query(description="Return only this CVE")] = None,
        source: Annotated[Literal["nvd_api", "fixture"] | None, Query(description="Filter by retrieval source")] = None,
    ) -> VersionCvesOut:
        """CVEs that NVD CPE evidence confirms for one exact version (SRS REQ-6 to REQ-9)."""
        target = _supported_target(dbms, version)
        if cve_id is not None and not _CVE_ID.fullmatch(cve_id.strip()):
            raise ApiError(422, "invalid_request", f"cve_id: not a valid CVE identifier: {cve_id!r}")

        repository = CatalogRepository(session)
        if not repository.has_catalog_data(target, version):
            raise ApiError(
                503, "catalog_unavailable",
                f"No NVD data has been ingested for {target.value} {version} yet",
            )
        entries = [
            entry for entry in repository.entries_for_version(target, version)
            if _matches(entry, severity=severity, cve_id=cve_id, source=source)
        ]
        return VersionCvesOut(
            dbms=target, version=version, count=len(entries), results=[_cve_out(entry) for entry in entries]
        )

    @app.post(
        f"{API_PREFIX}/ingestions", status_code=202, response_model=IngestionRunOut,
        dependencies=[Depends(require_operator)],
    )
    def start_ingestion(
        body: IngestionRequest, background_tasks: BackgroundTasks, session: SessionDep, response: Response
    ) -> IngestionRunOut:
        """Start importing one supported version from the NVD API or a saved fixture.

        Returns 202 with the new run at once; poll its Location URL for the outcome.
        """
        target = _supported_target(body.dbms, body.version)
        if body.source == "fixture":
            if body.fixture is None:
                raise ApiError(422, "invalid_request", "fixture: required when source is 'fixture'")
            prepared = ingestion.prepare_fixture(_fixture_path(fixture_dir, body.fixture), target, body.version)
        else:
            if body.fixture is not None:
                raise ApiError(422, "invalid_request", "fixture: only allowed when source is 'fixture'")
            prepared = ingestion.prepare_live(target, body.version)
        background_tasks.add_task(_run_ingestion, prepared)
        response.headers["Location"] = f"{API_PREFIX}/ingestions/{prepared.run_id}"
        return _run_out(_load_run(session, prepared.run_id))

    @app.get(f"{API_PREFIX}/ingestions", response_model=list[IngestionRunSummaryOut])
    def list_ingestions(
        session: SessionDep, limit: Annotated[int, Query(ge=1, le=100)] = 20
    ) -> list[IngestionRunSummaryOut]:
        """The most recent ingestion runs, newest first."""
        runs = session.scalars(select(IngestionRun).order_by(IngestionRun.id.desc()).limit(limit))
        return [IngestionRunSummaryOut(**_run_fields(run)) for run in runs]

    @app.get(f"{API_PREFIX}/ingestions/{{run_id}}", response_model=IngestionRunOut)
    def ingestion_status(run_id: int, session: SessionDep) -> IngestionRunOut:
        """Status, counts and review diagnostics for one ingestion run."""
        return _run_out(_load_run(session, run_id))

    @app.get(f"{API_PREFIX}/report", response_model=ComparisonReportOut)
    def comparison_report(session: SessionDep) -> ComparisonReportOut:
        """Critical-first ranking of all eight supported versions (SRS REQ-10 to REQ-12)."""
        return _report_out(build_report(CatalogRepository(session)))

    @app.get(f"{API_PREFIX}/report/text", response_class=PlainTextResponse)
    def comparison_report_text(session: SessionDep) -> str:
        """The same report formatted for people to read."""
        return render_text(build_report(CatalogRepository(session)))

    return app


def _fixture_path(fixture_dir: Path, name: str) -> Path:
    """Resolve a fixture by bare file name, so a request can never read outside fixture_dir."""
    if Path(name).name != name or name.startswith(".") or not name.endswith(".json"):
        raise ApiError(422, "invalid_request", "fixture: must be a .json file name with no directory part")
    path = fixture_dir / name
    if not path.is_file():
        # Do not echo the server's directory layout.
        raise ApiError(404, "fixture_not_found", f"No fixture named {name!r}")
    return path


def _run_ingestion(prepared: PreparedIngestion) -> None:
    """Background task: the service records success or failure on the run itself."""
    try:
        prepared.run()
    except Exception as error:  # already recorded as failed; keep the server running
        logger.warning("Ingestion run %s failed: %s", prepared.run_id, type(error).__name__)


def _load_run(session: Session, run_id: int) -> IngestionRun:
    run = session.get(IngestionRun, run_id, options=(selectinload(IngestionRun.diagnostics),))
    if run is None:
        raise ApiError(404, "run_not_found", f"No ingestion run {run_id}")
    return run


def _run_fields(run: IngestionRun) -> dict[str, object]:
    return {
        "id": run.id, "dbms": run.dbms, "version": run.version, "source_kind": run.source_kind,
        "source_ref": run.source_ref, "status": run.status, "started_at": run.started_at,
        "finished_at": run.finished_at, "processed": run.processed_count, "accepted": run.accepted_count,
        "duplicate": run.duplicate_count, "rejected": run.rejected_count, "flagged": run.flagged_count,
        "failure_reason": run.failure_reason,
    }


def _run_out(run: IngestionRun) -> IngestionRunOut:
    return IngestionRunOut(
        **_run_fields(run),
        diagnostics=[
            DiagnosticOut(record_number=item.record_number, cve_id=item.cve_id, status=item.status, reason=item.reason)
            for item in run.diagnostics
        ],
    )


def _supported_target(dbms: str, version: str) -> Dbms:
    try:
        target = Dbms(dbms.lower())
    except ValueError:
        supported = ", ".join(item.value for item in Dbms)
        raise ApiError(404, "unsupported_dbms", f"Unsupported DBMS {dbms!r}; supported: {supported}") from None
    if version not in SUPPORTED_VERSIONS[target]:
        supported = ", ".join(SUPPORTED_VERSIONS[target])
        raise ApiError(
            404, "unsupported_version", f"Unsupported {target.value} version {version!r}; supported: {supported}"
        )
    return target


def _matches(entry: CatalogEntry, *, severity: str | None, cve_id: str | None, source: str | None) -> bool:
    cvss = entry.cve.canonical_cvss
    if severity == "unscored" and cvss is not None:
        return False
    if severity not in (None, "unscored") and (cvss is None or cvss.severity != severity):
        return False
    if cve_id is not None and entry.cve.cve_id != cve_id.strip().upper():
        return False
    if source is not None and (entry.snapshot is None or entry.snapshot.source_kind != source):
        return False
    return True


def _cve_out(entry: CatalogEntry) -> CveOut:
    cve, snapshot = entry.cve, entry.snapshot
    cvss = cve.canonical_cvss
    return CveOut(
        cve_id=cve.cve_id,
        description=cve.description,
        cvss=None if cvss is None else CvssOut(
            score=cvss.base_score, severity=cvss.severity, cvss_version=cvss.version,
            vector=cvss.vector, source=cvss.source,
        ),
        affected_dbms=cve.dbms,
        affected_version=cve.version,
        cpe_evidence=[
            CpeEvidenceOut(
                criteria=match.criteria,
                version_start_including=match.version_start_including,
                version_start_excluding=match.version_start_excluding,
                version_end_including=match.version_end_including,
                version_end_excluding=match.version_end_excluding,
            )
            for match in cve.cpe_matches
        ],
        published_at=cve.published_at,
        last_modified_at=cve.last_modified_at,
        provenance=ProvenanceOut(
            nvd_url=cve.nvd_url,
            source_kind=snapshot.source_kind if snapshot else None,
            source_ref=snapshot.source_ref if snapshot else None,
            retrieved_at=snapshot.retrieved_at if snapshot else None,
            nvd_timestamp=snapshot.nvd_timestamp if snapshot else None,
        ),
    )


def _report_out(report: ComparisonReport) -> ComparisonReportOut:
    def ref(row: VersionReportRow | None) -> VersionRefOut | None:
        if row is None or row.rank is None:
            return None
        return VersionRefOut(dbms=row.dbms, version=row.version, rank=row.rank, tied=row.tied)

    return ComparisonReportOut(
        generated_at=report.generated_at,
        most_vulnerable=ref(report.most_vulnerable),
        least_vulnerable=ref(report.least_vulnerable),
        versions=[
            VersionReportOut(
                dbms=row.dbms, version=row.version, cve_total=row.cve_total, critical=row.critical,
                high=row.high, medium=row.medium, low=row.low, unscored=row.unscored,
                weighted_cvss=row.weighted_cvss, rank=row.rank, tied=row.tied, eligible=row.eligible,
                explanation=row.explanation,
                source=None if row.source is None else VersionSourceOut(
                    source_kind=row.source.snapshot.source_kind,
                    source_ref=row.source.snapshot.source_ref,
                    retrieved_at=row.source.snapshot.retrieved_at,
                    nvd_timestamp=row.source.snapshot.nvd_timestamp,
                    flagged_for_review=row.source.flagged_count,
                ),
            )
            for row in report.rows
        ],
        method=list(METHOD_NOTES),
    )


def _error(status_code: int, code: str, message: str) -> JSONResponse:
    return JSONResponse(status_code=status_code, content={"error": {"code": code, "message": message}})
