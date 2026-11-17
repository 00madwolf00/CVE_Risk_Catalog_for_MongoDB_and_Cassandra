"""Import NVD API pages or a saved fixture into the relational catalog."""

from __future__ import annotations

import json
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session, selectinload

from .config import SUPPORTED_VERSIONS
from .db import IngestionDiagnostic, IngestionRun
from .models import Dbms, NormalizedCve
from .normalizer import AmbiguousApplicabilityError, NotApplicableError, normalize_cve_id, normalize_nvd_cve
from .nvd_client import NVD_CVE_URL, NvdClient, NvdClientError
from .repository import CatalogRepository, ImportResult, UnsupportedVersionError


@dataclass(frozen=True, slots=True)
class IngestionResult:
    """Summary for one target, including distinct accepted CVEs."""

    accepted: int
    rejected: int
    flagged: int
    changes: ImportResult
    run_id: int
    # Valid CVEs that do not affect the target version; counted, never sent for review.
    not_applicable: int = 0


@dataclass(frozen=True, slots=True)
class PreparedIngestion:
    """A recorded "running" ingestion whose work has not started yet.

    The API returns ``run_id`` to the caller at once and calls ``run`` in the
    background; ``run`` performs the import and records the outcome.
    """

    run_id: int
    run: Callable[[], IngestionResult]


class IngestionService:
    """Track each attempt and publish catalog changes in one transaction."""

    def __init__(self, engine: Engine, *, client: NvdClient | None = None) -> None:
        self._engine = engine
        self._client = client if client is not None else NvdClient()

    def ingest_live(self, dbms: Dbms, version: str) -> IngestionResult:
        return self.prepare_live(dbms, version).run()

    def ingest_fixture(self, path: Path, dbms: Dbms, version: str) -> IngestionResult:
        return self.prepare_fixture(path, dbms, version).run()

    def prepare_live(self, dbms: Dbms, version: str) -> PreparedIngestion:
        """Validate the target and record a running NVD API ingestion."""
        return self._prepare(
            lambda: self._client.iter_pages(dbms, version),
            dbms=dbms,
            version=version,
            source_kind="nvd_api",
            source_ref=NVD_CVE_URL,
        )

    def prepare_fixture(self, path: Path, dbms: Dbms, version: str) -> PreparedIngestion:
        """Validate the target and record a running fixture ingestion."""
        return self._prepare(
            lambda: self._fixture_pages(path),
            dbms=dbms,
            version=version,
            source_kind="fixture",
            source_ref=path.name,
        )

    def get_run(self, run_id: int) -> IngestionRun | None:
        """Read a run and its diagnostics after the write session has closed."""
        with Session(self._engine) as session:
            return session.get(IngestionRun, run_id, options=(selectinload(IngestionRun.diagnostics),))

    @staticmethod
    def _fixture_pages(path: Path) -> Iterator[object]:
        with path.open(encoding="utf-8") as fixture:
            page = json.load(fixture)
        yield page

    @staticmethod
    def _validate_target(dbms: Dbms, version: str) -> None:
        if version not in SUPPORTED_VERSIONS.get(dbms, ()):
            raise UnsupportedVersionError(f"Unsupported version: {dbms} {version}")

    def _prepare(
        self,
        read_pages: Callable[[], Iterable[object]],
        *,
        dbms: Dbms,
        version: str,
        source_kind: str,
        source_ref: str,
    ) -> PreparedIngestion:
        self._validate_target(dbms, version)
        # Commit the running status before reading the source, so it is visible during retrieval.
        with Session(self._engine) as session, session.begin():
            run = IngestionRun(
                dbms=dbms,
                version=version,
                source_kind=source_kind,
                source_ref=source_ref,
                started_at=_utc_now(),
            )
            session.add(run)
            session.flush()
            run_id = run.id
        return PreparedIngestion(
            run_id=run_id,
            run=lambda: self._ingest(
                read_pages, run_id=run_id, source_kind=source_kind, source_ref=source_ref,
                dbms=dbms, version=version,
            ),
        )

    def _ingest(
        self,
        read_pages: Callable[[], Iterable[object]],
        *,
        run_id: int,
        dbms: Dbms,
        version: str,
        source_kind: str,
        source_ref: str,
    ) -> IngestionResult:
        records: dict[str, NormalizedCve] = {}
        diagnostics: list[IngestionDiagnostic] = []
        processed = duplicates = not_applicable = 0
        nvd_timestamp = None
        failure_reason = "Unable to read or normalize the NVD payload"
        try:
            # Read every page before opening the catalog write transaction.
            for page in read_pages():
                if not isinstance(page, dict) or not isinstance(page.get("vulnerabilities"), list):
                    raise ValueError("NVD payload must contain a vulnerabilities list")
                if nvd_timestamp is None and isinstance(page.get("timestamp"), str):
                    nvd_timestamp = page["timestamp"]
                for entry in page["vulnerabilities"]:
                    # Number entries across the entire run so reviewers can locate a flagged record.
                    processed += 1
                    try:
                        cve = entry["cve"] if isinstance(entry, dict) else None
                        cve_id = normalize_cve_id(cve.get("id")) if isinstance(cve, dict) else None
                    except (KeyError, ValueError):
                        cve_id = None
                    if cve_id is None:
                        diagnostics.append(IngestionDiagnostic(
                            record_number=processed, status="rejected", reason="Missing or invalid CVE identifier"
                        ))
                        continue
                    try:
                        normalized = normalize_nvd_cve(cve, dbms=dbms, version=version)
                    except NotApplicableError:
                        # Retrieval returns every CVE for the product; most affect other versions.
                        not_applicable += 1
                    except AmbiguousApplicabilityError:
                        diagnostics.append(IngestionDiagnostic(
                            record_number=processed, cve_id=cve_id, status="flagged",
                            reason="CPE evidence does not confirm the exact target version",
                        ))
                    except (ValueError, TypeError, OverflowError):
                        diagnostics.append(IngestionDiagnostic(
                            record_number=processed, cve_id=cve_id, status="rejected",
                            reason="Invalid CVE data",
                        ))
                    else:
                        if cve_id in records:
                            duplicates += 1
                        else:
                            records[cve_id] = normalized

            failure_reason = "Catalog transaction failed"
            # Save the snapshot, CVE links, and success status together so a failed write rolls them all back.
            with Session(self._engine) as session, session.begin():
                repository = CatalogRepository(session)
                snapshot = repository.record_snapshot(
                    source_kind=source_kind,
                    source_ref=source_ref,
                    retrieved_at=_utc_now(),
                    nvd_timestamp=nvd_timestamp,
                )
                changes = repository.add_normalized(records.values(), snapshot=snapshot)
                run = session.get_one(IngestionRun, run_id)
                run.status = "succeeded"
                run.snapshot_id = snapshot.id
                run.accepted_count = len(records)
                # The repository counts unchanged CVE records separately from newly added links.
                run.duplicate_count = duplicates + changes.unchanged
                _finish_run(run, processed, diagnostics)
                result = IngestionResult(
                    len(records), run.rejected_count, run.flagged_count, changes, run_id, not_applicable
                )
        except Exception as error:
            try:
                # Record the failure after rollback using a fixed message that omits raw provider details.
                with Session(self._engine) as session, session.begin():
                    run = session.get_one(IngestionRun, run_id)
                    run.status = "failed"
                    run.failure_reason = "NVD retrieval failed" if isinstance(error, NvdClientError) else failure_reason
                    run.duplicate_count = duplicates
                    _finish_run(run, processed, diagnostics)
            except Exception:
                error.add_note(f"Could not persist failure status for ingestion run {run_id}")
            else:
                error.add_note(f"Ingestion run {run_id} failed")
            raise
        return result


def _finish_run(run: IngestionRun, processed: int, diagnostics: list[IngestionDiagnostic]) -> None:
    run.finished_at = _utc_now()
    run.processed_count = processed
    run.rejected_count = sum(item.status == "rejected" for item in diagnostics)
    run.flagged_count = len(diagnostics) - run.rejected_count
    run.diagnostics.extend(diagnostics)


def _utc_now() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds")
