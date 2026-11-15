"""Repository that stores normalized CVEs and returns them as domain records.

Callers own the transaction: methods flush so generated keys are available,
and the caller commits or rolls back the session.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass

from sqlalchemy import Select, select
from sqlalchemy.orm import Session, contains_eager, joinedload, selectinload

from .db import (
    AffectedCpeMatch,
    AffectedVersion,
    Cve,
    CvssAssessmentRow,
    DbmsProduct,
    ProductVersion,
    SourceSnapshot,
)
from .models import CpeMatch, CvssAssessment, Dbms, NormalizedCve, Severity


class UnsupportedVersionError(ValueError):
    """The DBMS/version is not one of the seeded SRS comparison targets."""


@dataclass(slots=True)
class ImportResult:
    """What one add_normalized call changed; CVE counts are per distinct CVE ID."""

    inserted: int = 0
    updated: int = 0
    unchanged: int = 0
    links_added: int = 0


class CatalogRepository:
    def __init__(self, session: Session) -> None:
        self._session = session
        self._versions: dict[tuple[Dbms, str], ProductVersion] | None = None

    def record_snapshot(
        self,
        *,
        source_kind: str,
        source_ref: str,
        retrieved_at: str,
        nvd_timestamp: str | None = None,
    ) -> SourceSnapshot:
        """Store where and when NVD data was obtained."""
        snapshot = SourceSnapshot(
            source_kind=source_kind,
            source_ref=source_ref,
            retrieved_at=retrieved_at,
            nvd_timestamp=nvd_timestamp,
        )
        self._session.add(snapshot)
        self._session.flush()
        return snapshot

    def add_normalized(
        self, records: Iterable[NormalizedCve], *, snapshot: SourceSnapshot | None = None
    ) -> ImportResult:
        """Upsert each CVE by ID and link it to every exact version it affects.

        Re-importing the same NVD record changes nothing.  A record whose
        raw_record_hash changed (NVD modified it) replaces the stored CVE fields,
        canonical CVSS, and CPE evidence in place, so no duplicates are created.
        Links absent from this import are kept: a failed or partial import must
        not remove previously accepted data.
        """
        result = ImportResult()
        # One CVE ID can occur under several target versions. Count it once and process each link.
        changed: set[str] = set()  # CVE IDs inserted or updated by this call
        seen: set[str] = set()
        for record in records:
            version = self._version_row(record.dbms, record.version)
            cve = self._session.scalar(select(Cve).where(Cve.cve_id == record.cve_id))
            if record.cve_id not in seen:
                seen.add(record.cve_id)
                if cve is None:
                    cve = _new_cve(record, snapshot)
                    self._session.add(cve)
                    changed.add(record.cve_id)
                    result.inserted += 1
                elif cve.raw_record_hash != record.raw_record_hash:
                    self._update_cve(cve, record, snapshot)
                    changed.add(record.cve_id)
                    result.updated += 1
                else:
                    result.unchanged += 1

            link = next((item for item in cve.affected_versions if item.version is version), None)
            if link is None:
                link = AffectedVersion(version=version)
                cve.affected_versions.append(link)
                result.links_added += 1
            elif record.cve_id in changed:
                # Replace evidence for this imported version when the source record changes.
                link.cpe_matches.clear()
            else:
                continue
            link.cpe_matches.extend(_cpe_match_row(match) for match in record.cpe_matches)
        self._session.flush()
        return result

    def _update_cve(self, cve: Cve, record: NormalizedCve, snapshot: SourceSnapshot | None) -> None:
        cve.description = record.description
        cve.nvd_url = record.nvd_url
        cve.published_at = record.published_at
        cve.last_modified_at = record.last_modified_at
        cve.raw_record_hash = record.raw_record_hash
        cve.snapshot = snapshot
        cve.assessments[:] = [row for row in cve.assessments if not row.is_canonical]
        # Delete the old canonical row before inserting its replacement, so the
        # one-canonical-per-CVE unique index is never violated mid-flush.
        self._session.flush()
        if record.canonical_cvss is not None:
            cve.assessments.append(_assessment_row(record.canonical_cvss))

    def cves_for_version(self, dbms: Dbms, version: str) -> tuple[NormalizedCve, ...]:
        """Return the CVEs confirmed for one exact supported version, ordered by CVE ID."""
        version_row = self._version_row(dbms, version)
        links = self._session.scalars(
            _links_query()
            .where(AffectedVersion.version_pk == version_row.id)
            .order_by(Cve.cve_id)
        )
        return tuple(_to_normalized(link) for link in links)

    def all_affected(self) -> tuple[NormalizedCve, ...]:
        """Return every CVE/version association, ready for ranking.build_comparison_report."""
        links = self._session.scalars(
            _links_query()
            .join(AffectedVersion.version)
            .join(ProductVersion.product)
            .order_by(DbmsProduct.name, ProductVersion.version, Cve.cve_id)
        )
        return tuple(_to_normalized(link) for link in links)

    def _version_row(self, dbms: Dbms, version: str) -> ProductVersion:
        if self._versions is None:
            rows = self._session.scalars(select(ProductVersion).join(ProductVersion.product))
            self._versions = {(Dbms(row.product.name), row.version): row for row in rows}
        try:
            return self._versions[(dbms, version)]
        except KeyError:
            raise UnsupportedVersionError(f"Unsupported version: {dbms.value} {version}") from None


def _links_query() -> Select[tuple[AffectedVersion]]:
    """Links with everything _to_normalized reads loaded up front.

    Without these options each link lazily loads its CVE, assessments, version,
    and CPE evidence, issuing several queries per CVE (the N+1 problem).
    """
    return (
        select(AffectedVersion)
        .join(AffectedVersion.cve)
        .options(
            contains_eager(AffectedVersion.cve).selectinload(Cve.assessments),
            joinedload(AffectedVersion.version).joinedload(ProductVersion.product),
            selectinload(AffectedVersion.cpe_matches),
        )
    )


def _new_cve(record: NormalizedCve, snapshot: SourceSnapshot | None) -> Cve:
    cve = Cve(
        cve_id=record.cve_id,
        description=record.description,
        nvd_url=record.nvd_url,
        published_at=record.published_at,
        last_modified_at=record.last_modified_at,
        raw_record_hash=record.raw_record_hash,
        snapshot=snapshot,
    )
    if record.canonical_cvss is not None:
        cve.assessments.append(_assessment_row(record.canonical_cvss))
    return cve


def _assessment_row(assessment: CvssAssessment) -> CvssAssessmentRow:
    return CvssAssessmentRow(
        cvss_version=assessment.version,
        base_score=assessment.base_score,
        severity=assessment.severity.value,
        vector=assessment.vector,
        source=assessment.source,
        assessment_type=assessment.assessment_type,
        is_canonical=True,
    )


def _cpe_match_row(match: CpeMatch) -> AffectedCpeMatch:
    return AffectedCpeMatch(
        criteria=match.criteria,
        vulnerable=match.vulnerable,
        version_start_including=match.version_start_including,
        version_start_excluding=match.version_start_excluding,
        version_end_including=match.version_end_including,
        version_end_excluding=match.version_end_excluding,
    )


def _to_normalized(link: AffectedVersion) -> NormalizedCve:
    cve = link.cve
    canonical = next((row for row in cve.assessments if row.is_canonical), None)
    return NormalizedCve(
        cve_id=cve.cve_id,
        dbms=Dbms(link.version.product.name),
        version=link.version.version,
        description=cve.description,
        canonical_cvss=None if canonical is None else CvssAssessment(
            version=canonical.cvss_version,
            base_score=canonical.base_score,
            severity=Severity(canonical.severity),
            vector=canonical.vector,
            source=canonical.source,
            assessment_type=canonical.assessment_type,
        ),
        cpe_matches=tuple(
            CpeMatch(
                criteria=row.criteria,
                vulnerable=row.vulnerable,
                version_start_including=row.version_start_including,
                version_start_excluding=row.version_start_excluding,
                version_end_including=row.version_end_including,
                version_end_excluding=row.version_end_excluding,
            )
            for row in sorted(link.cpe_matches, key=lambda row: row.id)
        ),
        nvd_url=cve.nvd_url,
        published_at=cve.published_at,
        last_modified_at=cve.last_modified_at,
        raw_record_hash=cve.raw_record_hash,
    )
