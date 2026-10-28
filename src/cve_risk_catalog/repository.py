"""Repository that stores normalized CVEs and returns them as domain records.

Callers own the transaction: methods flush so generated keys are available,
and the caller commits or rolls back the session.
"""

from __future__ import annotations

from collections.abc import Iterable

from sqlalchemy import select
from sqlalchemy.orm import Session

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
    ) -> None:
        """Persist each CVE once and link it to every exact version it affects."""
        for record in records:
            version = self._version_row(record.dbms, record.version)
            cve = self._session.scalar(select(Cve).where(Cve.cve_id == record.cve_id))
            if cve is None:
                cve = _new_cve(record, snapshot)
                self._session.add(cve)
            link = AffectedVersion(version=version)
            link.cpe_matches.extend(_cpe_match_row(match) for match in record.cpe_matches)
            cve.affected_versions.append(link)
        self._session.flush()

    def cves_for_version(self, dbms: Dbms, version: str) -> tuple[NormalizedCve, ...]:
        """Return the CVEs confirmed for one exact supported version, ordered by CVE ID."""
        version_row = self._version_row(dbms, version)
        links = self._session.scalars(
            select(AffectedVersion)
            .join(AffectedVersion.cve)
            .where(AffectedVersion.version_pk == version_row.id)
            .order_by(Cve.cve_id)
        )
        return tuple(_to_normalized(link) for link in links)

    def all_affected(self) -> tuple[NormalizedCve, ...]:
        """Return every CVE/version association, ready for ranking.build_comparison_report."""
        links = self._session.scalars(
            select(AffectedVersion)
            .join(AffectedVersion.cve)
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
