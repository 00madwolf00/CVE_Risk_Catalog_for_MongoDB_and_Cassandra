"""Critical-first vulnerability ranking for scored, CPE-confirmed CVEs."""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Iterable
from dataclasses import dataclass

from .models import Dbms, NormalizedCve, Severity


# A higher severity receives more influence only after the severity-count order
# has tied.  The counts themselves remain the primary project requirement.
_SEVERITY_WEIGHT = {
    Severity.CRITICAL: 4,
    Severity.HIGH: 3,
    Severity.MEDIUM: 2,
    Severity.LOW: 1,
}


@dataclass(frozen=True, slots=True)
class VersionRisk:
    """Risk totals for one exact DBMS version, built from canonical CVSS data."""

    dbms: Dbms
    version: str
    critical_count: int
    high_count: int
    medium_count: int
    low_count: int
    scored_cve_count: int
    weighted_cvss: float

    @property
    def critical_first_key(self) -> tuple[int, int, int, int, float]:
        """Sort key where a larger value means a more vulnerable version."""
        return (
            self.critical_count,
            self.high_count,
            self.medium_count,
            self.low_count,
            self.weighted_cvss,
        )


def build_version_risks(cves: Iterable[NormalizedCve]) -> tuple[VersionRisk, ...]:
    """Aggregate scored CVEs by exact DBMS/version.

    A CVE without a canonical CVSS score is deliberately absent from risk
    totals.  Coverage and eligibility for those records are reported by the
    companion coverage feature, rather than being silently treated as low risk.
    """
    grouped: dict[tuple[Dbms, str], list[NormalizedCve]] = defaultdict(list)
    for cve in cves:
        if cve.canonical_cvss is not None:
            grouped[(cve.dbms, cve.version)].append(cve)

    risks = [_build_version_risk(dbms, version, records) for (dbms, version), records in grouped.items()]
    return tuple(sorted(risks, key=lambda risk: (risk.dbms.value, risk.version)))


def rank_versions(risks: Iterable[VersionRisk]) -> tuple[VersionRisk, ...]:
    """Return eligible versions from most to least vulnerable.

    Exact ties are deterministic by DBMS and version, but retain identical
    ``critical_first_key`` values so a report can disclose the tie.
    """
    return tuple(
        sorted(
            risks,
            key=lambda risk: (
                -risk.critical_count,
                -risk.high_count,
                -risk.medium_count,
                -risk.low_count,
                -risk.weighted_cvss,
                risk.dbms.value,
                _version_sort_key(risk.version),
            ),
        )
    )


def most_vulnerable(risks: Iterable[VersionRisk]) -> VersionRisk:
    """Return the highest Critical-first ranked version."""
    ranked = rank_versions(risks)
    if not ranked:
        raise ValueError("Cannot identify a most vulnerable version without scored CVEs")
    return ranked[0]


def least_vulnerable(risks: Iterable[VersionRisk]) -> VersionRisk:
    """Return the lowest Critical-first ranked version."""
    ranked = rank_versions(risks)
    if not ranked:
        raise ValueError("Cannot identify a least vulnerable version without scored CVEs")
    return ranked[-1]


def _build_version_risk(dbms: Dbms, version: str, records: list[NormalizedCve]) -> VersionRisk:
    counts = {severity: 0 for severity in Severity}
    numerator = 0.0
    denominator = 0
    for record in records:
        assessment = record.canonical_cvss
        assert assessment is not None  # filtered by build_version_risks
        counts[assessment.severity] += 1
        weight = _SEVERITY_WEIGHT[assessment.severity]
        numerator += assessment.base_score * weight
        denominator += weight
    return VersionRisk(
        dbms=dbms,
        version=version,
        critical_count=counts[Severity.CRITICAL],
        high_count=counts[Severity.HIGH],
        medium_count=counts[Severity.MEDIUM],
        low_count=counts[Severity.LOW],
        scored_cve_count=len(records),
        weighted_cvss=numerator / denominator,
    )


def _version_sort_key(version: str) -> tuple[int, ...]:
    return tuple(int(part) for part in version.split("."))
