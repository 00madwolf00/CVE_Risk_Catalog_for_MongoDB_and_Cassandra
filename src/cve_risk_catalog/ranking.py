"""Critical-first vulnerability ranking for scored, CPE-confirmed CVEs."""

from __future__ import annotations

import math
from collections import defaultdict
from collections.abc import Iterable
from dataclasses import dataclass

from .config import SUPPORTED_VERSIONS
from .models import Dbms, NormalizedCve, Severity


# SRS "Severity and weighted average": weights 3 for Critical, 2 for High, and
# 1 for Medium/Low.  The weighted average only breaks ties after the
# severity-count order; the counts remain the primary project requirement.
_SEVERITY_WEIGHT = {
    Severity.CRITICAL: 3,
    Severity.HIGH: 2,
    Severity.MEDIUM: 1,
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


@dataclass(frozen=True, slots=True)
class VersionCoverage:
    """Evidence collected for one required SRS comparison version."""

    dbms: Dbms
    version: str
    cve_count: int
    scored_cve_count: int

    @property
    def unscored_cve_count(self) -> int:
        return self.cve_count - self.scored_cve_count

    @property
    def has_sufficient_evidence(self) -> bool:
        """A version needs at least one canonical CVSS to participate in ranking."""
        return self.scored_cve_count > 0

    @property
    def evidence_explanation(self) -> str:
        label = f"{self.dbms.value} {self.version}"
        if self.has_sufficient_evidence:
            if self.unscored_cve_count:
                return (
                    f"{label}: {self.scored_cve_count} scored CVE(s) and "
                    f"{self.unscored_cve_count} CVE(s) without a canonical CVSS; eligible for ranking."
                )
            return f"{label}: {self.scored_cve_count} scored CPE-confirmed CVE(s); eligible for ranking."
        if self.cve_count:
            return (
                f"{label}: {self.cve_count} CPE-confirmed CVE(s), but none has a canonical CVSS; "
                "insufficient evidence and excluded from ranking."
            )
        return (
            f"{label}: no CPE-confirmed CVE records were collected; "
            "insufficient evidence and excluded from ranking."
        )


@dataclass(frozen=True, slots=True)
class VersionComparisonReport:
    """An auditable comparison that separates rankings from evidence gaps."""

    coverage: tuple[VersionCoverage, ...]
    ranked_versions: tuple[VersionRisk, ...]

    @property
    def most_vulnerable(self) -> VersionRisk | None:
        return self.ranked_versions[0] if self.ranked_versions else None

    @property
    def least_vulnerable(self) -> VersionRisk | None:
        return self.ranked_versions[-1] if self.ranked_versions else None

    @property
    def insufficient_evidence(self) -> tuple[VersionCoverage, ...]:
        return tuple(item for item in self.coverage if not item.has_sufficient_evidence)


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


def summarize_coverage(cves: Iterable[NormalizedCve]) -> tuple[VersionCoverage, ...]:
    """Report collection/score coverage for all eight SRS target versions."""
    counts: dict[tuple[Dbms, str], list[int]] = {
        (dbms, version): [0, 0]
        for dbms, versions in SUPPORTED_VERSIONS.items()
        for version in versions
    }
    for cve in cves:
        key = (cve.dbms, cve.version)
        if key not in counts:
            continue
        counts[key][0] += 1
        if cve.canonical_cvss is not None:
            counts[key][1] += 1
    return tuple(
        VersionCoverage(dbms, version, total, scored)
        for (dbms, version), (total, scored) in sorted(
            counts.items(), key=lambda item: (item[0][0].value, _version_sort_key(item[0][1]))
        )
    )


def build_comparison_report(cves: Iterable[NormalizedCve]) -> VersionComparisonReport:
    """Build a ranking only from versions with enough CVSS evidence to support it."""
    records = tuple(cves)
    coverage = summarize_coverage(records)
    eligible_keys = {(item.dbms, item.version) for item in coverage if item.has_sufficient_evidence}
    risks = build_version_risks(records)
    ranked = rank_versions(risk for risk in risks if (risk.dbms, risk.version) in eligible_keys)
    return VersionComparisonReport(coverage=coverage, ranked_versions=ranked)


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
    weighted_scores: list[float] = []
    denominator = 0
    for record in records:
        assessment = record.canonical_cvss
        assert assessment is not None  # filtered by build_version_risks
        counts[assessment.severity] += 1
        weight = _SEVERITY_WEIGHT[assessment.severity]
        weighted_scores.append(assessment.base_score * weight)
        denominator += weight
    # fsum is exactly rounded, so the average does not depend on record order
    # (e.g. in-memory order versus database order) and reports stay reproducible.
    numerator = math.fsum(weighted_scores)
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
