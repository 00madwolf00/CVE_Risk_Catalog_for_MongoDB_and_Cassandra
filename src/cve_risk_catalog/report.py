"""Eight-version comparison report (SRS REQ-10 to REQ-12).

``build_report`` turns the catalog into one ``ComparisonReport``: every
supported version with its totals, severity counts, unscored count, weighted
CVSS average, Critical-first rank, and the NVD snapshot it came from.
``render_text`` formats that report for people; the API serves both.
"""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass
from datetime import UTC, datetime

from .models import Dbms
from .ranking import build_comparison_report
from .repository import CatalogRepository, VersionSource

METHOD_NOTES = (
    "Only CVEs whose NVD CPE configuration confirms the exact version are counted; "
    "CVEs with ambiguous CPE evidence are flagged for review, not counted.",
    "Each CVE uses one canonical NVD CVSS score: v4.0, then v3.1, v3.0, v2.0; Primary and nvd@nist.gov preferred.",
    "Severity bands: Critical 9.0-10.0, High 7.0-8.9, Medium 4.0-6.9, Low 0.0-3.9 "
    "(bands for CVSS v2.0 are project-defined).",
    "Rank: descending Critical count, then High, Medium, Low; "
    "the weighted CVSS average breaks ties only when all four counts match.",
    "Weighted CVSS = sum(score x weight) / sum(weight), weights 3 Critical, 2 High, 1 Medium, 1 Low. "
    "Unscored CVEs are counted separately and excluded from the average.",
    "Versions with no scored CVEs have insufficient CVSS evidence and are never named most or least vulnerable.",
    "Rankings reflect only the NVD records in the snapshots listed; NVD coverage may be incomplete or delayed.",
)


@dataclass(frozen=True, slots=True)
class VersionReportRow:
    dbms: Dbms
    version: str
    cve_total: int
    critical: int
    high: int
    medium: int
    low: int
    unscored: int
    weighted_cvss: float | None  # None when the version has no scored CVEs
    rank: int | None  # None when excluded for insufficient evidence
    tied: bool  # another version has the same rank
    eligible: bool
    explanation: str
    source: VersionSource | None  # latest successful ingestion for this version


@dataclass(frozen=True, slots=True)
class ComparisonReport:
    generated_at: str
    # Ranked versions in rank order, then insufficient-evidence versions by DBMS and version.
    rows: tuple[VersionReportRow, ...]
    most_vulnerable: VersionReportRow | None
    least_vulnerable: VersionReportRow | None


def build_report(repository: CatalogRepository, *, now: datetime | None = None) -> ComparisonReport:
    """Build the report from every stored CVE/version link and the latest ingestion per version."""
    comparison = build_comparison_report(repository.all_affected())
    sources = repository.latest_sources()
    risks = {(risk.dbms, risk.version): risk for risk in comparison.ranked_versions}

    # Competition ranking: equal Critical-first keys share a rank ("1, 2, 2, 4").
    ranks: dict[tuple[Dbms, str], int] = {}
    previous_key = None
    for position, risk in enumerate(comparison.ranked_versions, start=1):
        if risk.critical_first_key != previous_key:
            rank, previous_key = position, risk.critical_first_key
        ranks[(risk.dbms, risk.version)] = rank
    rank_sizes = Counter(ranks.values())

    rows: list[VersionReportRow] = []
    for coverage in comparison.coverage:
        key = (coverage.dbms, coverage.version)
        risk = risks.get(key)
        rank = ranks.get(key)
        rows.append(VersionReportRow(
            dbms=coverage.dbms,
            version=coverage.version,
            cve_total=coverage.cve_count,
            critical=risk.critical_count if risk else 0,
            high=risk.high_count if risk else 0,
            medium=risk.medium_count if risk else 0,
            low=risk.low_count if risk else 0,
            unscored=coverage.unscored_cve_count,
            weighted_cvss=risk.weighted_cvss if risk else None,
            rank=rank,
            tied=rank is not None and rank_sizes[rank] > 1,
            eligible=rank is not None,
            explanation=coverage.evidence_explanation,
            source=sources.get(key),
        ))
    rows.sort(key=lambda row: (row.rank is None, row.rank or 0, row.dbms.value, _version_key(row.version)))

    ranked = [row for row in rows if row.eligible]
    return ComparisonReport(
        generated_at=(now or datetime.now(UTC)).isoformat(timespec="seconds"),
        rows=tuple(rows),
        most_vulnerable=ranked[0] if ranked else None,
        least_vulnerable=ranked[-1] if ranked else None,
    )


def render_text(report: ComparisonReport) -> str:
    """Plain-text report for reviewers: summary, table, data sources, and method."""
    lines = [
        "CVE Risk Catalog - MongoDB and Apache Cassandra Version Comparison",
        f"Generated: {report.generated_at}",
        "",
        f"Most vulnerable:  {_headline(report.most_vulnerable, report)}",
        f"Least vulnerable: {_headline(report.least_vulnerable, report)}",
        "",
    ]

    header = ("Rank", "DBMS", "Version", "CVEs", "Critical", "High", "Medium", "Low", "Unscored", "Weighted CVSS")
    table = [header] + [
        (
            _rank_label(row), row.dbms.value, row.version, str(row.cve_total), str(row.critical), str(row.high),
            str(row.medium), str(row.low), str(row.unscored),
            f"{row.weighted_cvss:.2f}" if row.weighted_cvss is not None else "n/a",
        )
        for row in report.rows
    ]
    widths = [max(len(cells[i]) for cells in table) for i in range(len(header))]
    left_aligned = {1, 2}  # DBMS and version are text; everything else is a number
    for cells in table:
        lines.append("  ".join(
            cell.ljust(width) if i in left_aligned else cell.rjust(width)
            for i, (cell, width) in enumerate(zip(cells, widths))
        ).rstrip())
    if any(row.tied for row in report.rows):
        lines.append("'=' marks a tied rank: identical severity counts and weighted CVSS average.")

    insufficient = [row for row in report.rows if not row.eligible]
    if insufficient:
        lines += ["", "Insufficient CVSS evidence (excluded from most/least):"]
        lines += [f"  - {row.explanation}" for row in insufficient]

    lines += ["", "Data sources (latest successful ingestion per version):"]
    for row in sorted(report.rows, key=lambda row: (row.dbms.value, _version_key(row.version))):
        lines.append(f"  - {row.dbms.value} {row.version}: {_source_label(row.source)}")

    lines += ["", "Method:"]
    lines += [f"  - {note}" for note in METHOD_NOTES]
    return "\n".join(lines) + "\n"


def _headline(row: VersionReportRow | None, report: ComparisonReport) -> str:
    if row is None:
        return "not determined (no version has scored CVEs)"
    text = (
        f"{row.dbms.value} {row.version} ({row.critical} Critical, {row.high} High, "
        f"{row.medium} Medium, {row.low} Low; weighted CVSS {row.weighted_cvss:.2f})"
    )
    if row.tied:
        others = [f"{other.dbms.value} {other.version}" for other in report.rows
                  if other.rank == row.rank and other is not row]
        text += f", tied with {', '.join(others)}"
    return text


def _rank_label(row: VersionReportRow) -> str:
    if row.rank is None:
        return "-"
    return f"{row.rank}=" if row.tied else str(row.rank)


def _source_label(source: VersionSource | None) -> str:
    if source is None:
        return "no successful ingestion recorded"
    snapshot = source.snapshot
    label = f"{snapshot.source_kind} {snapshot.source_ref}, retrieved {snapshot.retrieved_at}"
    if snapshot.nvd_timestamp:
        label += f", NVD timestamp {snapshot.nvd_timestamp}"
    if source.flagged_count:
        label += f"; {source.flagged_count} CVE(s) flagged for review"
    return label


def _version_key(version: str) -> tuple[int, ...]:
    return tuple(int(part) for part in version.split("."))
