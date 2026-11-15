"""Stable domain records; persistence is implemented behind a later repository layer."""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum


class Dbms(StrEnum):
    MONGODB = "mongodb"
    CASSANDRA = "cassandra"


class Severity(StrEnum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


@dataclass(frozen=True, slots=True)
class CvssAssessment:
    """One score supplied by NVD for a CVE."""

    version: str
    base_score: float
    severity: Severity
    vector: str | None
    source: str | None
    assessment_type: str | None


@dataclass(frozen=True, slots=True)
class CpeMatch:
    """The product and version applicability data from an NVD configuration."""

    criteria: str
    vulnerable: bool
    version_start_including: str | None = None
    version_start_excluding: str | None = None
    version_end_including: str | None = None
    version_end_excluding: str | None = None
    # True when an AND configuration also requires another, non-vulnerable
    # application, e.g. MongoDB only as deployed inside Red Hat Satellite.
    deployment_specific: bool = False


@dataclass(frozen=True, slots=True)
class NormalizedCve:
    """A CVE confirmed by CPE/version evidence to affect one supported version."""

    cve_id: str
    dbms: Dbms
    version: str
    description: str
    canonical_cvss: CvssAssessment | None
    cpe_matches: tuple[CpeMatch, ...]
    nvd_url: str
    published_at: str | None
    last_modified_at: str | None
    raw_record_hash: str
