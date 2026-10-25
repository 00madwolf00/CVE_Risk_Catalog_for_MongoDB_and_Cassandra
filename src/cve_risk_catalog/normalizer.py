"""Canonical CVSS selection and CPE-aware applicability checks for NVD records."""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Iterable
from typing import Any

from .models import CpeMatch, CvssAssessment, Dbms, NormalizedCve, Severity

_CVE_ID = re.compile(r"^CVE-\d{4}-\d{4,}$", re.IGNORECASE)
_VERSION = re.compile(r"^\d+(?:\.\d+)*$")
_METRIC_PRECEDENCE = (("cvssMetricV40", "4.0"), ("cvssMetricV31", "3.1"), ("cvssMetricV30", "3.0"), ("cvssMetricV2", "2.0"))
_PRODUCTS = {("mongodb", "mongodb"): Dbms.MONGODB, ("apache", "cassandra"): Dbms.CASSANDRA}


def normalize_cve_id(value: object) -> str:
    cve_id = str(value or "").upper().strip()
    if not _CVE_ID.fullmatch(cve_id):
        raise ValueError(f"Invalid CVE ID: {value!r}")
    return cve_id


def normalize_version(value: object) -> str:
    version = str(value or "").strip()
    if not _VERSION.fullmatch(version):
        raise ValueError(f"Unsupported version format: {value!r}")
    return version


def severity_from_cvss(score: float) -> Severity:
    if not 0.0 <= score <= 10.0:
        raise ValueError(f"CVSS score must be between 0.0 and 10.0: {score!r}")
    if score >= 9.0:
        return Severity.CRITICAL
    if score >= 7.0:
        return Severity.HIGH
    if score >= 4.0:
        return Severity.MEDIUM
    return Severity.LOW


def select_canonical_cvss(metrics: dict[str, object]) -> CvssAssessment | None:
    """Select one NVD score using the SRS v4.0 -> v3.1 -> v3.0 -> v2.0 order."""
    for metric_key, metric_version in _METRIC_PRECEDENCE:
        raw_assessments = metrics.get(metric_key, [])
        if not isinstance(raw_assessments, list):
            continue
        candidates = [_assessment(item, metric_version) for item in raw_assessments if isinstance(item, dict)]
        candidates = [candidate for candidate in candidates if candidate is not None]
        if candidates:
            return min(candidates, key=_assessment_preference)
    return None


def _assessment(item: dict[str, Any], metric_version: str) -> CvssAssessment | None:
    data = item.get("cvssData")
    if not isinstance(data, dict):
        return None
    try:
        score = float(data["baseScore"])
        severity = severity_from_cvss(score)
    except (KeyError, TypeError, ValueError) as exc:
        raise ValueError(f"Invalid NVD CVSS {metric_version} assessment") from exc
    return CvssAssessment(
        version=metric_version,
        base_score=score,
        severity=severity,
        vector=str(data["vectorString"]) if data.get("vectorString") else None,
        source=str(item["source"]) if item.get("source") else None,
        assessment_type=str(item["type"]) if item.get("type") else None,
    )


def _assessment_preference(assessment: CvssAssessment) -> tuple[int, int, str, str]:
    return (
        0 if (assessment.assessment_type or "").lower() == "primary" else 1,
        0 if (assessment.source or "").lower() == "nvd@nist.gov" else 1,
        assessment.source or "",
        assessment.vector or "",
    )


def dbms_from_cpe(criteria: str) -> Dbms | None:
    """Map only documented CPE vendor/product pairs; descriptions are never used."""
    parts = criteria.split(":")
    if len(parts) < 6 or parts[0:3] != ["cpe", "2.3", "a"]:
        return None
    return _PRODUCTS.get((parts[3].lower(), parts[4].lower()))


def cpe_match_applies(match: CpeMatch, *, dbms: Dbms, version: str) -> bool:
    """Confirm a supported exact version against one vulnerable NVD CPE criterion."""
    version = normalize_version(version)
    if not match.vulnerable or dbms_from_cpe(match.criteria) != dbms:
        return False
    parts = match.criteria.split(":")
    cpe_version = parts[5] if len(parts) > 5 else "*"
    if cpe_version not in {"*", "-"} and not _versions_equal(version, cpe_version):
        return False
    return _in_range(
        version,
        start_including=match.version_start_including,
        start_excluding=match.version_start_excluding,
        end_including=match.version_end_including,
        end_excluding=match.version_end_excluding,
    )


def _version_key(value: str) -> tuple[int, ...]:
    normalized = normalize_version(value)
    result = list(int(part) for part in normalized.split("."))
    while len(result) > 1 and result[-1] == 0:
        result.pop()
    return tuple(result)


def _versions_equal(left: str, right: str) -> bool:
    return _version_key(left) == _version_key(right)


def _in_range(
    version: str,
    *,
    start_including: str | None,
    start_excluding: str | None,
    end_including: str | None,
    end_excluding: str | None,
) -> bool:
    candidate = _version_key(version)
    if start_including and candidate < _version_key(start_including):
        return False
    if start_excluding and candidate <= _version_key(start_excluding):
        return False
    if end_including and candidate > _version_key(end_including):
        return False
    if end_excluding and candidate >= _version_key(end_excluding):
        return False
    return True


def extract_cpe_matches(configurations: Iterable[object]) -> tuple[CpeMatch, ...]:
    """Flatten NVD configuration nodes while retaining vulnerable flags and bounds."""
    matches: list[CpeMatch] = []

    def visit(node: object) -> None:
        if not isinstance(node, dict):
            return
        for raw in node.get("cpeMatch", []):
            match = _cpe_match_from_raw(raw)
            if match is not None:
                matches.append(match)
        for child in node.get("nodes", []):
            visit(child)

    for configuration in configurations:
        if isinstance(configuration, dict):
            visit(configuration)
    return tuple(matches)


def _cpe_match_from_raw(raw: object) -> CpeMatch | None:
    if not isinstance(raw, dict) or not isinstance(raw.get("criteria"), str):
        return None
    return CpeMatch(
        criteria=raw["criteria"], vulnerable=raw.get("vulnerable") is True,
        version_start_including=raw.get("versionStartIncluding"),
        version_start_excluding=raw.get("versionStartExcluding"),
        version_end_including=raw.get("versionEndIncluding"),
        version_end_excluding=raw.get("versionEndExcluding"),
    )


def _node_applies(node: object, *, dbms: Dbms, version: str) -> tuple[bool, tuple[CpeMatch, ...]]:
    if not isinstance(node, dict):
        return False, ()

    terms: list[tuple[bool, tuple[CpeMatch, ...]]] = []
    for raw in node.get("cpeMatch", []):
        match = _cpe_match_from_raw(raw)
        if match is not None:
            applies = cpe_match_applies(match, dbms=dbms, version=version)
            terms.append((applies, (match,) if applies else ()))
    for child in node.get("nodes", []):
        terms.append(_node_applies(child, dbms=dbms, version=version))

    if not terms:
        return False, ()

    operator = str(node.get("operator", "OR")).upper()
    if operator == "AND":
        applies = all(result for result, _ in terms)
        evidence = tuple(match for result, matches in terms if result for match in matches) if applies else ()
    else:
        applies = any(result for result, _ in terms)
        evidence = tuple(match for result, matches in terms if result for match in matches)

    if node.get("negate") is True:
        return not applies, ()
    return applies, evidence


def _applicable_cpe_matches(configurations: Iterable[object], *, dbms: Dbms, version: str) -> tuple[CpeMatch, ...]:
    applicable: list[CpeMatch] = []
    for configuration in configurations:
        if not isinstance(configuration, dict):
            continue
        for node in configuration.get("nodes", []):
            applies, evidence = _node_applies(node, dbms=dbms, version=version)
            if applies:
                applicable.extend(evidence)
    return tuple(dict.fromkeys(applicable))


def normalize_nvd_cve(record: dict[str, object], *, dbms: Dbms, version: str) -> NormalizedCve:
    """Normalize one NVD 2.0 CVE object after confirming CPE applicability."""
    target_version = normalize_version(version)
    cve_id = normalize_cve_id(record.get("id"))
    descriptions = record.get("descriptions", [])
    description = _english_description(descriptions)
    applicable = _applicable_cpe_matches(record.get("configurations", []), dbms=dbms, version=target_version)
    if not applicable:
        raise ValueError(f"{cve_id} is not confirmed for {dbms.value} {target_version}")
    canonical = select_canonical_cvss(record.get("metrics", {}) if isinstance(record.get("metrics"), dict) else {})
    raw = json.dumps(record, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return NormalizedCve(
        cve_id=cve_id, dbms=dbms, version=target_version, description=description,
        canonical_cvss=canonical, cpe_matches=applicable,
        nvd_url=f"https://nvd.nist.gov/vuln/detail/{cve_id}",
        published_at=str(record["published"]) if record.get("published") else None,
        last_modified_at=str(record["lastModified"]) if record.get("lastModified") else None,
        raw_record_hash=hashlib.sha256(raw).hexdigest(),
    )


def _english_description(value: object) -> str:
    if not isinstance(value, list):
        raise ValueError("NVD CVE has no descriptions")
    for description in value:
        if isinstance(description, dict) and description.get("lang") == "en" and description.get("value"):
            return str(description["value"]).strip()
    raise ValueError("NVD CVE has no English description")
