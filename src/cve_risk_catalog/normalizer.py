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
# CPE 2.3 logical values: "*" is ANY, "-" is NOT APPLICABLE (the field has no value).
_ANY = "*"
_NOT_APPLICABLE = "-"
_CONFIRMED = "confirmed"
_AMBIGUOUS = "ambiguous"


class AmbiguousApplicabilityError(ValueError):
    """CPE evidence names the product but cannot confirm the exact version; flag for review."""


class NotApplicableError(ValueError):
    """A valid CVE whose CPE evidence does not affect the target version; nothing to review."""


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
    return _match_status(match, dbms=dbms, version=version) == _CONFIRMED


def _match_status(match: CpeMatch, *, dbms: Dbms, version: str) -> str | None:
    """Return confirmed, ambiguous (names the product but cannot confirm the release), or None."""
    version = normalize_version(version)
    if not match.vulnerable or dbms_from_cpe(match.criteria) != dbms:
        return None
    parts = match.criteria.split(":")
    cpe_version = parts[5] if len(parts) > 5 else _ANY
    cpe_update = parts[6] if len(parts) > 6 else _ANY
    if cpe_version == _NOT_APPLICABLE:
        # "-" says the CPE has no version, not that every version is affected.
        return _AMBIGUOUS
    if cpe_version != _ANY and not _versions_equal(version, cpe_version):
        return None
    in_range = _in_range(
        version,
        start_including=match.version_start_including,
        start_excluding=match.version_start_excluding,
        end_including=match.version_end_including,
        end_excluding=match.version_end_excluding,
    )
    if not in_range:
        return None
    # A pre-release update (beta1, rc2) is a different build than the exact release.
    if cpe_update not in {_ANY, _NOT_APPLICABLE} or match.deployment_specific:
        return _AMBIGUOUS
    return _CONFIRMED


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
    """Flatten NVD configuration nodes while retaining vulnerable flags, bounds, and AND context."""
    matches: list[CpeMatch] = []

    def visit(node: object, deployment_specific: bool) -> None:
        if not isinstance(node, dict):
            return
        for raw in node.get("cpeMatch", []):
            match = _cpe_match_from_raw(raw, deployment_specific=deployment_specific)
            if match is not None:
                matches.append(match)
        for child in node.get("nodes", []):
            visit(child, deployment_specific)

    for configuration in configurations:
        if isinstance(configuration, dict):
            visit(configuration, _requires_other_application(configuration))
    return tuple(matches)


def _cpe_match_from_raw(raw: object, *, deployment_specific: bool = False) -> CpeMatch | None:
    if not isinstance(raw, dict) or not isinstance(raw.get("criteria"), str):
        return None
    return CpeMatch(
        criteria=raw["criteria"], vulnerable=raw.get("vulnerable") is True,
        version_start_including=raw.get("versionStartIncluding"),
        version_start_excluding=raw.get("versionStartExcluding"),
        version_end_including=raw.get("versionEndIncluding"),
        version_end_excluding=raw.get("versionEndExcluding"),
        deployment_specific=deployment_specific,
    )


def _requires_other_application(configuration: dict[str, Any]) -> bool:
    """True for an AND configuration that pairs the product with a non-vulnerable application.

    Operating-system and hardware prerequisites ("MongoDB running on Windows") only
    narrow the platform, so they still confirm the release.
    """
    if str(configuration.get("operator", "")).upper() != "AND":
        return False
    for node in configuration.get("nodes", []):
        for raw in node.get("cpeMatch", []) if isinstance(node, dict) else []:
            if isinstance(raw, dict) and raw.get("vulnerable") is False:
                parts = str(raw.get("criteria", "")).split(":")
                if len(parts) > 2 and parts[2] == "a":
                    return True
    return False


def _node_applies(
    node: object, *, dbms: Dbms, version: str, deployment_specific: bool = False
) -> tuple[bool, tuple[CpeMatch, ...], bool]:
    """Return (applies, evidence, ambiguous) for one configuration node."""
    if not isinstance(node, dict):
        return False, (), False

    terms: list[tuple[bool, tuple[CpeMatch, ...]]] = []
    ambiguous = False
    for raw in node.get("cpeMatch", []):
        match = _cpe_match_from_raw(raw, deployment_specific=deployment_specific)
        if match is not None:
            status = _match_status(match, dbms=dbms, version=version)
            applies = status == _CONFIRMED
            ambiguous = ambiguous or status == _AMBIGUOUS
            terms.append((applies, (match,) if applies else ()))
    for child in node.get("nodes", []):
        applies, evidence, child_ambiguous = _node_applies(
            child, dbms=dbms, version=version, deployment_specific=deployment_specific
        )
        ambiguous = ambiguous or child_ambiguous
        terms.append((applies, evidence))

    if not terms:
        return False, (), False

    operator = str(node.get("operator", "OR")).upper()
    if operator == "AND":
        applies = all(result for result, _ in terms)
        evidence = tuple(match for result, matches in terms if result for match in matches) if applies else ()
    else:
        applies = any(result for result, _ in terms)
        evidence = tuple(match for result, matches in terms if result for match in matches)

    if node.get("negate") is True:
        return not applies, (), False
    return applies, evidence, ambiguous


def _applicable_cpe_matches(
    configurations: Iterable[object], *, dbms: Dbms, version: str
) -> tuple[tuple[CpeMatch, ...], bool]:
    """Return the confirming evidence and whether any ambiguous evidence named the version."""
    applicable: list[CpeMatch] = []
    ambiguous = False
    for configuration in configurations:
        if not isinstance(configuration, dict):
            continue
        deployment_specific = _requires_other_application(configuration)
        for node in configuration.get("nodes", []):
            applies, evidence, node_ambiguous = _node_applies(
                node, dbms=dbms, version=version, deployment_specific=deployment_specific
            )
            ambiguous = ambiguous or node_ambiguous
            if applies:
                applicable.extend(evidence)
    return tuple(dict.fromkeys(applicable)), ambiguous


def normalize_nvd_cve(record: dict[str, object], *, dbms: Dbms, version: str) -> NormalizedCve:
    """Normalize one NVD 2.0 CVE object after confirming CPE applicability."""
    target_version = normalize_version(version)
    cve_id = normalize_cve_id(record.get("id"))
    descriptions = record.get("descriptions", [])
    description = _english_description(descriptions)
    applicable, ambiguous = _applicable_cpe_matches(
        record.get("configurations", []), dbms=dbms, version=target_version
    )
    if not applicable:
        if ambiguous:
            raise AmbiguousApplicabilityError(
                f"{cve_id} has only ambiguous CPE evidence for {dbms.value} {target_version}; flagged for review"
            )
        raise NotApplicableError(f"{cve_id} is not confirmed for {dbms.value} {target_version}")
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
