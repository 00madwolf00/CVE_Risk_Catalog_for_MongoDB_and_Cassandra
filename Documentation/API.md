# API guide

All endpoints are under `/api/v1` and return JSON, except `/report/text`.
FastAPI also serves interactive documentation at `/docs` and the OpenAPI
schema at `/openapi.json`.

| Method | Path | Access | Purpose |
| --- | --- | --- | --- |
| `GET` | `/api/v1/versions` | open | The eight supported versions |
| `POST` | `/api/v1/ingestions` | operator token | Start an ingestion |
| `GET` | `/api/v1/ingestions` | open | Recent ingestion runs, newest first |
| `GET` | `/api/v1/ingestions/{id}` | open | Status, counts and diagnostics of one run |
| `GET` | `/api/v1/dbms/{dbms}/versions/{version}/cves` | open | CVEs confirmed for one exact version |
| `GET` | `/api/v1/report` | open | Eight-version comparison report (JSON) |
| `GET` | `/api/v1/report/text` | open | The same report as plain text |

Only starting an ingestion changes the catalog. It requires the
`X-Operator-Token` header and is disabled when the server has no
`CVE_CATALOG_OPERATOR_TOKEN`. No endpoint edits or deletes accepted CVEs.

## Errors

Every error has the same shape:

```json
{"error": {"code": "unsupported_version", "message": "Unsupported mongodb version '7.0.1'; supported: 4.4.0, 5.0.0, 6.0.0, 7.0.0"}}
```

| Status | Code | When |
| --- | --- | --- |
| 401 | `unauthorized` | `X-Operator-Token` is missing or wrong |
| 403 | `ingestion_disabled` | The server has no operator token configured |
| 404 | `unsupported_dbms` | DBMS is not `mongodb` or `cassandra` |
| 404 | `unsupported_version` | Version is not one of the eight targets |
| 404 | `run_not_found` | No ingestion run with that ID |
| 404 | `fixture_not_found` | No such file in the fixture directory |
| 422 | `invalid_request` | Malformed body, unknown field, bad filter value or bad CVE ID |
| 503 | `catalog_unavailable` | The version has never been ingested, or the database cannot be read |

A lookup for an ingested version with no matching CVEs is **not** an error:
it returns `200` with an empty `results` list.

## Start an ingestion

```bash
curl -i -X POST http://localhost:8000/api/v1/ingestions \
  -H "X-Operator-Token: change-me" -H "Content-Type: application/json" \
  -d '{"dbms": "cassandra", "version": "4.1.0", "source": "fixture", "fixture": "nvd_cassandra.json"}'
```

| Field | Required | Values |
| --- | --- | --- |
| `dbms` | yes | `mongodb`, `cassandra` |
| `version` | yes | one of the eight targets |
| `source` | no | `nvd_api` (default) or `fixture` |
| `fixture` | with `fixture` only | a `.json` file name inside `CVE_CATALOG_FIXTURE_DIR` |

The response is `202 Accepted`, with a `Location` header such as
`/api/v1/ingestions/3`, and the run with `"status": "running"`. The import
continues in the background; poll the `Location` URL until the status is
`succeeded` or `failed`.

## Run status

```bash
curl http://localhost:8000/api/v1/ingestions/3
```

```json
{
  "id": 3, "dbms": "cassandra", "version": "4.1.0",
  "source_kind": "fixture", "source_ref": "nvd_cassandra.json",
  "status": "succeeded",
  "started_at": "2026-11-16T19:37:37+00:00", "finished_at": "2026-11-16T19:37:37+00:00",
  "processed": 16, "accepted": 6, "duplicate": 0, "rejected": 0, "flagged": 0,
  "failure_reason": null,
  "diagnostics": []
}
```

- `processed`: records read. `accepted`: distinct CVEs confirmed for the version.
- `duplicate`: repeated records in the input, plus accepted CVEs already stored unchanged.
- `rejected`: invalid records (for example a bad CVE ID or CVSS value).
- `flagged`: CVEs whose CPE evidence names the product but cannot confirm the
  exact version (a `-` version, a pre-release such as `4.0.0:beta1`, or a
  configuration that requires another application). They are listed in
  `diagnostics` for review and are not counted.
- CVEs that simply affect other versions are not counted in any of these and
  produce no diagnostic.

## Look up CVEs for a version

```bash
curl "http://localhost:8000/api/v1/dbms/mongodb/versions/7.0.0/cves?severity=critical"
```

Optional filters:

| Parameter | Values |
| --- | --- |
| `severity` | `critical`, `high`, `medium`, `low`, or `unscored` (CVEs with no CVSS) |
| `cve_id` | one CVE ID, any case |
| `source` | `nvd_api` or `fixture` |

```json
{
  "dbms": "mongodb", "version": "7.0.0", "count": 1,
  "results": [{
    "cve_id": "CVE-2024-1351",
    "description": "...",
    "cvss": {"score": 9.8, "severity": "critical", "cvss_version": "3.1",
             "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "source": "nvd@nist.gov"},
    "affected_dbms": "mongodb", "affected_version": "7.0.0",
    "cpe_evidence": [{"criteria": "cpe:2.3:a:mongodb:mongodb:*:*:*:*:*:*:*:*",
                      "version_start_including": "7.0.0", "version_start_excluding": null,
                      "version_end_including": null, "version_end_excluding": "7.0.6"}],
    "published_at": "...", "last_modified_at": "...",
    "provenance": {"nvd_url": "https://nvd.nist.gov/vuln/detail/CVE-2024-1351",
                   "source_kind": "fixture", "source_ref": "nvd_mongodb.json",
                   "retrieved_at": "2026-11-16T19:29:55+00:00", "nvd_timestamp": "2026-10-26T22:34:33.426"}
  }]
}
```

`cvss` is `null` when NVD supplies no score; it is never reported as `0`.

## Comparison report

`GET /api/v1/report` returns:

- `most_vulnerable`, `least_vulnerable`: `{dbms, version, rank, tied}`, or `null`
  when no version has scored CVEs.
- `versions`: all eight versions in rank order, then the unranked ones. Each has
  `cve_total`, `critical`, `high`, `medium`, `low`, `unscored`, `weighted_cvss`,
  `rank` (`null` when excluded), `tied`, `eligible`, `explanation`, and `source`
  (the snapshot of the version's latest successful ingestion, with its
  `flagged_for_review` count).
- `method`: the matching, scoring and ranking rules, as sentences.

`GET /api/v1/report/text` returns the same report for people to read:

```text
Rank  DBMS       Version  CVEs  Critical  High  Medium  Low  Unscored  Weighted CVSS
   1  mongodb    7.0.0     112         5    67      35    5         0           7.17
   2  mongodb    6.0.0      30         3    14      13    0         0           7.74
 ...
```

A tied rank is shown as `5=`. See [Data model](DATA_MODEL.md#ranking) for the formula.
