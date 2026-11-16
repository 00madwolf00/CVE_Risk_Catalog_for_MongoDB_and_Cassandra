# Data model

The catalog is a SQLite database defined with SQLAlchemy 2.x in
`src/cve_risk_catalog/db.py`. The schema is built by versioned Alembic
migrations (see [Migrations](#migrations)), and `seed_supported_versions` adds
the two products and eight versions. Timestamps are stored as ISO 8601 UTC
text. Foreign keys are enforced (`PRAGMA foreign_keys=ON` on every connection).

## Migrations

Migrations live in `src/cve_risk_catalog/migrations/versions/`. The current
history has one revision, `0001` (the initial schema). The API runs
`db.init_db` on start, which applies any pending migrations, so a normal start
always leaves the catalog up to date.

A catalog created before migrations existed has tables but no
`alembic_version` table. `init_db` adds its missing tables, marks it as
revision `0001`, and keeps its data.

To change the schema:

1. Edit the models in `db.py`.
2. Generate a migration and review it, since autogenerate can miss renames:
   `alembic revision --autogenerate -m "add cve.cwe_id"`
3. Apply it: `alembic upgrade head` (uses `CVE_CATALOG_DATABASE_URL`), or just
   start the API.
4. Run the tests. `tests/test_migrations.py` fails if the models and the
   migrations disagree.

`alembic history` lists revisions; `alembic downgrade -1` undoes the latest one.

```text
dbms_product 1--* product_version 1--* affected_version *--1 cve 1--* cvss_assessment
                                             |                 |
                                             1                 *--1 source_snapshot 1--* ingestion_run 1--* ingestion_diagnostic
                                             *
                                   affected_cpe_match
```

## Tables

### `dbms_product`: a supported DBMS

| Column | Type | Notes |
| --- | --- | --- |
| `id` | integer | primary key |
| `name` | text(32) | unique: `mongodb`, `cassandra` |
| `cpe_vendor`, `cpe_product` | text(64) | NVD CPE identity: `mongodb:mongodb`, `apache:cassandra` |

### `product_version`: one of the eight comparison targets

| Column | Type | Notes |
| --- | --- | --- |
| `id` | integer | primary key |
| `product_id` | integer | FK `dbms_product.id` |
| `version` | text(32) | for example `4.1.0`; unique with `product_id` |

### `cve`: one NVD CVE record, stored once however many versions it affects

| Column | Type | Notes |
| --- | --- | --- |
| `id` | integer | primary key |
| `cve_id` | text(32) | unique, upper case, for example `CVE-2024-1351` |
| `description` | text | English NVD description |
| `nvd_url` | text(256) | `https://nvd.nist.gov/vuln/detail/<cve_id>` |
| `published_at`, `last_modified_at` | text(32) | from NVD, nullable |
| `raw_record_hash` | text(64) | SHA-256 of the NVD record; a re-import with the same hash changes nothing |
| `snapshot_id` | integer | FK `source_snapshot.id`: the snapshot the stored record came from |

### `cvss_assessment`: the canonical CVSS score of a CVE

| Column | Type | Notes |
| --- | --- | --- |
| `id` | integer | primary key |
| `cve_pk` | integer | FK `cve.id`, cascade delete; indexed |
| `cvss_version` | text(8) | check: `4.0`, `3.1`, `3.0`, `2.0` |
| `base_score` | real | check: 0.0 to 10.0 |
| `severity` | text(16) | check: `critical`, `high`, `medium`, `low` |
| `vector`, `source`, `assessment_type` | text | from NVD, nullable |
| `is_canonical` | boolean | a partial unique index allows one canonical row per CVE |

A CVE without a score has **no** row here; it is never stored as `0`.

### `affected_version`: "this CVE affects this exact version"

| Column | Type | Notes |
| --- | --- | --- |
| `cve_pk` | integer | FK `cve.id`, cascade delete; primary key part |
| `version_pk` | integer | FK `product_version.id`; primary key part |

Indexed on `(version_pk, cve_pk)` for exact-version lookups.

### `affected_cpe_match`: the CPE evidence behind one link

| Column | Type | Notes |
| --- | --- | --- |
| `id` | integer | primary key |
| `cve_pk`, `version_pk` | integer | composite FK to `affected_version`, cascade delete |
| `criteria` | text(256) | CPE 2.3 string |
| `vulnerable` | boolean | NVD `vulnerable` flag |
| `version_start_including`, `version_start_excluding`, `version_end_including`, `version_end_excluding` | text(32) | NVD range bounds, nullable |

### `source_snapshot`: where and when data was retrieved

| Column | Type | Notes |
| --- | --- | --- |
| `id` | integer | primary key |
| `source_kind` | text(16) | check: `nvd_api`, `fixture` |
| `source_ref` | text(512) | NVD API URL or fixture file name |
| `retrieved_at` | text(32) | when the ingestion read the data |
| `nvd_timestamp` | text(32) | NVD's own response `timestamp`, nullable |

### `ingestion_run`: one attempt to import one version

| Column | Type | Notes |
| --- | --- | --- |
| `id` | integer | primary key |
| `dbms`, `version` | text(32) | the target |
| `source_kind`, `source_ref` | text | as in `source_snapshot` |
| `snapshot_id` | integer | FK `source_snapshot.id`; set only on success |
| `status` | text(16) | check: `running`, `succeeded`, `failed` |
| `started_at`, `finished_at` | text(32) | |
| `processed_count`, `accepted_count`, `duplicate_count`, `rejected_count`, `flagged_count` | integer | see the [API guide](API.md#run-status) |
| `failure_reason` | text(128) | fixed message; never provider details |

### `ingestion_diagnostic`: a record that needs review

| Column | Type | Notes |
| --- | --- | --- |
| `run_id` | integer | FK `ingestion_run.id`; primary key part |
| `record_number` | integer | position in the input; primary key part |
| `cve_id` | text(32) | nullable: an invalid record may have no usable ID |
| `status` | text(16) | check: `rejected`, `flagged` |
| `reason` | text(128) | |

## NVD field mapping

| NVD CVE API 2.0 field | Stored as |
| --- | --- |
| `cve.id` | `cve.cve_id` (validated as `CVE-YYYY-NNNN...`, upper-cased) |
| `cve.descriptions[lang="en"].value` | `cve.description` (a record without one is rejected) |
| `cve.published`, `cve.lastModified` | `cve.published_at`, `cve.last_modified_at` |
| `cve.metrics.cvssMetricV40/V31/V30/V2[]` | one canonical `cvss_assessment` row (see below) |
| `…cvssData.baseScore`, `vectorString` | `base_score`, `vector`; `severity` is derived from the score |
| `…source`, `…type` | `source`, `assessment_type` |
| `cve.configurations[].nodes[].cpeMatch[]` | decides applicability; confirming matches become `affected_cpe_match` rows |
| response `timestamp` | `source_snapshot.nvd_timestamp` |

NVD fields never appear in API responses directly; responses use the project's
own models.

**Canonical CVSS.** The first CVSS version present, in the order v4.0, v3.1,
v3.0, v2.0. Among several assessments of that version: `Primary` first, then
source `nvd@nist.gov`, then by source and vector text for a stable choice.

**Applicability.** For a target such as MongoDB 7.0.0, a CPE match confirms the
version when it is `vulnerable`, is an application (`a`) CPE for that product,
and either names the version exactly or has a `*` version with range bounds
that include it. `AND` and `negate` nodes are evaluated as NVD defines them.
These are *flagged* rather than confirmed: a `-` (not applicable) version, a
pre-release update such as `beta1`, and an `AND` configuration that requires
another, non-vulnerable application. Version comparison is numeric, so
`3.11.0` is greater than `3.2.0`.

## Ranking

Defined in `src/cve_risk_catalog/ranking.py` and `report.py`, following the SRS.

**Severity bands** of the canonical score: Critical 9.0-10.0, High 7.0-8.9,
Medium 4.0-6.9, Low 0.0-3.9. The bands for CVSS v2.0 are project-defined.

**Weighted CVSS average** per version, over scored CVEs only:

```text
weighted = sum(score x weight) / sum(weight)      weight: Critical 3, High 2, Medium 1, Low 1
```

Example: one Critical 9.8, one High 7.5 and one High 8.8 give
(9.8x3 + 7.5x2 + 8.8x2) / (3+2+2) = 62.0 / 7 = 8.86.
The sum uses `math.fsum`, so the result does not depend on record order.

**Order.** Eligible versions are sorted by descending Critical count, then High,
Medium and Low counts. The weighted average breaks a tie only when all four
counts match. Versions that are still equal share a rank (shown as `5=`) and
are displayed by DBMS and version.

**Eligibility.** A version needs at least one scored CVE. A version with only
unscored CVEs, or none, is reported as having insufficient CVSS evidence and is
never named most or least vulnerable.

Rankings describe only the NVD records in the catalog snapshot; NVD coverage
may be incomplete or delayed.
