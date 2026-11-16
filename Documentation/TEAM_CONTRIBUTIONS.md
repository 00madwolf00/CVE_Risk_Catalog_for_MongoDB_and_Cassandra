# Team ownership and four-commit plan

Each member works from the same Project 3 foundation, creates their own branch,
and authors their own commits. The work is separable because every module uses
the canonical CVE/CVSS records and Appendix B version list.

## Member 1 - CVSS and applicability analysis

**Status: all four Member 1 commits below are completed in this repository.**

1. `feat: normalize canonical CVSS and CPE version matches` — `normalizer.py`, fixtures, tests. **Completed in this repository.**
2. `feat: rank versions with Critical-first ordering` — `ranking.py`, tests.
3. `feat: explain version coverage and insufficient evidence` — `ranking.py`, report tests.
4. `test: cover CPE range and ambiguous-match edge cases` — normalizer fixtures/tests.

## Member 2 - relational catalog

**Status: all four Member 2 commits below are completed in this repository.**

1. `feat: add SQLAlchemy CVE catalog schema` — ORM tables, migrations, tests.
2. `feat: persist CVE assessments and affected-version links` — repository, tests.
3. `feat: make NVD imports idempotent` — repository/upsert tests.
4. `perf: index exact version CVE lookups` — repository query and benchmark test.

## Member 3 - NVD ingestion

1. `feat: retrieve paginated NVD CVE API results` — NVD client and retry tests.
2. `feat: import NVD fixtures through ingestion service` — ingestion service/tests.
3. `feat: record ingestion-run status and diagnostics` — service/repository tests.
4. `security: configure NVD API key and request limits` — settings, redaction tests.

## Member 4 - API, reports, and documentation

1. `feat: add version CVE lookup endpoint` — FastAPI routes/Pydantic schemas/tests.
2. `feat: add ranking and comparison report endpoint` — API/report tests.
3. `docs: add NVD setup, schema, and API guide` — README and documentation.
4. `test: add end-to-end eight-version comparison fixture` — integration test/report evidence.

## Integration rules

Run tests before every merge. Do not classify CVEs from description keywords;
use NVD CPE configuration evidence. No version with zero scored CVEs may be
reported as least vulnerable.
