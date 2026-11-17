# Architecture

The application is a relational CVE catalog for MongoDB and Apache Cassandra.
It does not run a source-code static-analysis tool and it does not connect to a
running MongoDB or Cassandra server.

```text
NVD CVE API (nvd_client.py) / saved NVD fixture
             |
             v
  ingestion.py: run tracking -> normalizer.py: CPE check + canonical CVSS
             |
             v
  repository.py (SQLAlchemy) -> SQLite tables (db.py)
             |
   +---------+-----------------------+
   v                                 v
 version lookup              ranking.py -> report.py
   |                                 |
   +------------ api.py (FastAPI) ---+
```

| Module | Responsibility |
| --- | --- |
| `nvd_client.py` | Paged NVD CVE API 2.0 requests with rate limiting, timeouts and retries |
| `normalizer.py` | Confirms exact-version applicability from CPE data; selects the canonical CVSS |
| `ingestion.py` | Records each ingestion run, sorts records into accepted, flagged, rejected or not applicable, and commits in one transaction |
| `repository.py` | The only module that reads or writes catalog tables; returns domain records |
| `ranking.py` | Severity counts, weighted CVSS, Critical-first order, evidence coverage |
| `report.py` | The eight-version comparison report and its text form |
| `api.py` | HTTP routes, request validation, access control and error responses |

The repository uses SQLite for local development. It stores DBMS products,
their eight selected versions, CVEs, CVSS assessments, affected-version links,
source snapshots and ingestion runs; see [Data model](DATA_MODEL.md). A CVE
counts for a selected version only after its NVD CPE configuration confirms
that the product and version are affected.

The ranking orders eligible versions by Critical, then High, Medium, and Low CVE
counts. A criticality-weighted CVSS average is a tie-breaker; versions with no
scored CVEs are reported as insufficient evidence rather than least vulnerable.
