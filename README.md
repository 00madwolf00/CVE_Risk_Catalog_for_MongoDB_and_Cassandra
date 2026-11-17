# CVE Risk Catalog for MongoDB and Cassandra

This project implements Final Project 3: a relational CVE catalog populated from
National Vulnerability Database (NVD) data for MongoDB and Apache Cassandra.
It compares the eight exact versions listed in the project SRS and identifies
the most and least vulnerable eligible version with a Critical-first ranking.

## Supported comparison versions

| DBMS | Versions |
| --- | --- |
| MongoDB | 4.4.0, 5.0.0, 6.0.0, 7.0.0 |
| Apache Cassandra | 3.0.0, 3.11.0, 4.0.0, 4.1.0 |

## What it does

1. **Ingest**: download CVEs from the NVD CVE API 2.0, or load a saved
   NVD-format JSON file (a *fixture*), for one supported version at a time.
2. **Confirm**: keep a CVE for a version only when its NVD CPE configuration
   confirms that exact version. CVEs with ambiguous CPE evidence are flagged for
   review instead of counted.
3. **Store**: save CVEs, their canonical CVSS score, affected-version links,
   CPE evidence and NVD provenance in a SQLite database through SQLAlchemy.
4. **Serve**: look up the CVEs for one version, and produce the eight-version
   comparison report, through a versioned HTTP JSON API.

## Install

CPython 3.12.x is required, as the SRS specifies. From the repository root:

**Ubuntu / macOS**

```bash
python3.12 -m venv .venv
source .venv/bin/activate
pip install -r requirements-test.txt
pip install --no-deps -e .
```

**Windows (PowerShell)**

```powershell
py -3.12 -m venv .venv
.venv\Scripts\Activate.ps1
pip install -r requirements-test.txt
pip install --no-deps -e .
```

### Pinned versions

The lock files pin every package to an exact version, so each install gets the
same libraries:

| File | Contents |
| --- | --- |
| `requirements.txt` | the application: FastAPI 0.116.2, Uvicorn 0.34.3, Pydantic 2.10.6, SQLAlchemy 2.0.58, Alembic 1.20.1, and their dependencies |
| `requirements-test.txt` | the same, plus `httpx` 0.28.1 for FastAPI's test client |

A production install needs only `requirements.txt`. `pyproject.toml` allows
only the SRS release series (for example `fastapi>=0.116,<0.117`) and
Python 3.12.

To change a version, edit `pyproject.toml`, then regenerate both locks with
[uv](https://docs.astral.sh/uv/). The exact command is in the header of each
file. Run the tests before you commit.

## Quick start with the bundled fixture

This loads `examples/eight_version_fixture.json` (synthetic, designed for the
end-to-end test) and prints the comparison report. No network is needed.

**Ubuntu / macOS**

```bash
export CVE_CATALOG_OPERATOR_TOKEN=change-me
export CVE_CATALOG_FIXTURE_DIR=examples
uvicorn --factory cve_risk_catalog.api:create_app --port 8000
```

**Windows (PowerShell)**

```powershell
$env:CVE_CATALOG_OPERATOR_TOKEN = "change-me"
$env:CVE_CATALOG_FIXTURE_DIR = "examples"
uvicorn --factory cve_risk_catalog.api:create_app --port 8000
```

In a second terminal, ingest one version, then read the results:

```bash
curl -X POST http://localhost:8000/api/v1/ingestions \
  -H "X-Operator-Token: change-me" -H "Content-Type: application/json" \
  -d '{"dbms": "mongodb", "version": "7.0.0", "source": "fixture", "fixture": "eight_version_fixture.json"}'

curl http://localhost:8000/api/v1/ingestions/1
curl http://localhost:8000/api/v1/dbms/mongodb/versions/7.0.0/cves
curl http://localhost:8000/api/v1/report/text
```

Repeat the `POST` for each of the eight versions to fill the whole report.
Interactive API documentation is at <http://localhost:8000/docs>, and the
OpenAPI schema at `/openapi.json`. See the [API guide](Documentation/API.md).

## Using real NVD data

- **Live**: send `"source": "nvd_api"` (the default) in the ingestion request.
  The server downloads the version's CVEs from NVD. Without an API key, NVD
  allows about 5 requests per 30 seconds, so the client waits 6 seconds between
  requests.
- **Saved snapshot**: download once and ingest the file as a fixture, so every
  run uses the same data:

  ```bash
  mkdir -p data/nvd
  curl -o data/nvd/nvd_mongodb.json \
    "https://services.nvd.nist.gov/rest/json/cves/2.0?virtualMatchString=cpe:2.3:a:mongodb:mongodb&resultsPerPage=2000"
  curl -o data/nvd/nvd_cassandra.json \
    "https://services.nvd.nist.gov/rest/json/cves/2.0?virtualMatchString=cpe:2.3:a:apache:cassandra&resultsPerPage=2000"
  ```

  Then use `"fixture": "nvd_mongodb.json"` with the default fixture directory
  `data/nvd`. One file per DBMS serves all four of its versions: CVEs for other
  versions are counted as *not applicable* and skipped.

## Configuration

| Variable | Default | Purpose |
| --- | --- | --- |
| `CVE_CATALOG_DATABASE_URL` | `sqlite:///cve_catalog.sqlite3` | Catalog database. Tables and the eight versions are created on start. |
| `CVE_CATALOG_OPERATOR_TOKEN` | Unset | Required in the `X-Operator-Token` header to start an ingestion. **When unset, starting an ingestion is disabled.** Read-only endpoints never need it. |
| `CVE_CATALOG_FIXTURE_DIR` | `data/nvd` | The only directory fixture ingestion can read. Requests name a file, never a path. |
| `NVD_API_KEY` | Unset | Optional NVD key, sent in the request header. |
| `NVD_REQUEST_INTERVAL_SECONDS` | `6` | Minimum interval between request starts for each client, including retries. |
| `NVD_TIMEOUT_SECONDS` | `15` | Network timeout in seconds. |
| `NVD_MAX_RETRIES` | `3` | Maximum retries per page after the first attempt. |

## Run the tests

```bash
python -m unittest discover -s tests
```

The tests need no network. `tests/test_end_to_end.py` ingests all eight versions
from `examples/eight_version_fixture.json` through the API and checks the full
report, including ties, the weighted-CVSS tie-breaker and an unscored-only version.

## Troubleshooting

| Symptom | Cause and fix |
| --- | --- |
| `403 ingestion_disabled` | `CVE_CATALOG_OPERATOR_TOKEN` is not set in the server's environment. Set it and restart. |
| `401 unauthorized` | The `X-Operator-Token` header is missing or does not match the server's token. |
| `404 fixture_not_found` | The file is not in `CVE_CATALOG_FIXTURE_DIR`. Paths are relative to the directory the server was started from. |
| `422 invalid_request` on `fixture` | Give only a `.json` file name, such as `nvd_mongodb.json`, not a path. |
| `503 catalog_unavailable` on a lookup | No successful ingestion for that version yet. Ingest it first. |
| Run status `failed`, reason `NVD retrieval failed` | NVD was unreachable or rate-limited. Wait and retry, set `NVD_API_KEY`, or ingest a saved snapshot. Previously accepted data is kept. |
| A version shows `-` in the Rank column | It has no scored CVEs: insufficient CVSS evidence, so it is excluded from most/least. |
| `ModuleNotFoundError: httpx` in tests | Install the test lock: `pip install -r requirements-test.txt`. |
| Windows: `Activate.ps1 cannot be loaded` | Run `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned` once, or use `.venv\Scripts\activate.bat` in cmd. |

## Safety and data handling

NVD responses and fixtures are data, never executable input. The application
uses NVD CPE configurations, not description keyword matching, to decide
whether a CVE applies to a selected version. Error responses do not include
database or NVD provider details.

## Documentation

- [Architecture](Documentation/ARCHITECTURE.md)
- [API guide](Documentation/API.md): endpoints, examples and error codes
- [Data model](Documentation/DATA_MODEL.md): schema, data dictionary, NVD field mapping and the ranking formula
- [Performance](Documentation/PERFORMANCE.md): lookup and report latency against the SRS 2 s p95 target, and how to rerun the benchmark
- [Team plan](Documentation/TEAM_CONTRIBUTIONS.md)
