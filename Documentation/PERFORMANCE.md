# Performance

SRS 5.1 requires that, for a dataset of at least eight supported versions, an
exact-version lookup and the full version-ranking report each complete within
**2 seconds at the 95th percentile**, excluding NVD retrieval latency. Results
must state the dataset size, the machine, and the cache state. Ingestion must not
block catalog reads indefinitely.

**Result: met.** On the real NVD data the warm p95 is 6 ms for a lookup and
16 ms for the report. Both stay under 2 s with 145 times as many CVEs.

## Method

`scripts/benchmark.py` measures the system as a client would use it:

1. Build a SQLite catalog in a temporary directory and import the dataset into
   all eight versions through `IngestionService`.
2. Start the API with Uvicorn in a separate process (one worker, as in the
   README) and send HTTP requests from the benchmark process.
3. Measure three states:
   - **Cold:** the first request to a newly started server. The server is
     restarted for every sample, with 10 samples per endpoint. Readiness is
     checked with a TCP connect, so no HTTP request warms the server first.
     The application, the connection pool and SQLAlchemy's query cache all
     start empty. The operating system's file cache is not flushed, because
     on macOS that needs `sudo purge`. The catalog files are 0.2 to 12 MB.
   - **Warm:** 300 timed requests per endpoint on one server, after 20 untimed
     ones.
   - **During ingestion:** lookups sent in a loop while a fixture ingestion
     of new synthetic MongoDB records writes to the catalog: 2,500 records in
     the first two datasets, 10,000 in the 20,000 CVE one.
4. Requests are sequential, with a new HTTP connection each time. Lookups
   cycle through the eight versions. The report endpoint is
   `GET /api/v1/report`, which ranks all eight versions.

p95 uses `statistics.quantiles(..., method="inclusive")`. With 10 cold samples,
p95 is close to the maximum. The script exits with status 1 if any cold or warm
p95 is 2 s or more, or if any response is not 200.

## Machine

| | |
| --- | --- |
| Computer | Apple M4, 10 cores, 16 GB memory |
| OS | macOS 26.6.2 (arm64) |
| Python | CPython 3.12.12 |
| SQLite | 3.50.4 |
| Libraries | FastAPI 0.116.2, Uvicorn 0.34.3, Pydantic 2.10.6, SQLAlchemy 2.0.58 (the locked versions) |
| Date | 2026-11-16 |

## Datasets

| Dataset | CVEs | CVE-version links | Database file | Import time |
| --- | ---: | ---: | ---: | ---: |
| **NVD snapshots** (`data/nvd`, real records) | 138 | 203 | 0.2 MB | 0.14 s |
| Synthetic, 2,500 per DBMS | 5,000 | 8,637 | 3.0 MB | 4.0 s |
| Synthetic, 10,000 per DBMS (stress) | 20,000 | 34,787 | 12.0 MB | 16.4 s |

The NVD snapshots were downloaded on 2026-10-26 and are not stored in git.
The README section "Using real NVD data" shows how to download them. A newer
download can contain more CVEs, so its timings will differ a little.

Each synthetic record affects a random range of its DBMS's four versions. About
5% have no CVSS score, and the rest have scores from 1.0 to 10.0. Every dataset
covers all eight supported versions.

## Results

Milliseconds. The SRS limit is 2,000 ms at p95.

### NVD snapshots (138 CVEs)

| Endpoint | Cache | Requests | p50 | **p95** | Max |
| --- | --- | ---: | ---: | ---: | ---: |
| Lookup | cold | 10 | 11.2 | **17.6** | 20.5 |
| Lookup | warm | 300 | 2.1 | **5.8** | 16.9 |
| Report | cold | 10 | 14.5 | **15.1** | 15.1 |
| Report | warm | 300 | 5.9 | **16.2** | 18.7 |
| Lookup during ingestion | warm | 29 | 21.8 | 49.1 | 49.9 |

### Synthetic, 5,000 CVEs

| Endpoint | Cache | Requests | p50 | **p95** | Max |
| --- | --- | ---: | ---: | ---: | ---: |
| Lookup | cold | 10 | 61.8 | **70.6** | 70.9 |
| Lookup | warm | 300 | 57.7 | **72.5** | 91.3 |
| Report | cold | 10 | 314.2 | **335.6** | 336.5 |
| Report | warm | 300 | 299.4 | **324.6** | 460.5 |
| Lookup during ingestion | warm | 4 | 254.3 | 355.4 | 355.6 |

### Synthetic stress, 20,000 CVEs

| Endpoint | Cache | Requests | p50 | **p95** | Max |
| --- | --- | ---: | ---: | ---: | ---: |
| Lookup | cold | 10 | 258.6 | **334.3** | 335.1 |
| Lookup | warm | 300 | 260.6 | **323.0** | 997.6 |
| Report | cold | 10 | 1,225.4 | **1,278.6** | 1,298.8 |
| Report | warm | 300 | 1,259.1 | **1,371.7** | 1,474.7 |
| Lookup during ingestion | warm | 2 | 1,628.8 | 2,299.8 | 2,374.3 |

All responses in all runs returned 200.

## Findings

- **The SRS target is met on the project dataset.** Using the real NVD
  snapshots, both endpoints are more than 100 times faster than the limit.
- **Cold and warm results are close.** A new server answers its first request
  in about the same time as later ones, so the server needs no warm-up.
- **Ingestion does not block reads.** Lookups continued during every
  ingestion, all returned 200, and each ingestion succeeded. SQLite allows only
  one writer, so a read can wait for an ingestion to commit. This waiting
  appears in the "during ingestion" rows.
- **Time grows with catalog size.** Both endpoints load every CVE of the
  versions they cover, so time is roughly linear in the catalog size. The
  report takes about 60 µs per CVE; at that rate it would reach 2 s at about
  30,000 CVEs. That is about 200 times the current NVD data for these two
  products, and new CVEs add up slowly.

  If the catalog ever gets that large, the first change would be to compute
  the severity counts in SQL (`GROUP BY` version and severity) instead of
  loading every record.

## Reproduce

From the repository root, in a venv installed from `requirements.txt`:

```bash
python scripts/benchmark.py --dataset nvd --json nvd.json
python scripts/benchmark.py --dataset synthetic --cves 2500 --json synthetic.json
python scripts/benchmark.py --dataset synthetic --cves 10000 --json stress.json   # slow: about 10 minutes
```

The script prints JSON with the dataset size, the machine details, and the
cold, warm and during-ingestion statistics. It works offline and never contacts
NVD. Each run uses its own temporary catalog and leaves `cve_catalog.sqlite3`
unchanged. Results vary between machines; record the machine with each result.
