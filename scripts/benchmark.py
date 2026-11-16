"""Measure lookup and report latency against a running server (SRS 5.1).

The script builds a catalog in a temporary directory, starts the API with
Uvicorn in a separate process, and times HTTP requests from this process:

* cold: the first request after a fresh server start, repeated over several
  restarts (one restart per sample, so every sample is a true first request);
* warm: many requests to one server after a warm-up;
* during ingestion: lookups sent while a fixture ingestion writes to the catalog.

Datasets:

* ``nvd``: the saved NVD snapshots in data/nvd (real records).
* ``synthetic``: generated NVD-format records, for a catalog larger than the
  real one. ``--cves`` sets the count per DBMS.

Usage (from the repository root, in the project venv):

    python scripts/benchmark.py --dataset nvd
    python scripts/benchmark.py --dataset synthetic --cves 2500 --json results.json

Nothing here contacts NVD. Timings exclude NVD retrieval latency, as the SRS asks.
"""

from __future__ import annotations

import argparse
import json
import os
import platform
import random
import socket
import sqlite3
import statistics
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from cve_risk_catalog.config import SUPPORTED_VERSIONS
from cve_risk_catalog.db import AffectedVersion, Cve, create_engine_for, init_db, seed_supported_versions
from cve_risk_catalog.ingestion import IngestionService
from cve_risk_catalog.models import Dbms

ROOT = Path(__file__).resolve().parent.parent
SNAPSHOTS = {Dbms.MONGODB: ROOT / "data/nvd/nvd_mongodb.json", Dbms.CASSANDRA: ROOT / "data/nvd/nvd_cassandra.json"}
CPE = {Dbms.MONGODB: "mongodb:mongodb", Dbms.CASSANDRA: "apache:cassandra"}
TARGETS = [(dbms, version) for dbms, versions in SUPPORTED_VERSIONS.items() for version in versions]
TOKEN = "benchmark-token"
SLO_SECONDS = 2.0


# --- dataset ---------------------------------------------------------------

def synthetic_page(dbms: Dbms, count: int, *, year: int, seed: int) -> dict:
    """NVD CVE API 2.0 page with ``count`` records over the DBMS's four versions."""
    rng = random.Random(seed)
    versions = list(SUPPORTED_VERSIONS[dbms])
    records = []
    for number in range(1, count + 1):
        first = rng.randrange(len(versions))
        last = rng.randrange(first, len(versions))
        cve = {
            "id": f"CVE-{year}-{number:05d}",
            "published": "2026-01-01T00:00:00.000",
            "lastModified": "2026-01-02T00:00:00.000",
            "descriptions": [{"lang": "en", "value": f"Synthetic benchmark record {number} for {dbms.value}."}],
            "metrics": {},
            "configurations": [{"nodes": [{"operator": "OR", "negate": False, "cpeMatch": [{
                "vulnerable": True,
                "criteria": f"cpe:2.3:a:{CPE[dbms]}:*:*:*:*:*:*:*:*",
                "versionStartIncluding": versions[first],
                "versionEndIncluding": versions[last],
            }]}]}],
        }
        if rng.random() >= 0.05:  # about 5% stay unscored, as in real NVD data
            score = round(rng.uniform(1.0, 10.0), 1)
            cve["metrics"]["cvssMetricV31"] = [{
                "source": "nvd@nist.gov",
                "type": "Primary",
                "cvssData": {"version": "3.1", "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                             "baseScore": score},
            }]
        records.append({"cve": cve})
    return {"resultsPerPage": count, "startIndex": 0, "totalResults": count, "format": "NVD_CVE",
            "version": "2.0", "timestamp": "2026-11-16T00:00:00.000", "vulnerabilities": records}


def build_catalog(workdir: Path, dataset: str, cves: int) -> tuple[str, dict]:
    """Create and fill the catalog; return its URL and a description of its size."""
    fixtures = workdir / "fixtures"
    fixtures.mkdir()
    sources = {}
    for index, dbms in enumerate(SNAPSHOTS):
        if dataset == "nvd":
            sources[dbms] = SNAPSHOTS[dbms]
        else:
            path = fixtures / f"synthetic_{dbms.value}.json"
            path.write_text(json.dumps(synthetic_page(dbms, cves, year=2090 + index, seed=index)))
            sources[dbms] = path
    # A separate file for the during-ingestion test: new IDs, so the run really writes.
    load = synthetic_page(Dbms.MONGODB, max(cves, 1000), year=2080, seed=99)
    (fixtures / "ingestion_load.json").write_text(json.dumps(load))

    url = f"sqlite:///{workdir / 'catalog.sqlite3'}"
    engine = create_engine_for(url)
    init_db(engine)
    with Session(engine) as session, session.begin():
        seed_supported_versions(session)
    service = IngestionService(engine)
    started = time.perf_counter()
    for dbms, version in TARGETS:
        service.ingest_fixture(sources[dbms], dbms, version)
    load_seconds = time.perf_counter() - started
    with Session(engine) as session:
        size = {
            "cves": session.scalar(select(func.count()).select_from(Cve)),
            "affected_version_links": session.scalar(select(func.count()).select_from(AffectedVersion)),
            "versions": len(TARGETS),
            "load_seconds": round(load_seconds, 2),
        }
    engine.dispose()
    size["database_bytes"] = (workdir / "catalog.sqlite3").stat().st_size
    return url, size


# --- server ----------------------------------------------------------------

class Server:
    """One Uvicorn process. Readiness is checked with a TCP connect, never an HTTP
    request, so the first timed request is the first request the app serves."""

    def __init__(self, url: str, fixture_dir: Path) -> None:
        with socket.socket() as probe:
            probe.bind(("127.0.0.1", 0))
            self.port = probe.getsockname()[1]
        env = dict(os.environ, CVE_CATALOG_DATABASE_URL=url, CVE_CATALOG_OPERATOR_TOKEN=TOKEN,
                   CVE_CATALOG_FIXTURE_DIR=str(fixture_dir))
        self.process = subprocess.Popen(
            [sys.executable, "-m", "uvicorn", "--factory", "cve_risk_catalog.api:create_app",
             "--port", str(self.port), "--log-level", "warning", "--no-access-log"],
            env=env,
        )
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline:
            try:
                socket.create_connection(("127.0.0.1", self.port), timeout=0.2).close()
                return
            except OSError:
                time.sleep(0.02)
        self.stop()
        raise RuntimeError("The server did not start within 30 s")

    def stop(self) -> None:
        self.process.terminate()
        self.process.wait(timeout=10)

    def __enter__(self) -> Server:
        return self

    def __exit__(self, *_exc) -> None:
        self.stop()


def timed(port: int, path: str, *, method: str = "GET", body: dict | None = None) -> tuple[float, int, bytes]:
    data = json.dumps(body).encode() if body is not None else None
    request = urllib.request.Request(f"http://127.0.0.1:{port}{path}", data=data, method=method,
                                     headers={"Content-Type": "application/json", "X-Operator-Token": TOKEN})
    started = time.perf_counter()
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            payload = response.read()
            status = response.status
    except urllib.error.HTTPError as error:
        payload, status = error.read(), error.code
    return time.perf_counter() - started, status, payload


def lookup_path(index: int) -> str:
    dbms, version = TARGETS[index % len(TARGETS)]
    return f"/api/v1/dbms/{dbms.value}/versions/{version}/cves"


ENDPOINTS = {"lookup": lookup_path, "report": lambda _index: "/api/v1/report"}


# --- measurements ----------------------------------------------------------

def summary(samples: list[float], statuses: list[int]) -> dict:
    ordered = sorted(samples)
    p95 = statistics.quantiles(ordered, n=100, method="inclusive")[94] if len(ordered) > 1 else ordered[0]
    return {
        "requests": len(ordered),
        "non_200": sum(status != 200 for status in statuses),
        "p50_ms": round(statistics.median(ordered) * 1000, 2),
        "p95_ms": round(p95 * 1000, 2),
        "max_ms": round(ordered[-1] * 1000, 2),
    }


def measure_cold(url: str, fixture_dir: Path, restarts: int) -> dict:
    results = {}
    for name, path_for in ENDPOINTS.items():
        samples, statuses = [], []
        for restart in range(restarts):
            with Server(url, fixture_dir) as server:
                seconds, status, _ = timed(server.port, path_for(restart))
            samples.append(seconds)
            statuses.append(status)
        results[name] = summary(samples, statuses)
    return results


def measure_warm(port: int, requests: int, warmup: int) -> dict:
    results = {}
    for name, path_for in ENDPOINTS.items():
        for index in range(warmup):
            timed(port, path_for(index))
        samples, statuses = [], []
        for index in range(requests):
            seconds, status, _ = timed(port, path_for(index))
            samples.append(seconds)
            statuses.append(status)
        results[name] = summary(samples, statuses)
    return results


def measure_during_ingestion(port: int) -> dict:
    """Send lookups in a loop while one fixture ingestion runs on the server."""
    _, status, payload = timed(port, "/api/v1/ingestions", method="POST",
                               body={"dbms": "mongodb", "version": "7.0.0", "source": "fixture",
                                     "fixture": "ingestion_load.json"})
    if status != 202:
        raise RuntimeError(f"Ingestion did not start: {status} {payload[:200]!r}")
    run_id = json.loads(payload)["id"]

    finished = threading.Event()
    run_status = {}

    def watch() -> None:
        while not finished.is_set():
            _, _, body = timed(port, f"/api/v1/ingestions/{run_id}")
            run = json.loads(body)
            if run["status"] != "running":
                run_status.update(run)
                finished.set()
            time.sleep(0.05)

    watcher = threading.Thread(target=watch)
    started = time.perf_counter()
    watcher.start()
    samples, statuses = [], []
    index = 0
    while not finished.is_set():
        seconds, status, _ = timed(port, lookup_path(index))
        samples.append(seconds)
        statuses.append(status)
        index += 1
    watcher.join()
    result = summary(samples, statuses)
    result["ingestion_seconds"] = round(time.perf_counter() - started, 2)
    result["ingestion_status"] = run_status.get("status")
    result["ingestion_processed"] = run_status.get("processed")
    return result


def machine() -> dict:
    info = {
        "os": platform.platform(),
        "python": platform.python_version(),
        "sqlite": sqlite3.sqlite_version,
        "cpu_count": os.cpu_count(),
    }
    if sys.platform == "darwin":
        for key, name in (("cpu", "machdep.cpu.brand_string"), ("memory_bytes", "hw.memsize")):
            info[key] = subprocess.run(["sysctl", "-n", name], capture_output=True, text=True).stdout.strip()
    else:
        info["cpu"] = platform.processor() or platform.machine()
    try:
        from importlib.metadata import version
        info["libraries"] = {name: version(name) for name in ("fastapi", "uvicorn", "pydantic", "sqlalchemy")}
    except Exception:  # noqa: BLE001 - library versions are informative only
        pass
    return info


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--dataset", choices=("nvd", "synthetic"), default="nvd")
    parser.add_argument("--cves", type=int, default=2500, help="synthetic records per DBMS (default 2500)")
    parser.add_argument("--requests", type=int, default=300, help="warm requests per endpoint (default 300)")
    parser.add_argument("--warmup", type=int, default=20, help="untimed requests before warm timing (default 20)")
    parser.add_argument("--restarts", type=int, default=10, help="cold samples per endpoint (default 10)")
    parser.add_argument("--json", type=Path, help="also write the results to this file")
    args = parser.parse_args()

    missing = [str(path.relative_to(ROOT)) for path in SNAPSHOTS.values() if not path.is_file()]
    if args.dataset == "nvd" and missing:
        # The snapshots are not in git; README "Using real NVD data" shows how to download them.
        parser.error(f"missing NVD snapshot(s): {', '.join(missing)}. Download them as the README "
                     "describes (Using real NVD data), or use --dataset synthetic.")

    with tempfile.TemporaryDirectory(prefix="cve-benchmark-") as tmp:
        workdir = Path(tmp)
        url, size = build_catalog(workdir, args.dataset, args.cves)
        fixtures = workdir / "fixtures"
        cold = measure_cold(url, fixtures, args.restarts)
        with Server(url, fixtures) as server:
            warm = measure_warm(server.port, args.requests, args.warmup)
            during = measure_during_ingestion(server.port)

    results = {"dataset": args.dataset, "size": size, "machine": machine(),
               "cold": cold, "warm": warm, "lookup_during_ingestion": during}
    passed = all(results[state][name]["p95_ms"] < SLO_SECONDS * 1000 and results[state][name]["non_200"] == 0
                 for state in ("cold", "warm") for name in ENDPOINTS)
    results["meets_slo"] = passed

    print(json.dumps(results, indent=2))
    if args.json:
        args.json.write_text(json.dumps(results, indent=2) + "\n")
    return 0 if passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
