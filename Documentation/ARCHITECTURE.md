# Architecture

The application is a relational CVE catalog for MongoDB and Apache Cassandra.
It does not run a source-code static-analysis tool and it does not connect to a
running MongoDB or Cassandra server.

```text
NVD CVE API / saved NVD fixture
             |
             v
  CPE-aware adapter -> CVE/CVSS normalizer -> SQLAlchemy repository
                                                    |
                                  +-----------------+----------------+
                                  v                                  v
                         FastAPI version lookup             Critical-first report
```

The repository uses SQLite for local development. It will store DBMS products,
their eight selected versions, CVEs, CVSS assessments, affected-version links,
and ingestion snapshots. A CVE counts for a selected version only after its NVD
CPE configuration confirms that the product and version are affected.

The ranking orders eligible versions by Critical, then High, Medium, and Low CVE
counts. A criticality-weighted CVSS average is a tie-breaker; versions with no
scored CVEs are reported as insufficient evidence rather than least vulnerable.
