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

## Current foundation

The scaffold defines the domain model, fixed version targets, dependencies, and
team ownership. Member 1's completed analysis features normalize CVSS metrics,
perform CPE-aware applicability checks, rank versions Critical-first, and
explain when a version lacks enough evidence to rank. The remaining team work
implements the SQLAlchemy repository, NVD ingestion, API, and report delivery.

## Safety and data handling

NVD responses and fixtures are data, never executable input. The application
uses NVD CPE configurations—not description keyword matching alone—to decide
whether a CVE applies to a selected version.

See [Architecture](Documentation/ARCHITECTURE.md) and the
[team plan](Documentation/TEAM_CONTRIBUTIONS.md).

## NVD client settings

Set these environment variables in the process that runs live ingestion.

| Variable | Default | Purpose |
| --- | --- | --- |
| `NVD_API_KEY` | Unset | Optional NVD key sent in the request header. |
| `NVD_REQUEST_INTERVAL_SECONDS` | `6` | Minimum interval between request starts for each client, including retries. |
| `NVD_TIMEOUT_SECONDS` | `15` | Network timeout in seconds. |
| `NVD_MAX_RETRIES` | `3` | Maximum retries per page after the first attempt. |
