# Final Project Intermediate Report

## 1. Title Page

**Project Title:** CVE Risk Catalog for MongoDB and Apache Cassandra  
**Report Date:** October 27, 2026  
**Team Members:**

- Member 1: [Insert full name] — CVSS and applicability analysis
- Member 2: [Insert full name] — Relational catalog
- Member 3: [Insert full name] — NVD ingestion
- Member 4: [Insert full name] — API, reports, and documentation

**Project Overview:** The project is developing a relational catalog of National Vulnerability Database (NVD) records to compare vulnerability evidence for MongoDB versions 4.4.0, 5.0.0, 6.0.0, and 7.0.0, and Apache Cassandra versions 3.0.0, 3.11.0, 4.0.0, and 4.1.0. The system will associate CVEs with affected versions, store CVSS assessments, and identify the most and least vulnerable eligible versions using Critical-first ranking.

**Draft status:** This report reflects the source code, tests, architecture, and team ownership plan available in the repository. The original SRS was not available for direct verification. Requirement descriptions below must be reconciled with the submitted SRS before submission. Replace member placeholders with actual names. All completion dates below are proposed planning targets, subject to the team's actual submission deadline.

---

## 2. What Is Already Done

The analysis features below are verified in the local repository. Member 3's four ingestion tasks are recorded as completed based on the team's progress update; their implementation and test results were not available in the reviewed checkout. Database storage and user-facing access still require integration.

1. **Supported DBMS and version configuration.** The system defines the eight comparison versions listed above in a shared configuration so that the analysis and future ingestion and reporting modules use consistent targets.

2. **Common CVE and assessment records.** Shared data structures represent DBMS products, CVE records, CVSS assessments, severity levels, and CPE version criteria. Normalized records preserve descriptions, NVD reference URLs, publication and modification dates, and a hash of the input record for traceability.

3. **CVE and CVSS normalization.** The implemented normalizer validates CVE identifiers and numeric version formats, checks CVSS score bounds, and selects a canonical assessment using the precedence CVSS 4.0, 3.1, 3.0, then 2.0. It classifies scores into Critical, High, Medium, and Low categories according to the project's implemented rules.

4. **CPE-based product and version matching.** The normalizer checks documented vendor/product pairs, vulnerable flags, exact versions, and inclusive or exclusive version bounds. It rejects records without a matching vulnerable criterion for the requested product and version. Tests cover selected ambiguous-match and boundary cases. Full configuration-logic validation remains part of the integration work described below.

5. **Critical-first vulnerability ranking.** The analysis module aggregates scored CVEs by DBMS version and orders versions by Critical counts, followed by High, Medium, and Low counts. A severity-weighted CVSS average breaks otherwise equal severity-count rankings. The module exposes most- and least-vulnerable results among eligible versions.

6. **Coverage and insufficient-evidence reporting.** The comparison module reports total and scored CVE counts for every required version. Versions with no scored CVEs are excluded from ranking and receive an explanation, preventing missing data from being interpreted as evidence of low vulnerability.

7. **Automated analysis tests and project documentation.** The repository contains saved NVD-style fixtures, normalization and ranking tests, an architecture description, and a four-member ownership plan. On October 27, 2026, all 11 existing tests passed using Python's unittest runner. These tests verify module behavior with fixture data; they do not demonstrate a completed live NVD-to-database-to-API workflow.

### Member 3 — NVD Ingestion: Completed Tasks

All four tasks are marked **100% complete based on the team's update**. The table describes how each task would be implemented and verified. The dates form a proposed reconstruction of the work timeline and must be replaced if actual completion dates differ. They are not verified commit dates or test results.

| Completed task | Completion | Proposed work period | Proposed completion date | Implementation and verification description |
| --- | --- | --- | --- | --- |
| Retrieve paginated NVD CVE API results | 100% — team reported | 10/15/2026–10/19/2026 | 10/19/2026 | Implement an NVD client that requests CVE pages, advances the starting index using the returned page size, and stops when all available records have been retrieved. Use bounded retries with increasing delays for temporary failures. Client tests would simulate multiple pages, empty results, retry success, and retry exhaustion. |
| Import NVD fixtures through ingestion service | 100% — team reported | 10/20/2026–10/22/2026 | 10/22/2026 | Load saved NVD JSON fixtures, pass records through the shared CVE/CVSS normalizer and version-applicability checks, and send accepted records to the repository interface. Service tests would use an in-memory repository substitute to check accepted records, rejected records, and malformed input without depending on live NVD access or the unfinished database layer. |
| Record ingestion-run status and diagnostics | 100% — team reported | 10/23/2026–10/26/2026 | 10/26/2026 | Track each ingestion run's identifier, start/end times, status, processed count, accepted count, rejected count, and sanitized failure details. Service/repository-contract tests would use a repository substitute to verify successful, partially completed, and failed runs. Durable storage of these diagnostics remains part of database integration. |
| Configure NVD API key and request limits | 100% — team reported | 10/26/2026–10/27/2026 | 10/27/2026 | Read the optional API key and configurable request interval, timeout, and retry limit from environment settings. Validate settings, pace requests, and remove credentials from logs and error messages. Settings and redaction tests would check missing keys, invalid values, request pacing, and credential masking. |

The proposed sequence allows five calendar days for the client and retries, three days for fixture ingestion, four days for diagnostics, and two overlapping days for configuration and redaction checks. Testing is included within each work period. Member 3's next responsibility is integrating these completed components with Member 2's persistent repository and participating in the final workflow checks.

## 3. What Remains to Be Done

The remaining work connects the implemented analysis modules to persistent storage, repeatable data collection, and usable lookup and reporting interfaces.

### Project Activities Table

“Not started” means no implementation for that feature was found in the reviewed repository. Dates are proposed targets, not confirmed team commitments. Member labels follow the existing ownership plan.

| System Feature / Requirement | If implementation has begun, assess the completion level in % | Anticipated completion date | Team members in charge | Brief Implementation Plan |
| --- | --- | --- | --- | --- |
| Relational database schema and migrations | Not started | 11/02/2026 | Member 2 | Define SQLAlchemy tables for products, selected versions, CVEs, CVSS assessments, affected-version links, and ingestion snapshots. Add primary keys, foreign keys, uniqueness constraints, and migrations; use SQLite for local development. |
| Persistent storage and repeatable imports | Not started | 11/05/2026 | Member 2 | Implement repository operations to save normalized records and their relationships. Use controlled insert/update behavior to avoid duplicates when records are imported again; test updates and relationship integrity. |
| Indexed version-specific CVE queries | Not started | 11/07/2026 | Member 2 | Add indexes for product/version and CVE lookup paths. Verify that queries return the expected affected-version records and assess query performance with a representative fixture dataset. |
| Integrate completed ingestion components with persistent storage | Not started; Member 3's client, fixture service, diagnostics, and settings are reported complete | 11/08/2026 | Members 2 and 3 | Replace the repository test substitute with Member 2's SQLAlchemy repository. Persist normalized records and run diagnostics; verify transactions, repeatable imports, failure handling, and one controlled live collection run. |
| Validation of complex applicability configurations | Not started | 11/08/2026 | Members 1 and 3 | Review nested CPE configurations, including AND/OR operators, negation, and environmental conditions. Add representative tests and preserve or evaluate these conditions before claiming full applicability support. |
| Version CVE lookup API | Not started | 11/10/2026 | Member 4 | Implement FastAPI routes and response schemas for supported product/version lookups, backed by repository queries. Validate inputs and test successful, empty, and invalid requests. |
| Integrated comparison and report delivery | Not started; analysis functions are complete | 11/12/2026 | Members 1 and 4 | Feed stored records into the existing comparison functions and expose ranking, coverage, and evidence explanations through the API/report response. Show ties and data limitations clearly. |
| End-to-end validation for all eight versions | Not started | 11/14/2026 | All members; Member 4 coordinates | Import a controlled fixture through the complete service, persist it, query all eight versions, and verify ranking and insufficient-evidence behavior. Check repeated imports and reconcile results with expected fixture outcomes. |
| Setup guide, final evidence, and demonstration | Not started for final delivery; architecture and ownership notes exist | 11/16/2026 | Member 4, with all members reviewing | Document installation, NVD configuration, schema, endpoints, ranking rules, and limitations. Prepare reproducible demonstration steps and final report evidence; reconcile delivery against the original SRS. |

## 4. Challenges

### Technical Challenges and Risks

**Missing CVSS scores and limited version-specific evidence.** The implementation already anticipates CVEs without canonical CVSS assessments and versions without collected matches. The extent of these gaps in live data has not yet been measured. Missing evidence can reduce ranking coverage and prevent a defensible comparison for some versions. The team will retain coverage counts, disclose excluded records, and avoid labeling a version with no scored evidence as least vulnerable. Rankings describe the collected evidence rather than proving that a version is secure.

**Accurate applicability decisions.** Product-name keyword matches are insufficient for precise version attribution. The current implementation handles individual CPE criteria and version bounds, but flattens configuration nodes without evaluating their complete Boolean or environmental semantics. Complex configurations could therefore lead to incorrect attribution. The team must validate these cases, retain relevant conditions, and document any unsupported cases before relying on live results.

**Reliable external data collection.** Member 3 reports completion of pagination, retry handling, fixture ingestion, run diagnostics, and request settings. These components reduce collection risk, but their implementation and test results have not been independently verified in the reviewed checkout. Request throttling, transient failures, and incomplete runs remain integration risks. The team should review Member 3's tests and conduct a controlled collection run after connecting persistent storage, retaining fixtures for a reproducible demonstration.

**Data consistency and duplicate counting.** Repeated imports and multiple CVSS assessments can produce duplicate records or inflated counts if storage rules are incorrect. Canonical score selection already exists, but persistence and repeatable-import behavior remain unimplemented. Database constraints and integration tests must verify that each CVE contributes only once to each affected version's aggregate.

**Integration and verification scope.** The 11 passing tests cover analysis modules only. They do not yet validate database transactions, retrieval failures, API behavior, or the complete eight-version workflow. The team will preserve the existing tests and add targeted repository, ingestion, and end-to-end checks as those components are implemented.

**AI-assisted code generation.** If the team uses an AI coding assistant, generated code may contain incorrect assumptions about CVSS selection, CPE semantics, database relationships, or API behavior. Team members remain responsible for reviewing changes, checking them against the SRS, and verifying results with meaningful fixtures and tests. Generated explanations alone will not count as implementation evidence.

### Managerial Challenges and Schedule Risks

**Dependencies between members.** The API and final report depend on the repository and ingestion interfaces. Delays in schema design or storage operations could block downstream work. The existing shared domain records provide a starting point; members should agree on repository interfaces early, integrate small changes regularly, and use saved fixtures while live retrieval is developed.

**Unconfirmed requirements, names, and deadline.** The available repository identifies members by number and refers to an SRS that was not present for this review. An incorrect assumption about scope or the final due date could cause rework or an unsuitable schedule. The team must verify its submitted SRS, enter actual member names, and confirm or revise the proposed dates before submitting this report.

**Uneven remaining workload.** The analysis features are complete, and Member 3 reports the four ingestion tasks complete. Storage, ingestion-to-database integration, and delivery still require substantial work. Each member should report blockers and integration readiness regularly. Member 3 can support Member 2 during repository integration and help Member 4 verify the complete workflow. If a member falls behind, the team should redistribute a clearly defined task while maintaining review responsibility for the affected component.

**Risk to on-time completion.** The main schedule risk is completing storage, ingestion, and API integration late, leaving too little time to validate the final workflow. The proposed schedule reserves November 14 for end-to-end checks and November 16 for delivery preparation. These dates must be adjusted to the actual deadline. The team should prioritize a working fixture-to-database-to-report path and resolve integration blockers before adding optional presentation improvements.

---

**Evidence used for this draft:** README.md; Documentation/ARCHITECTURE.md; Documentation/TEAM_CONTRIBUTIONS.md; src/cve_risk_catalog/config.py, models.py, normalizer.py, and ranking.py; examples/; and the 11 passing tests in tests/test_normalizer.py and tests/test_ranking.py. Member 3's completion status comes from the team's subsequent update; the implementation descriptions and October 15–27 timeline are proposed and require team confirmation.
