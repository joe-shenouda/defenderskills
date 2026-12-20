# Changelog

All notable changes to this project are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.1] - 2026-12-20

### Added

- `defenderskills list --category <track>` filters the catalog to one defensive track in both text and JSON output; an unknown category prints the valid tracks on stderr and exits with status 2. Tests cover text/JSON matching, ordering and the invalid-category error (contributor PR #7 by barkya28; closes #5).

### Fixed

- Hardened the aggregate `ci-ok` job: it now always runs (`if: always()`) and fails unless `test-matrix` and `zero-network-audit` both succeeded, so skipped or failed jobs can no longer satisfy branch protection or Dependabot auto-merge.

## [0.1.0] - 2026-12-20

### Added

- Initial release: 52 validated defensive blue-team and DFIR Agent Skills across 8 tracks (soc-triage, email-defense, threat-hunting, incident-response, detection-engineering, vuln-defense, osint-enrichment, reporting-exec).
- Zero-dependency, strictly read-only forensic CLI: `list`, `validate`, `doctor`, `triage-eml`, `extract-iocs`, `summarize-log`, `timeline` and `mcp`.
- Read-only 6-tool JSON-RPC 2.0 stdio MCP server (list_skills, get_skill, triage_eml, extract_iocs, summarize_log, build_timeline) with workspace path confinement.
- Deterministic offline helpers: RFC-5322 .eml phishing triage, IOC extraction with default defanging, JSONL/plaintext log summaries, UTC-normalized Markdown timelines.
- Hardened skill scaffolder, catalog validator, fixtures and 15 unit/MCP integration tests.
- Cross-platform CI (Ubuntu and Windows on Python 3.10, 3.12 and 3.13), zero-network gate and aggregate ci-ok.
