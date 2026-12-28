# Changelog

All notable changes to this project are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.2.0] - 2026-12-28

### Added

- `skills/evtx-triage/SKILL.md` (53rd skill, `incident-response`) and offline `evtxlens` JSON array ingestion (`EventRecord` and `SigmaHit`) in `defenderskills timeline` and MCP `build_timeline` (#10).
- Offline stdlib-only STIX 2.1 JSON bundle exporter (`src/defenderskills/stix.py`) wired into `defenderskills extract-iocs --format stix` and `defenderskills triage-eml --format stix` (#3).
- Markdown report output (`defenderskills summarize-log --format markdown`) with UTC range, severity counts, top actors/sources, and defanged IOCs (#4).


## [0.1.3] - 2026-12-21

### Added

- Dedicated project page at [shenouda.nl/defenderskills](https://www.shenouda.nl/defenderskills/) with canonical metadata, JSON-LD `SoftwareApplication` data, a 1200x630 OG card (`/og/v2/defenderskills.png`), the demo GIF, links to GitHub/PyPI/M8ven, and a sitemap entry.
- README project-page badge linking to the shenouda.nl project page.

### Changed

- `[project.urls] Homepage` now points to `https://www.shenouda.nl/defenderskills/` instead of GitHub, supporting domain-consistency checks; `Repository`, `Issues`, and `Changelog` remain on GitHub.

## [0.1.2] - 2026-12-21

### Added

- Explicit MCP tool annotations on all six tools (`list_skills`, `get_skill`, `triage_eml`, `extract_iocs`, `summarize_log`, `build_timeline`): `readOnlyHint: true`, `destructiveHint: false`, `idempotentHint: true`, and `openWorldHint: false`, plus human-readable titles. Hosts can now identify every defenderskills tool as read-only, non-destructive, idempotent, and closed-world, addressing the M8ven Trust Index tool-annotation finding.
- Regression tests assert every `tools/list` entry exposes all four hints as real JSON booleans with the expected values.
- README embeds the M8ven Score badge for the `joe-shenouda/defenderskills` listing.

## [0.1.1] - 2026-12-20

### Added

- PyPI OIDC Trusted Publishing workflow (`.github/workflows/release.yml`, pinned actions, release-published and guarded main-branch dispatch) plus a `package-smoke` CI job that installs the built wheel outside the checkout and verifies the bundled catalog and MCP tools.
- Self-contained sdist/wheel builds now bundle the 52-skill catalog (`setup.py` build hook + `MANIFEST.in`), and the CLI/MCP catalog resolves to the bundled skills when `--root` has no `skills/` directory, so `pipx install defenderskills` and `uvx defenderskills` work from any directory.
- README launch section with a pain-first lead line, compact 8-track × 52-skill table, and one-command install instructions for `npx skills add joe-shenouda/defenderskills`, `pipx install defenderskills`, and `uvx defenderskills`.
- `defenderskills list --category <track>` filters the catalog to one defensive track in both text and JSON output; an unknown category prints the valid tracks on stderr and exits with status 2. Tests cover text/JSON matching, ordering and the invalid-category error (contributor PR #7 by barkya28; closes #5).

### Fixed

- `defenderskills validate`, `doctor`, `list`, and MCP `list_skills`/`get_skill` fall back to the wheel-bundled catalog when the workspace root has no `skills/` directory, so installed CLI and MCP users see all 52 skills.
- Hardened the aggregate `ci-ok` job: it now always runs (`if: always()`) and fails unless `test-matrix` and `zero-network-audit` both succeeded, so skipped or failed jobs can no longer satisfy branch protection or Dependabot auto-merge.

## [0.1.0] - 2026-12-20

### Added

- Initial release: 52 validated defensive blue-team and DFIR Agent Skills across 8 tracks (soc-triage, email-defense, threat-hunting, incident-response, detection-engineering, vuln-defense, osint-enrichment, reporting-exec).
- Zero-dependency, strictly read-only forensic CLI: `list`, `validate`, `doctor`, `triage-eml`, `extract-iocs`, `summarize-log`, `timeline` and `mcp`.
- Read-only 6-tool JSON-RPC 2.0 stdio MCP server (list_skills, get_skill, triage_eml, extract_iocs, summarize_log, build_timeline) with workspace path confinement.
- Deterministic offline helpers: RFC-5322 .eml phishing triage, IOC extraction with default defanging, JSONL/plaintext log summaries, UTC-normalized Markdown timelines.
- Hardened skill scaffolder, catalog validator, fixtures and 15 unit/MCP integration tests.
- Cross-platform CI (Ubuntu and Windows on Python 3.10, 3.12 and 3.13), zero-network gate and aggregate ci-ok.
