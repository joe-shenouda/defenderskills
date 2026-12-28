<div align="center">

# defenderskills

**Turn Claude Code, Codex, and Cursor into a read-only SOC & DFIR analyst — 100% offline, defanged by default, zero cloud evidence leaks.**

**53 defensive blue-team and DFIR Agent Skills with a read-only offline forensic CLI and 6-tool stdio MCP server.**

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![PyPI](https://badgen.net/pypi/v/defenderskills?color=007ec6)](https://pypi.org/project/defenderskills/)
[![M8ven Score](https://m8ven.ai/badge/mcp/joe-shenouda/defenderskills)](https://m8ven.ai/mcp/joe-shenouda/defenderskills?s=readme)
[![defenderskills MCP server](https://mcprush.com/badge/defenderskills-mcp/compact.svg)](https://mcprush.com/to/defenderskills-mcp?ref=badge)
[![Privacy policy](https://img.shields.io/badge/privacy-policy-0d8f7d.svg)](PRIVACY.md)
[![Project page](https://badgen.net/badge/project/shenouda.nl%2Fdefenderskills/0d8f7d)](https://www.shenouda.nl/defenderskills/)
[![CI](https://github.com/joe-shenouda/defenderskills/actions/workflows/ci.yml/badge.svg)](https://github.com/joe-shenouda/defenderskills/actions/workflows/ci.yml)
[![OpenSSF Scorecard](https://raw.githubusercontent.com/joe-shenouda/joe-shenouda/main/assets/badges/scorecard-defenderskills.svg)](https://securityscorecards.dev/viewer/?uri=github.com/joe-shenouda/defenderskills)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)](https://www.python.org/downloads/)
[![Zero dependencies](https://img.shields.io/badge/runtime%20dependencies-0-brightgreen.svg)](#quick-start)

![defenderskills MITRE ATT&CK and ATLAS coverage matrix with 58 skills, 8 tracks and the discovery index output](docs/assets/screenshot.png)

![defenderskills terminal demo: validating 58 skills, rendering the MITRE coverage matrix, exporting a Navigator layer and writing llms.txt](docs/assets/demo.gif)

</div>

---

A defensive blue-team and DFIR Agent Skill suite paired with a zero-dependency, strictly read-only Python forensic CLI and a 6-tool JSON-RPC 2.0 stdio MCP server. It helps SOC analysts and incident responders triage alerts, inspect suspicious emails offline, extract and defang IOCs, summarize logs, and build chronological UTC incident timelines without letting a language model guess at deterministic facts.

## 53 skills across 8 tracks

| # | Track | Skills | What it covers |
| :---: | :--- | :---: | :--- |
| 1 | **SOC Triage** (`soc-triage`) | 8 | Alert triage, false positives, severity scoring, escalation, correlation, queue prioritization |
| 2 | **Email Defense** (`email-defense`) | 6 | Phishing forensics, BEC headers, attachments, DMARC, URL reputation prep, quarantine review |
| 3 | **Threat Hunting** (`threat-hunting`) | 8 | Log hunting, auth anomalies, beacons, cloud audit, persistence, lateral movement, process lineage, IOC sweeps |
| 4 | **Incident Response** (`incident-response`) | 9 | Timelines, containment, root cause, postmortems, evidence, ransomware, credential compromise, recovery, EVTX triage |
| 5 | **Detection Engineering** (`detection-engineering`) | 6 | Rule review, noise tuning, coverage gaps, dedup, Sigma drafting, test plans |
| 6 | **Vulnerability Defense** (`vuln-defense`) | 6 | CVE impact, patch verification, SBOM risk, hardening, exposed services, exceptions |
| 7 | **OSINT Enrichment** (`osint-enrichment`) | 5 | IOC prep, domain age, infrastructure pivoting, evidence packaging, threat report triage |
| 8 | **Reporting & Executive** (`reporting-exec`) | 5 | Executive briefs, shift handoffs, compliance evidence, risk register, lessons learned |
| | **Total** | **53** | **8 defensive tracks, 100% read-only and offline** |

## What ships

- **53 validated skills across 8 defensive tracks** (including the full 50+ catalog expansion originally planned for a later release).
- **Progressive-disclosure skill layout:** every `skills/<name>/SKILL.md` keeps its YAML frontmatter at 260 characters or fewer, so a large catalog can coexist without flooding the model context window.
- **Deterministic forensic helpers:** offline RFC-5322 `.eml` triage, IOC extraction/defanging, JSONL and plaintext log summaries, and UTC-normalized Markdown timelines.
- **Read-only MCP server:** six workspace-jailed tools over JSON-RPC 2.0 stdio.
- **Skill tooling:** catalog validator, zero-network checks, and a hardened scaffolder.
- **Safety model:** 100% offline, strictly read-only, automatic IOC defanging, MCP path confinement, CI zero-network gate.

## Quick start

### Agent Skills

Install the 53-skill catalog into Claude Code, Codex, Cursor, or any compatible Agent Skills client:

```bash
npx skills add joe-shenouda/defenderskills
```

### Forensic CLI and MCP server

```bash
pipx install defenderskills
# or run it without installing:
uvx defenderskills --help
```

Requires Python 3.10 or newer. No third-party runtime dependencies. Wheels bundle the complete 53-skill catalog, so `defenderskills validate`, `defenderskills doctor`, and the MCP `list_skills`/`get_skill` tools work from any directory; pass `--root` to analyze evidence in a specific workspace.

```bash
defenderskills doctor
defenderskills list --category soc-triage
```

For development from a checkout, see [Development](#development).

## CLI reference

| Command | Purpose |
| :--- | :--- |
| `defenderskills list [--root .] [--category TRACK] [--format text\|json]` | List skills with category and startup-token estimate. Filter by one track (e.g. `--category soc-triage`) in text or JSON. An unknown category lists valid tracks and exits with status 2. |
| `defenderskills validate [--root .]` | Validate frontmatter, token budget, naming, and zero-network rules for skill scripts. |
| `defenderskills matrix [--mitre] [--format markdown\|json\|navigator]` | Render the MITRE ATT&CK & ATLAS coverage matrix or export an ATT&CK Navigator v4.5 layer JSON. |
| `defenderskills export-index [--root .] [--out-dir DIR]` | Generate `llms.txt` and `skills-index.json` for AI-agent and crawler discovery. |
| `defenderskills doctor [--root .]` | Print root, skill count, and warning count; exits non-zero on warnings. |
| `defenderskills triage-eml <file.eml> [--format text\|json\|stix]` | Offline header/auth/attachment/IOC triage and risk verdict (or STIX 2.1 bundle). |
| `defenderskills extract-iocs <file\|-> [--include-private] [--raw] [--format json\|stix]` | Extract and defang IPv4s, domains, URLs, emails, SHA-256, and MD5. |
| `defenderskills summarize-log <log.jsonl> [--format json\|markdown]` | JSON or Markdown summary of time bounds, severity counts, top actors/sources, and IOCs. |
| `defenderskills timeline <file...> [--title "..."]` | Merge JSONL and `evtxlens` JSON logs into a UTC-normalized Markdown timeline. |
| `defenderskills mcp [--root .]` | Run the read-only JSON-RPC 2.0 stdio MCP server. |

### Examples

From a repository checkout (replace the fixture paths with your own files when installed via pipx or uvx):

```bash
defenderskills matrix --mitre
defenderskills matrix --mitre --format navigator > defenderskills-navigator.json
defenderskills triage-eml fixtures/sample_phish.eml
defenderskills triage-eml fixtures/sample_phish.eml --format json
defenderskills summarize-log fixtures/sample_events.jsonl
defenderskills timeline fixtures/sample_events.jsonl
printf 'visit https://example.invalid/login from 203.0.113.9' | defenderskills extract-iocs -
```

`triage-eml` sample output shape:

```text
Verdict: HIGH_RISK (risk 100/100) | Subject: Action Required: Verify Payroll Details
  From: IT Payroll <payroll@corp-alerts.invalid> | Reply-To: urgent-desk@external-drop.invalid | Auth: SPF=fail DKIM=fail DMARC=fail
  - Reply-To domain (external-drop.invalid) differs from From domain (corp-alerts.invalid)
  ...
```

## Skill catalog (58 skills, 8 tracks)

| Track | Count | Skills |
| :--- | :---: | :--- |
| **soc-triage** | 9 | `alert-triage`, `false-positive-review`, `severity-scoring`, `escalation-brief`, `alert-enrichment-plan`, `multi-source-alert-correlation`, `analyst-queue-triage`, `incident-declaration-check`, `saas-oauth-abuse` |
| **email-defense** | 6 | `phishing-forensics`, `bec-header-check`, `attachment-triage`, `dmarc-audit`, `url-reputation-prep`, `email-gateway-quarantine-review` |
| **threat-hunting** | 9 | `log-hunting`, `auth-anomaly-hunt`, `egress-beacon-triage`, `cloud-audit-review`, `persistence-hunt`, `lateral-movement-hunt`, `process-lineage-review`, `ioc-sweep-plan`, `lotl-powershell-wmi` |
| **incident-response** | 11 | `incident-timeline`, `containment-checklist`, `root-cause-brief`, `postmortem-draft`, `evidence-preservation-plan`, `ransomware-first-hour`, `ransomware-containment`, `credential-compromise-response`, `recovery-validation-plan`, `evtx-triage`, `cloud-iam-compromise` |
| **detection-engineering** | 7 | `detection-rule-review`, `noise-tuning`, `coverage-gap-audit`, `alert-dedup`, `sigma-rule-drafting`, `detection-test-plan`, `ai-agent-prompt-injection-triage` |
| **vuln-defense** | 6 | `cve-impact-triage`, `patch-verification`, `sbom-risk-review`, `config-hardening`, `exposed-service-review`, `vulnerability-exception-review` |
| **osint-enrichment** | 5 | `ioc-enrichment-prep`, `domain-age-triage`, `infra-pivoting`, `evidence-packaging`, `threat-report-triage` |
| **reporting-exec** | 5 | `exec-incident-brief`, `handoff-shift-notes`, `compliance-evidence-pack`, `risk-register-update`, `lessons-learned-summary` |

Every skill is a short, read-only playbook with a distinct workflow and output contract. Skills reference the deterministic tools where they apply and require explicit human approval for containment, account actions, blocking, or external communication. AI agents and crawlers can also discover the full catalog via [`llms.txt`](llms.txt) and [`skills-index.json`](skills-index.json).

## MCP server

The stdio server exposes six tools, confined to the workspace passed via `--root`. Every tool declares MCP annotations (`readOnlyHint: true`, `destructiveHint: false`, `idempotentHint: true`, `openWorldHint: false`) plus a human-readable title:

| Tool | Arguments | Output |
| :--- | :--- | :--- |
| `list_skills` | none | Count and metadata for all skills. |
| `get_skill` | `name` | Full `SKILL.md` text for a named skill. |
| `triage_eml` | `path` | Structured phishing verdict for a local `.eml` under the root. |
| `extract_iocs` | `text`, optional `defang` (default `true`) | Structured IOC bundle. |
| `summarize_log` | `path` | Structured JSONL/text log summary. |
| `build_timeline` | `paths` (array of strings) | UTC-normalized Markdown timeline. |

Client configuration example for any stdio MCP client:

```json
{
  "mcpServers": {
    "defenderskills": {
      "command": "defenderskills",
      "args": ["mcp", "--root", "."]
    }
  }
}
```

Claude Code plugin metadata lives in `.claude-plugin/plugin.json` and points to `./skills` and the same stdio command.

## Safety model

- **Offline:** zero network calls, zero telemetry, zero API keys.
- **Read-only:** analyzers never write to evidence, execute attachments, isolate hosts, or change accounts.
- **Defanged by default:** URLs become `hxxp`, `hxxps`, or `fxp`, and dots become `[.]`; pass `--raw` (CLI) or `defang: false` (MCP) only when explicitly needed for local processing.
- **Workspace jail:** MCP tools resolve paths, including symlinks, and reject anything outside `--root`. `get_skill` accepts only kebab-case names.
- **UTC timelines:** timestamps with offsets or `Z` are converted to UTC and sorted chronologically; unparseable timestamps are skipped rather than mislabeled as UTC.
- **Human approval:** every skill keeps containment, eradication, blocking, notification, and legal or privacy decisions behind explicit human sign-off.

See [SECURITY.md](SECURITY.md) for guarantees, limits, and reporting.

## Add a skill

```bash
python scripts/scaffold_skill.py cloud-audit-review \
  --category threat-hunting \
  --description "Read-only cloud audit log review workflow." \
  --root .
defenderskills validate
```

The scaffolder rejects non-kebab-case names, path traversal, multiline or overlong descriptions, and frontmatter that would exceed 260 characters. It refuses to overwrite an existing skill unless `--force` is passed.

## Development

```bash
python -m pip install --no-deps -e .
python -m unittest discover -s tests -v
defenderskills validate
defenderskills doctor
```

CI runs the test suite on Ubuntu and Windows with Python 3.10, 3.12, and 3.13, runs the skill validation and CLI fixture checks, runs a zero-network audit that fails on outbound-network patterns in `src/defenderskills/`, builds the sdist and wheel and smoke-tests the installed wheel from outside the checkout, and aggregates into `ci-ok`.

## Repository layout

```text
defenderskills/
├── pyproject.toml / setup.py / MANIFEST.in
├── .claude-plugin/plugin.json
├── AGENTS.md / SECURITY.md / CONTRIBUTING.md / CHANGELOG.md / LICENSE / README.md
├── docs/assets/demo.gif
├── .github/
│   ├── workflows/{ci,dependabot-auto-merge,release,scorecard}.yml
│   ├── dependabot.yml
│   ├── CODEOWNERS
│   ├── PULL_REQUEST_TEMPLATE.md
│   └── ISSUE_TEMPLATE/
├── skills/<track-skill>/SKILL.md        # 53 skills across 8 tracks
├── scripts/scaffold_skill.py
├── fixtures/
│   ├── sample_phish.eml
│   └── sample_events.jsonl
├── src/defenderskills/
│   ├── __init__.py / __main__.py
│   ├── models.py / catalog.py / timeutil.py
│   ├── iocs.py / phish_triage.py
│   ├── log_triage.py / timeline.py
│   ├── mcp_server.py / cli.py
└── tests/test_defenderskills.py
```

## Roadmap

- **v0.1.3 (current):** dedicated project page at [shenouda.nl/defenderskills](https://www.shenouda.nl/defenderskills/), `[project.urls] Homepage` moved to that page, and PyPI metadata aligned with the project page.
- **v0.1.2:** explicit MCP tool annotations on all six tools (`readOnlyHint`, `destructiveHint`, `idempotentHint`, `openWorldHint`) and a clean tag-driven PyPI release.
- **v0.1.1:** 52-skill 8-track catalog, `list --category` filtering, self-contained wheels for `pipx`/`uvx`, live PyPI OIDC trusted publishing, and launch-ready README.
- **v0.1.0:** initial 52-skill 8-track catalog, read-only CLI, 6-tool MCP server, validator, scaffolder, fixtures, expanded tests, and CI.
- **Unreleased — evtx-triage, STIX 2.1 and Markdown reports:** 53rd skill `evtx-triage` with offline `evtxlens` JSON ingestion in `defenderskills timeline` and MCP `build_timeline` (#10), STIX 2.1 bundles via `extract-iocs --format stix` and `triage-eml --format stix` (#3), and `summarize-log --format markdown` reports with UTC range, severity counts, top actors and defanged IOCs (#4).
- **Next — read-only PCAP bridge:** optional local connector for offline packet-summary exports.

## Contributing

Contributions are welcome. See [CONTRIBUTING.md](CONTRIBUTING.md) for development setup, ground rules and the pull-request checklist. Release history lives in [CHANGELOG.md](CHANGELOG.md), and questions or ideas are welcome in [Discussions](https://github.com/joe-shenouda/defenderskills/discussions).

## Related tools by the same author

- [evtxlens](https://github.com/joe-shenouda/evtxlens) — Windows Event Viewer rebuilt in Rust + GPUI, with sub-second .evtx triage, a Sigma matcher, process trees and a read-only MCP server.
- [kestrelvault](https://github.com/joe-shenouda/kestrelvault) — 510-rule detection catalog for Microsoft Sentinel and Microsoft Defender XDR with KQL validation, fixtures and CI/CD.
- [agent-airlock](https://github.com/joe-shenouda/agent-airlock) — local-first firewall, secret-exfiltration guard, stdio MCP proxy and hidden-git shadow time-machine for AI coding agents.

## License

MIT © 2026 Joe Shenouda. See [LICENSE](LICENSE).
