---
name: evtx-triage
category: incident-response
description: Triage exported Windows EVTX JSON and Sigma hits from evtxlens into defanged UTC incident timelines offline.
---

# EVTX Triage (Offline with evtxlens)

Use this skill when investigating exported Windows Event Log evidence (`.evtx` JSON exports produced by the separate `evtxlens` tool).

## Scope & Safety Boundaries
Analyze exported JSON evidence only; never open or modify original `.evtx` files, never execute untrusted artifacts, and keep indicators defanged. Work strictly read-only and offline.

## Workflow
1. Export structured JSON externally with `evtxlens` (installed separately):
   - `evtxlens query Security.evtx --preset high --json > evtx-query.json`
   - `evtxlens sigma Security.evtx --rules rules --json > evtx-sigma.json` (note: `evtxlens sigma` exits `1` when hits are found; stdout still holds valid JSON).
2. Merge `evtxlens` JSON arrays directly with JSONL logs into a UTC Markdown timeline:
   - `defenderskills timeline evtx-query.json evtx-sigma.json other.jsonl --title "Host Triage"`
3. Extract and defang indicators or export a STIX 2.1 bundle:
   - `defenderskills extract-iocs evtx-query.json --format stix`

## Output Contract
- UTC Markdown incident timeline with host, timestamp, event ID, source and defanged indicators.
- Optional STIX 2.1 bundle of extracted indicators.

## Human Approval Gate
Any containment, eradication, blocking, account action, notification, or external communication requires explicit analyst or incident commander approval.
