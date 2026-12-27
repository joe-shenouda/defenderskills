---
name: lotl-powershell-wmi
description: Hunt Living-off-the-Land PowerShell, WMI, and LOLBins execution chains in exported endpoint logs.
category: threat-hunting
---

# LOTL PowerShell & WMI Hunt

## Scope & Safety Boundaries
Hunt across supplied EVTX, Sysmon, or JSONL endpoint exports read-only and offline; never decode and execute suspicious payloads or touch live endpoints.

## Workflow
1. Inspect process creation and ScriptBlock logs (Event IDs 4688, 1, 4104, 5861) for encoded PowerShell (`-enc`), AMSI bypasses, WMI consumers, `rundll32`, `mshta`, and `certutil`.
2. Reconstruct parent-child process trees to separate benign admin automation from suspicious Office/browser/service spawns.
3. Extract defanged URLs, IPs, and command-line indicators with `extract_iocs` and correlate hosts via `build_timeline`.
4. Draft concrete detection hypotheses and allowlist criteria for noisy admin scripts.

## Output Contract
- Ranked suspicious parent-child execution chains with MITRE T1059/T1047/T1218 tags.
- Defanged IOC list and cross-host timeline.
- Detection tuning and false-positive allowlist recommendations.

## Human Approval Gate
Deploying new EDR blocks, isolating hosts, or killing processes requires explicit SOC lead or host owner approval.
