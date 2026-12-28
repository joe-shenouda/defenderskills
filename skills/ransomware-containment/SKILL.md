---
name: ransomware-containment
description: Structured ransomware containment verification plan covering identity, backups, and network isolation.
category: incident-response
---

# Ransomware Containment

## Scope & Safety Boundaries
Prepare containment plans from supplied incident facts strictly offline; never execute host isolation, disable accounts, or negotiate with threat actors.

## Workflow
1. Map active encryption hosts, patient-zero candidates, compromised admin accounts, and lateral movement paths (SMB, RDP, WMI, PsExec).
2. Verify backup immutability, offline vault status, and Active Directory / Entra ID tier-0 protection priorities.
3. Consolidate defanged hashes, C2 endpoints, and ransom artifacts with `extract_iocs` and sequence spread via `build_timeline`.
4. Produce staged containment gates ordered to stop spread without destroying volatile forensic evidence.

## Output Contract
- Affected asset, identity, and backup posture matrix.
- Staged containment checklist with forensic preservation notes.
- Defanged IOC package and executive escalation summary.

## Human Approval Gate
Any network isolation, firewall block, account disablement, KRBTGT reset, or external notification requires explicit incident commander approval.
