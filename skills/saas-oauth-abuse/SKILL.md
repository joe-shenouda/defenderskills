---
name: saas-oauth-abuse
description: Triage illicit OAuth consent grants, rogue app registrations, and token replay in SaaS tenants.
category: soc-triage
---

# SaaS OAuth Abuse

## Scope & Safety Boundaries
Inspect supplied Entra ID, Microsoft 365, or Google Workspace audit exports offline; never revoke grants, delete apps, or contact users without explicit human approval.

## Workflow
1. Identify the suspicious OAuth client ID, publisher domain, requested scopes (e.g., `Mail.Read`, `Files.ReadWrite.All`), and consenting user(s).
2. Correlate consent timestamps against inbox rule creation, API mail reads, or anomalous IP/ASN sign-ins.
3. Extract defanged redirect URIs, IPs, and app identifiers with `extract_iocs` and build an audit sequence with `build_timeline`.
4. Recommend tenant-wide scope checks and approval-gated revocation steps.

## Output Contract
- Suspicious OAuth app profile (client ID, scopes, affected users).
- Correlated post-consent activity timeline and defanged IOCs.
- Approval-gated revocation and tenant hardening checklist.

## Human Approval Gate
Revoking OAuth grants, disabling enterprise apps, or resetting user sessions requires explicit analyst or identity administrator approval.
