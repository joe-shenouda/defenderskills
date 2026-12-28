---
name: cloud-iam-compromise
description: Triage suspected AWS, Azure, or GCP IAM key misuse, role chaining, and privilege escalation offline.
category: incident-response
---

# Cloud IAM Compromise

## Scope & Safety Boundaries
Analyze supplied CloudTrail, Entra ID, or GCP Audit logs offline and read-only; never revoke keys, modify IAM policies, or contact cloud APIs without explicit human approval.

## Workflow
1. Identify the compromised principal, access key ID, or service account and establish the earliest anomalous API call.
2. Trace `AssumeRole`, federation token issuance, policy attachment, and new access key creation chains.
3. Extract defanged source IPs, user agents, and target resources with `extract_iocs` and order events with `build_timeline`.
4. Draft prioritized containment options: key revocation, session invalidation, SCP guardrails, and persistence checks.

## Output Contract
- Principal blast-radius summary and privilege escalation chain.
- Chronological cloud API timeline and defanged indicators.
- Prioritized containment and persistence verification checklist.

## Human Approval Gate
Revoking credentials, modifying IAM policies, detaching roles, or suspending cloud accounts requires explicit analyst or cloud owner approval.
