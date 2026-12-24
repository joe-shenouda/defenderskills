"""Offline, stdlib-only STIX 2.1 JSON bundle exporter for IOCs and email triage verdicts."""
from __future__ import annotations

import uuid
from typing import Any

from defenderskills.models import EmailVerdict, IocBundle

STIX_NS = uuid.UUID("6ba7b811-9dad-11d1-80b4-00c04fd430c8")
FIXED_CREATED = "2026-01-01T00:00:00.000Z"


def _det_id(stix_type: str, seed: str) -> str:
    return f"{stix_type}--{uuid.uuid5(STIX_NS, f'{stix_type}:{seed}')}"


def _escape_stix(value: str) -> str:
    return value.replace("\\", "\\\\").replace("'", "\\'")


def _indicator(kind: str, value: str, pattern: str) -> dict[str, Any]:
    return {
        "type": "indicator",
        "spec_version": "2.1",
        "id": _det_id("indicator", f"{kind}:{value}"),
        "created": FIXED_CREATED,
        "modified": FIXED_CREATED,
        "name": f"{kind}: {value}",
        "indicator_types": ["anomalous-activity"],
        "pattern": pattern,
        "pattern_type": "stix",
        "valid_from": FIXED_CREATED,
    }


def build_ioc_indicators(iocs: IocBundle) -> list[dict[str, Any]]:
    objs: list[dict[str, Any]] = []
    for ip in iocs.ipv4:
        objs.append(_indicator("ipv4", ip, f"[ipv4-addr:value = '{_escape_stix(ip)}']"))
    for dom in iocs.domains:
        objs.append(_indicator("domain", dom, f"[domain-name:value = '{_escape_stix(dom)}']"))
    for url in iocs.urls:
        objs.append(_indicator("url", url, f"[url:value = '{_escape_stix(url)}']"))
    for em in iocs.emails:
        objs.append(_indicator("email", em, f"[email-addr:value = '{_escape_stix(em)}']"))
    for sha in iocs.sha256:
        objs.append(_indicator("sha256", sha, f"[file:hashes.'SHA-256' = '{_escape_stix(sha)}']"))
    for md5 in iocs.md5:
        objs.append(_indicator("md5", md5, f"[file:hashes.MD5 = '{_escape_stix(md5)}']"))
    return objs


def iocs_to_stix_bundle(iocs: IocBundle) -> dict[str, Any]:
    objects = build_ioc_indicators(iocs)
    seed = "|".join(o["id"] for o in objects) or "empty-iocs"
    return {
        "type": "bundle",
        "id": _det_id("bundle", seed),
        "objects": objects,
    }


def email_verdict_to_stix_bundle(verdict: EmailVerdict) -> dict[str, Any]:
    indicators = build_ioc_indicators(verdict.iocs)
    obs_id = _det_id("observed-data", f"{verdict.subject}|{verdict.sender}|{verdict.verdict}")
    observed = {
        "type": "observed-data",
        "spec_version": "2.1",
        "id": obs_id,
        "created": FIXED_CREATED,
        "modified": FIXED_CREATED,
        "first_observed": FIXED_CREATED,
        "last_observed": FIXED_CREATED,
        "number_observed": 1,
        "object_refs": [o["id"] for o in indicators],
        "x_defenderskills_verdict": verdict.verdict,
        "x_defenderskills_risk_score": verdict.risk_score,
        "x_defenderskills_auth": {
            "spf": verdict.auth_spf,
            "dkim": verdict.auth_dkim,
            "dmarc": verdict.auth_dmarc,
        },
    }
    report = {
        "type": "report",
        "spec_version": "2.1",
        "id": _det_id("report", f"{verdict.subject}|{verdict.sender}|{verdict.risk_score}"),
        "created": FIXED_CREATED,
        "modified": FIXED_CREATED,
        "name": f"Phishing Triage ({verdict.verdict}): {verdict.subject or '(no subject)'}",
        "description": "; ".join(verdict.signals) or f"Risk score {verdict.risk_score}/100",
        "report_types": ["threat-report"],
        "published": FIXED_CREATED,
        "object_refs": [obs_id, *[o["id"] for o in indicators]],
    }
    objects = [report, observed, *indicators]
    return {
        "type": "bundle",
        "id": _det_id("bundle", report["id"]),
        "objects": objects,
    }
