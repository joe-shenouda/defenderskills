"""MITRE ATT&CK + ATLAS coverage matrix and AI-agent discovery index (llms.txt & skills-index.json)."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from defenderskills import __version__
from defenderskills.models import SkillMeta

# Tactic order follows MITRE ATT&CK Enterprise + MITRE ATLAS AI Defense.
TACTIC_ORDER: tuple[tuple[str, str], ...] = (
    ("TA0001", "Initial Access"),
    ("TA0002", "Execution"),
    ("TA0003", "Persistence"),
    ("TA0004", "Privilege Escalation"),
    ("TA0005", "Defense Evasion"),
    ("TA0006", "Credential Access"),
    ("TA0007", "Discovery"),
    ("TA0008", "Lateral Movement"),
    ("TA0010", "Exfiltration"),
    ("TA0011", "Command and Control"),
    ("TA0040", "Impact"),
    ("AML.TA0000", "AI Agent Defense (ATLAS)"),
)

# Explicit high-precision mappings for skills; track defaults cover remaining general operational skills.
SKILL_MITRE_MAP: dict[str, tuple[tuple[str, str, str], ...]] = {
    "phishing-forensics": (("TA0001", "T1566", "Phishing"),),
    "bec-header-check": (("TA0001", "T1566.002", "Spearphishing Link / BEC"),),
    "attachment-triage": (("TA0001", "T1566.001", "Spearphishing Attachment"), ("TA0002", "T1204", "User Execution")),
    "dmarc-audit": (("TA0001", "T1566", "Phishing"),),
    "email-gateway-quarantine-review": (("TA0001", "T1566", "Phishing"),),
    "url-reputation-prep": (("TA0001", "T1566.002", "Spearphishing Link"),),
    "domain-age-triage": (("TA0011", "T1583.001", "Acquire Infrastructure: Domains"),),
    "exposed-service-review": (("TA0001", "T1190", "Exploit Public-Facing Application"),),
    "cve-impact-triage": (("TA0001", "T1190", "Exploit Public-Facing Application"),),
    "sbom-risk-review": (("TA0001", "T1195", "Supply Chain Compromise"),),
    "lotl-powershell-wmi": (
        ("TA0002", "T1059.001", "PowerShell"),
        ("TA0002", "T1047", "Windows Management Instrumentation"),
        ("TA0005", "T1218", "System Binary Proxy Execution"),
    ),
    "process-lineage-review": (("TA0002", "T1059", "Command and Scripting Interpreter"),),
    "evtx-triage": (("TA0002", "T1059", "Command and Scripting Interpreter"), ("TA0005", "T1070.001", "Clear Windows Event Logs")),
    "persistence-hunt": (("TA0003", "T1053", "Scheduled Task/Job"), ("TA0003", "T1547", "Boot or Logon Autostart")),
    "cloud-iam-compromise": (
        ("TA0004", "T1078.004", "Valid Accounts: Cloud Accounts"),
        ("TA0003", "T1098", "Account Manipulation"),
    ),
    "saas-oauth-abuse": (
        ("TA0006", "T1528", "Steal Application Access Token"),
        ("TA0003", "T1098.001", "Additional Cloud Credentials"),
    ),
    "credential-compromise-response": (("TA0006", "T1078", "Valid Accounts"), ("TA0006", "T1110", "Brute Force")),
    "auth-anomaly-hunt": (("TA0006", "T1078", "Valid Accounts"), ("TA0006", "T1110.003", "Password Spraying")),
    "cloud-audit-review": (("TA0007", "T1580", "Cloud Infrastructure Discovery"), ("TA0004", "T1078.004", "Cloud Accounts")),
    "lateral-movement-hunt": (("TA0008", "T1021", "Remote Services"), ("TA0008", "T1570", "Lateral Tool Transfer")),
    "egress-beacon-triage": (("TA0011", "T1071", "Application Layer Protocol"), ("TA0010", "T1041", "Exfiltration Over C2 Channel")),
    "infra-pivoting": (("TA0011", "T1071", "Application Layer Protocol"),),
    "ransomware-first-hour": (("TA0040", "T1486", "Data Encrypted for Impact"),),
    "ransomware-containment": (("TA0040", "T1486", "Data Encrypted for Impact"), ("TA0040", "T1490", "Inhibit System Recovery")),
    "ai-agent-prompt-injection-triage": (
        ("AML.TA0000", "AML.T0051", "LLM Prompt Injection"),
        ("TA0010", "T1567", "Exfiltration Over Web Service"),
    ),
    "sigma-rule-drafting": (("TA0005", "T1562", "Impair Defenses"),),
    "detection-rule-review": (("TA0005", "T1562", "Impair Defenses"),),
    "log-hunting": (("TA0007", "T1087", "Account Discovery"),),
}


def build_mitre_matrix(skills: list[SkillMeta]) -> dict[str, Any]:
    """Build MITRE ATT&CK + ATLAS coverage matrix across all discovered skills."""
    tactics: dict[str, dict[str, Any]] = {
        tid: {"tactic_id": tid, "tactic_name": tname, "techniques": {}, "skills": set()}
        for tid, tname in TACTIC_ORDER
    }
    mapped_skills = 0
    for s in skills:
        entries = SKILL_MITRE_MAP.get(s.name, ())
        if entries:
            mapped_skills += 1
        for tid, tech_id, tech_name in entries:
            t = tactics[tid]
            t["skills"].add(s.name)
            tech = t["techniques"].setdefault(tech_id, {"technique_id": tech_id, "name": tech_name, "skills": []})
            if s.name not in tech["skills"]:
                tech["skills"].append(s.name)

    rows: list[dict[str, Any]] = []
    covered_tactics = 0
    unique_techniques: set[str] = set()
    for tid, _ in TACTIC_ORDER:
        t = tactics[tid]
        tech_list = sorted(t["techniques"].values(), key=lambda x: x["technique_id"])
        for tech in tech_list:
            unique_techniques.add(tech["technique_id"])
        if tech_list:
            covered_tactics += 1
        rows.append({
            "tactic_id": t["tactic_id"],
            "tactic_name": t["tactic_name"],
            "technique_count": len(tech_list),
            "skill_count": len(t["skills"]),
            "skills": sorted(t["skills"]),
            "techniques": tech_list,
        })

    return {
        "version": __version__,
        "total_skills": len(skills),
        "mitre_mapped_skills": mapped_skills,
        "covered_tactics": covered_tactics,
        "total_tactics": len(TACTIC_ORDER),
        "tactic_coverage_pct": round((covered_tactics / len(TACTIC_ORDER)) * 100, 1),
        "unique_techniques": len(unique_techniques),
        "tactics": rows,
    }


def render_matrix_markdown(matrix: dict[str, Any]) -> str:
    lines = [
        f"## DefenderSkills MITRE ATT&CK & ATLAS Coverage Matrix (v{matrix['version']})",
        "",
        f"- **Catalog:** {matrix['total_skills']} defensive skills · **{matrix['mitre_mapped_skills']}** directly mapped to **{matrix['unique_techniques']}** MITRE techniques",
        f"- **Tactic Coverage:** {matrix['covered_tactics']}/{matrix['total_tactics']} ({matrix['tactic_coverage_pct']}%)",
        "",
        "| Tactic ID | Tactic | Techniques | Mapped Skills |",
        "| :--- | :--- | :--- | :--- |",
    ]
    for row in matrix["tactics"]:
        techs = ", ".join(f"`{t['technique_id']}`" for t in row["techniques"]) or "—"
        sks = ", ".join(f"`{s}`" for s in row["skills"]) or "—"
        lines.append(f"| `{row['tactic_id']}` | {row['tactic_name']} | {techs} | {sks} |")
    return "\n".join(lines) + "\n"


def render_attack_navigator_layer(matrix: dict[str, Any]) -> dict[str, Any]:
    """Export MITRE ATT&CK Navigator v4.5 Enterprise layer JSON."""
    tech_scores: dict[str, list[str]] = {}
    for row in matrix["tactics"]:
        for tech in row["techniques"]:
            tid = tech["technique_id"]
            if tid.startswith("T"):
                tech_scores.setdefault(tid, [])
                for sk in tech["skills"]:
                    if sk not in tech_scores[tid]:
                        tech_scores[tid].append(sk)
    techniques = [
        {
            "techniqueID": tid,
            "score": len(sks),
            "color": "#238636" if len(sks) >= 2 else "#1f6feb",
            "comment": "DefenderSkills: " + ", ".join(sorted(sks)),
            "enabled": True,
        }
        for tid, sks in sorted(tech_scores.items())
    ]
    return {
        "name": f"DefenderSkills v{matrix['version']} Coverage",
        "versions": {"attack": "15", "navigator": "4.9.1", "layer": "4.5"},
        "domain": "enterprise-attack",
        "description": "Defensive SOC skill coverage exported by joe-shenouda/defenderskills.",
        "techniques": techniques,
        "gradient": {"colors": ["#1f6feb", "#238636"], "minValue": 1, "maxValue": 3},
    }


def build_skills_index(skills: list[SkillMeta]) -> dict[str, Any]:
    matrix = build_mitre_matrix(skills)
    entries = []
    for s in skills:
        mitre = [
            {"tactic_id": tid, "technique_id": tech_id, "name": tname}
            for tid, tech_id, tname in SKILL_MITRE_MAP.get(s.name, ())
        ]
        entries.append({
            "name": s.name,
            "category": s.category,
            "description": s.description,
            "frontmatter_tokens": s.frontmatter_tokens,
            "path": f"skills/{s.name}/SKILL.md",
            "mitre": mitre,
        })
    return {
        "schema": "defenderskills.index/v1",
        "version": __version__,
        "repository": "https://github.com/joe-shenouda/defenderskills",
        "total_skills": len(entries),
        "mitre_summary": {
            "covered_tactics": matrix["covered_tactics"],
            "total_tactics": matrix["total_tactics"],
            "unique_techniques": matrix["unique_techniques"],
        },
        "skills": entries,
    }


def render_llms_txt(skills: list[SkillMeta]) -> str:
    by_cat: dict[str, list[SkillMeta]] = {}
    for s in skills:
        by_cat.setdefault(s.category, []).append(s)
    lines = [
        "# DefenderSkills",
        "",
        f"> Open, offline, read-only Blue-Team Agent Skill Suite ({len(skills)} SOC skills) & Forensic MCP Toolkit.",
        "",
        "- Repository: https://github.com/joe-shenouda/defenderskills",
        "- Install: `npx skills add joe-shenouda/defenderskills` or `pipx install defenderskills`",
        "- Machine-readable index: `skills-index.json`",
        "- CLI commands: `defenderskills list`, `defenderskills matrix --mitre`, `defenderskills triage-eml`, `defenderskills extract-iocs`, `defenderskills summarize-log`, `defenderskills timeline`, `defenderskills mcp`",
        "",
    ]
    for cat in sorted(by_cat):
        lines.append(f"## {cat} ({len(by_cat[cat])})")
        for s in sorted(by_cat[cat], key=lambda x: x.name):
            techs = [t[1] for t in SKILL_MITRE_MAP.get(s.name, ())]
            tag = f" [{' '.join(techs)}]" if techs else ""
            lines.append(f"- [{s.name}](skills/{s.name}/SKILL.md): {s.description}{tag}")
        lines.append("")
    return "\n".join(lines).rstrip() + "\n"


def write_discovery_index(skills: list[SkillMeta], out_dir: Path) -> tuple[Path, Path]:
    out_dir.mkdir(parents=True, exist_ok=True)
    llms_path = out_dir / "llms.txt"
    idx_path = out_dir / "skills-index.json"
    llms_path.write_text(render_llms_txt(skills), encoding="utf-8", newline="\n")
    idx_path.write_text(json.dumps(build_skills_index(skills), indent=2) + "\n", encoding="utf-8", newline="\n")
    return llms_path, idx_path
