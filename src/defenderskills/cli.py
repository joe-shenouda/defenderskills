"""Command-line interface for defenderskills."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from defenderskills import __version__
from defenderskills.catalog import discover_skills, resolve_skills_root
from defenderskills.iocs import extract_iocs
from defenderskills.log_triage import render_log_summary_markdown, summarize_log_file
from defenderskills.mcp_server import run_stdio_server
from defenderskills.phish_triage import triage_eml_file
from defenderskills.stix import email_verdict_to_stix_bundle, iocs_to_stix_bundle
from defenderskills.timeline import load_timeline_entries, render_timeline_markdown


def _cmd_list(args: argparse.Namespace) -> int:
    skills = discover_skills(resolve_skills_root(Path(args.root).resolve()))
    if args.category is not None:
        categories = sorted({skill.category for skill in skills})
        if args.category not in categories:
            valid = ", ".join(categories) or "(none found)"
            print(f"Unknown category {args.category!r}. Valid categories: {valid}", file=sys.stderr)
            return 2
        skills = [skill for skill in skills if skill.category == args.category]
    if args.format == "json":
        print(json.dumps([s.to_dict() for s in skills], indent=2))
        return 0
    for s in skills:
        print(
            f"{s.name:24s} [{s.category:21s}] (~{s.frontmatter_tokens:3d} tok)  {s.description[:72]}"
        )
    return 0


def _cmd_validate(args: argparse.Namespace) -> int:
    skills = discover_skills(resolve_skills_root(Path(args.root).resolve()))
    if not skills:
        sys.stderr.write("Validation failed: no skills discovered under skills/.\n")
        return 1
    failed = 0
    for s in skills:
        if s.warnings:
            failed += 1
            print(f"[FAIL] {s.name}: {', '.join(s.warnings)}")
    if failed:
        sys.stderr.write(f"Validation failed for {failed}/{len(skills)} skill(s).\n")
        return 1
    print(f"OK: validated {len(skills)} defensive skill(s) (zero spec/network warnings).")
    return 0


def _cmd_triage_eml(args: argparse.Namespace) -> int:
    v = triage_eml_file(Path(args.eml_file).resolve())
    if args.format == "stix":
        print(json.dumps(email_verdict_to_stix_bundle(v), indent=2))
        return 0
    if args.format == "json":
        print(json.dumps(v.to_dict(), indent=2))
        return 0
    print(f"Verdict: {v.verdict} (risk {v.risk_score}/100) | Subject: {v.subject}")
    print(
        f"  From: {v.sender} | Reply-To: {v.reply_to or '-'} | "
        f"Auth: SPF={v.auth_spf} DKIM={v.auth_dkim} DMARC={v.auth_dmarc}"
    )
    for sig in v.signals:
        print(f"  - {sig}")
    return 0


def _cmd_extract_iocs(args: argparse.Namespace) -> int:
    text = (
        sys.stdin.read()
        if args.input == "-"
        else Path(args.input).read_text(encoding="utf-8", errors="replace")
    )
    bundle = extract_iocs(
        text,
        include_private_ips=args.include_private,
        defang_output=not args.raw,
    )
    if args.format == "stix":
        print(json.dumps(iocs_to_stix_bundle(bundle), indent=2))
    else:
        print(json.dumps(bundle.to_dict(), indent=2))
    return 0


def _cmd_summarize_log(args: argparse.Namespace) -> int:
    summary = summarize_log_file(Path(args.log_file).resolve())
    if args.format == "markdown":
        print(render_log_summary_markdown(summary))
    else:
        print(json.dumps(summary.to_dict(), indent=2))
    return 0


def _cmd_timeline(args: argparse.Namespace) -> int:
    try:
        entries = load_timeline_entries([Path(p).resolve() for p in args.files])
    except ValueError as exc:
        sys.stderr.write(f"Timeline error: {exc}\n")
        return 2
    print(render_timeline_markdown(entries, title=args.title))
    return 0


def _cmd_mcp(args: argparse.Namespace) -> int:
    return run_stdio_server(Path(args.root).resolve())


def _cmd_doctor(args: argparse.Namespace) -> int:
    root = Path(args.root).resolve()
    skills = discover_skills(resolve_skills_root(root))
    warns = sum(1 for s in skills if s.warnings)
    print(
        f"defenderskills doctor (v{__version__})\n"
        f"  Root   : {root}\n"
        f"  Skills : {len(skills)} discovered ({warns} with warnings)"
    )
    if not skills:
        sys.stderr.write("Doctor failed: no skills discovered under skills/.\n")
        return 1
    return 1 if warns else 0


from defenderskills.matrix import (
    build_mitre_matrix,
    render_attack_navigator_layer,
    render_matrix_markdown,
    write_discovery_index,
)


def _cmd_matrix(args: argparse.Namespace) -> int:
    skills = discover_skills(resolve_skills_root(Path(args.root).resolve()))
    matrix = build_mitre_matrix(skills)
    if args.format == "json":
        print(json.dumps(matrix, indent=2))
    elif args.format == "navigator":
        print(json.dumps(render_attack_navigator_layer(matrix), indent=2))
    else:
        print(render_matrix_markdown(matrix), end="")
    return 0


def _cmd_export_index(args: argparse.Namespace) -> int:
    root = Path(args.root).resolve()
    skills = discover_skills(resolve_skills_root(root))
    out_dir = Path(args.out_dir).resolve() if args.out_dir else root
    llms_p, idx_p = write_discovery_index(skills, out_dir)
    print(f"Wrote {len(skills)} skills to {llms_p.name} and {idx_p.name}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="defenderskills",
        description="Defensive Blue-Team Agent Skill Suite & Read-Only Forensic Toolkit.",
    )
    p.add_argument("--version", action="version", version=f"defenderskills {__version__}")
    sub = p.add_subparsers(dest="subcommand", required=True)
    pl = sub.add_parser("list", help="List defensive skills")
    pl.add_argument("--root", default=".")
    pl.add_argument("--format", choices=["text", "json"], default="text")
    pl.add_argument("--category", help="Show only skills in one track, e.g. soc-triage")
    pl.set_defaults(func=_cmd_list)
    pv = sub.add_parser("validate", help="Validate SKILL.md specs & zero-network gate")
    pv.add_argument("--root", default=".")
    pv.set_defaults(func=_cmd_validate)
    pmx = sub.add_parser("matrix", help="Render MITRE ATT&CK & ATLAS coverage matrix or Navigator layer")
    pmx.add_argument("--root", default=".")
    pmx.add_argument("--mitre", action="store_true", help="Include MITRE ATT&CK & ATLAS technique mappings")
    pmx.add_argument("--format", choices=["markdown", "json", "navigator"], default="markdown")
    pmx.set_defaults(func=_cmd_matrix)
    pex = sub.add_parser("export-index", help="Generate llms.txt and skills-index.json for AI-agent discovery")
    pex.add_argument("--root", default=".")
    pex.add_argument("--out-dir", default=None)
    pex.set_defaults(func=_cmd_export_index)
    pe = sub.add_parser("triage-eml", help="Offline RFC-5322 .eml phishing triage")
    pe.add_argument("eml_file")
    pe.add_argument("--format", choices=["text", "json", "stix"], default="text")
    pe.set_defaults(func=_cmd_triage_eml)
    pi = sub.add_parser("extract-iocs", help="Extract & defang IOCs from file or stdin (-)")
    pi.add_argument("input")
    pi.add_argument("--include-private", action="store_true")
    pi.add_argument("--raw", action="store_true")
    pi.add_argument("--format", choices=["json", "stix"], default="json")
    pi.set_defaults(func=_cmd_extract_iocs)
    ps = sub.add_parser("summarize-log", help="Summarize JSONL/text security log")
    ps.add_argument("log_file")
    ps.add_argument("--format", choices=["json", "markdown"], default="json")
    ps.set_defaults(func=_cmd_summarize_log)
    pt = sub.add_parser("timeline", help="Merge JSONL and evtxlens JSON logs into a Markdown timeline")
    pt.add_argument("files", nargs="+")
    pt.add_argument("--title", default="Incident Triage Timeline")
    pt.set_defaults(func=_cmd_timeline)
    pm = sub.add_parser("mcp", help="Run read-only JSON-RPC 2.0 stdio MCP server")
    pm.add_argument("--root", default=".")
    pm.set_defaults(func=_cmd_mcp)
    pd = sub.add_parser("doctor", help="Verify local catalog & environment")
    pd.add_argument("--root", default=".")
    pd.set_defaults(func=_cmd_doctor)
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return int(args.func(args))
