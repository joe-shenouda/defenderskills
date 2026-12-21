"""Zero-dependency read-only JSON-RPC 2.0 stdio MCP server for defensive triage tools."""
from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any, TextIO

from defenderskills import __version__
from defenderskills.catalog import (
    SKILL_NAME_RE,
    discover_skills,
    resolve_skill_file,
    resolve_skills_root,
)
from defenderskills.iocs import extract_iocs
from defenderskills.log_triage import summarize_log_file
from defenderskills.phish_triage import triage_eml_file
from defenderskills.timeline import load_timeline_entries, render_timeline_markdown

def _read_only_annotations(title: str) -> dict[str, Any]:
    """Return MCP annotations for strictly read-only, offline, deterministic tools."""
    return {
        "title": title,
        "readOnlyHint": True,
        "destructiveHint": False,
        "idempotentHint": True,
        "openWorldHint": False,
    }


TOOLS_SCHEMA = [
    {
        "name": "list_skills",
        "description": "List all available defensive skills in skills/",
        "inputSchema": {"type": "object", "properties": {}},
        "annotations": _read_only_annotations("List defensive skills"),
    },
    {
        "name": "get_skill",
        "description": "Read the full SKILL.md instructions for a named skill",
        "inputSchema": {
            "type": "object",
            "properties": {"name": {"type": "string"}},
            "required": ["name"],
        },
        "annotations": _read_only_annotations("Read defensive skill instructions"),
    },
    {
        "name": "triage_eml",
        "description": "Analyze a local .eml file offline (auth headers, mismatches, attachments, defanged IOCs)",
        "inputSchema": {
            "type": "object",
            "properties": {"path": {"type": "string"}},
            "required": ["path"],
        },
        "annotations": _read_only_annotations("Triage a local .eml file offline"),
    },
    {
        "name": "extract_iocs",
        "description": "Extract and defang IPs, domains, URLs, emails, and file hashes from text",
        "inputSchema": {
            "type": "object",
            "properties": {"text": {"type": "string"}, "defang": {"type": "boolean"}},
            "required": ["text"],
        },
        "annotations": _read_only_annotations("Extract and defang IOCs"),
    },
    {
        "name": "summarize_log",
        "description": "Summarize a local JSONL or plaintext security log file read-only",
        "inputSchema": {
            "type": "object",
            "properties": {"path": {"type": "string"}},
            "required": ["path"],
        },
        "annotations": _read_only_annotations("Summarize a local security log"),
    },
    {
        "name": "build_timeline",
        "description": "Merge JSONL logs into a sorted Markdown incident timeline",
        "inputSchema": {
            "type": "object",
            "properties": {
                "paths": {"type": "array", "items": {"type": "string"}}
            },
            "required": ["paths"],
        },
        "annotations": _read_only_annotations("Build a UTC incident timeline"),
    },
]


def _safe_path(root: Path, raw_path: str) -> Path:
    if not isinstance(raw_path, str) or not raw_path.strip():
        raise ValueError("path must be a non-empty string")
    p = Path(raw_path)
    resolved = (p if p.is_absolute() else (root / p)).resolve()
    resolved.relative_to(root.resolve())
    return resolved


def handle_rpc_message(root: Path, msg: dict[str, Any]) -> dict[str, Any] | None:
    req_id = msg.get("id")
    if req_id is None:
        return None
    method = str(msg.get("method") or "")
    params = msg.get("params") if isinstance(msg.get("params"), dict) else {}
    try:
        if method == "initialize":
            res: Any = {
                "protocolVersion": "2024-11-05",
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "defenderskills-mcp", "version": __version__},
            }
        elif method == "tools/list":
            res = {"tools": TOOLS_SCHEMA}
        elif method == "tools/call":
            res = _dispatch_tool(
                root,
                str(params.get("name") or ""),
                params.get("arguments") if isinstance(params.get("arguments"), dict) else {},
            )
        else:
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32601, "message": f"Method not found: {method}"},
            }
        return {"jsonrpc": "2.0", "id": req_id, "result": res}
    except Exception as exc:
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {"code": -32602, "message": str(exc)},
        }


def _text_result(payload: Any) -> dict[str, Any]:
    txt = payload if isinstance(payload, str) else json.dumps(payload, indent=2)
    return {
        "content": [{"type": "text", "text": txt}],
        "structuredContent": payload if isinstance(payload, dict) else {"text": txt},
    }


def _string_arg(args: dict[str, Any], key: str) -> str:
    value = args.get(key)
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"'{key}' must be a non-empty string")
    return value


def _dispatch_tool(root: Path, name: str, args: dict[str, Any]) -> dict[str, Any]:
    if name == "list_skills":
        skills = [s.to_dict() for s in discover_skills(resolve_skills_root(root))]
        return _text_result({"count": len(skills), "skills": skills})
    if name == "get_skill":
        skill_name = str(args.get("name") or "").strip()
        if not SKILL_NAME_RE.match(skill_name):
            raise ValueError(f"Invalid skill name: {skill_name or '<empty>'}")
        target = _safe_path(root, f"skills/{skill_name}/SKILL.md")
        if not target.is_file():
            fallback = resolve_skill_file(root, skill_name)
            if fallback is None:
                raise FileNotFoundError(f"Skill not found: {skill_name}")
            target = fallback
        return _text_result(target.read_text(encoding="utf-8"))
    if name == "triage_eml":
        return _text_result(triage_eml_file(_safe_path(root, _string_arg(args, "path"))).to_dict())
    if name == "extract_iocs":
        raw_text = args.get("text")
        if not isinstance(raw_text, str):
            raise ValueError("'text' must be a string")
        return _text_result(
            extract_iocs(raw_text, defang_output=bool(args.get("defang", True))).to_dict()
        )
    if name == "summarize_log":
        return _text_result(
            summarize_log_file(_safe_path(root, _string_arg(args, "path"))).to_dict()
        )
    if name == "build_timeline":
        raw_paths = args.get("paths")
        if not isinstance(raw_paths, list) or not all(isinstance(p, str) for p in raw_paths):
            raise ValueError("'paths' must be an array of strings")
        safe_paths = [_safe_path(root, rp) for rp in raw_paths]
        return _text_result(render_timeline_markdown(load_timeline_entries(safe_paths)))
    raise ValueError(f"Unknown tool: {name}")


def run_stdio_server(
    root: Path,
    *,
    stdin: TextIO = sys.stdin,
    stdout: TextIO = sys.stdout,
    stderr: TextIO = sys.stderr,
) -> int:
    for line in stdin:
        s = line.strip()
        if not s:
            continue
        try:
            msg = json.loads(s)
        except json.JSONDecodeError:
            stderr.write("[defenderskills-mcp] Ignored malformed JSON-RPC frame\n")
            stderr.flush()
            continue
        if isinstance(msg, dict):
            resp = handle_rpc_message(root, msg)
            if resp is not None:
                stdout.write(json.dumps(resp, separators=(",", ":")) + "\n")
                stdout.flush()
    return 0
