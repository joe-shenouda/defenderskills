"""Chronological incident timeline builder and Markdown executive summary generator."""
from __future__ import annotations

import json
from datetime import datetime
from pathlib import Path
from typing import Any

from defenderskills.models import TimelineEntry
from defenderskills.timeutil import normalize_utc_timestamp


def _cell(value: str) -> str:
    return value.replace("\r", " ").replace("\n", " ").replace("|", "\\|")


def _code_cell(value: str) -> str:
    return _cell(value).replace("\x60", "'")


def _normalize_record(obj: dict[str, Any], default_source: str, raw_fallback: str = "") -> tuple[datetime, TimelineEntry] | None:
    ts = str(
        obj.get("timestamp")
        or obj.get("ts")
        or obj.get("time")
        or obj.get("eventTime")
        or ""
    )
    norm = normalize_utc_timestamp(ts)
    if norm is None:
        return None
    utc_dt, utc_ts = norm

    # Detect evtxlens SigmaHit shape: rule_id + rule_title
    if "rule_title" in obj and "rule_id" in obj:
        rule_title = str(obj.get("rule_title") or "Sigma")
        rule_id = str(obj.get("rule_id") or "")
        src = f"{rule_title} ({rule_id})" if rule_id else rule_title
        sev = str(obj.get("level") or obj.get("severity") or "MEDIUM").upper()
        msg = str(obj.get("summary") or obj.get("message") or rule_title)
        return utc_dt, TimelineEntry(utc_ts, src[:80], sev, msg[:180])

    # Detect evtxlens EventRecord shape: event_id + (provider or channel)
    if "event_id" in obj and ("provider" in obj or "channel" in obj):
        src = str(obj.get("provider") or obj.get("channel") or default_source)
        sev = str(obj.get("level") or obj.get("severity") or "INFO").upper()
        ctx_parts: list[str] = [f"ID:{obj['event_id']}"]
        if obj.get("computer"):
            ctx_parts.append(str(obj["computer"]))
        if obj.get("user"):
            ctx_parts.append(str(obj["user"]))
        base_msg = str(obj.get("summary") or obj.get("message") or "")
        msg = f"[{' '.join(ctx_parts)}] {base_msg}".strip()
        return utc_dt, TimelineEntry(utc_ts, src[:80], sev, msg[:180])

    src = str(obj.get("source") or obj.get("service") or default_source)
    sev = str(obj.get("severity") or obj.get("level") or "INFO").upper()
    msg = str(
        obj.get("message")
        or obj.get("summary")
        or obj.get("action")
        or obj.get("eventName")
        or raw_fallback[:120]
    )
    return utc_dt, TimelineEntry(utc_ts, src, sev, msg[:180])


def load_timeline_entries(paths: list[Path]) -> list[TimelineEntry]:
    staged: list[tuple[datetime, TimelineEntry]] = []
    for p in paths:
        if not p.is_file():
            continue
        raw = p.read_text(encoding="utf-8", errors="replace")
        stripped = raw.lstrip("\ufeff").strip()
        if not stripped:
            continue

        # Support JSON array exports (e.g. evtxlens query --json and evtxlens sigma --json)
        if stripped.startswith("["):
            try:
                arr = json.loads(stripped)
            except json.JSONDecodeError as exc:
                raise ValueError(f"Malformed JSON array in {p}: {exc}") from exc
            if isinstance(arr, list):
                for item in arr:
                    if isinstance(item, dict):
                        rec = _normalize_record(item, p.name)
                        if rec is not None:
                            staged.append(rec)
                continue

        for line in raw.splitlines():
            s = line.strip()
            if not s:
                continue
            try:
                obj = json.loads(s)
            except json.JSONDecodeError:
                continue
            if not isinstance(obj, dict):
                continue
            rec = _normalize_record(obj, p.name, raw_fallback=s)
            if rec is not None:
                staged.append(rec)

    staged.sort(key=lambda item: (item[0], item[1].source, item[1].summary))
    return [entry for _, entry in staged]


def render_timeline_markdown(
    entries: list[TimelineEntry],
    *,
    title: str = "Incident Triage Timeline",
) -> str:
    safe_title = title.replace("\r", " ").replace("\n", " ")
    lines = [
        f"# {safe_title}",
        "",
        f"- **Events Captured:** {len(entries)}",
        f"- **Window:** \x60{entries[0].timestamp if entries else 'n/a'}\x60 -> \x60{entries[-1].timestamp if entries else 'n/a'}\x60",
        "",
        "| Timestamp (UTC) | Source | Severity | Event Summary |",
        "| :--- | :--- | :--- | :--- |",
    ]
    for e in entries:
        sev = _cell(e.severity).replace("*", "")
        lines.append(
            f"| \x60{_code_cell(e.timestamp)}\x60 | \x60{_code_cell(e.source)}\x60 | **{sev}** | {_cell(e.summary)} |"
        )
    return "\n".join(lines) + "\n"
