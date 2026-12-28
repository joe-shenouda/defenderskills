"""Complete unit & stdio MCP integration test suite for defenderskills."""
from __future__ import annotations

import base64
import contextlib
import hashlib
import io
import json
import os
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any
from unittest import mock

from defenderskills import __version__
from defenderskills.catalog import FORBIDDEN_NET_RE, FRONTMATTER_RE, discover_skills
from defenderskills.cli import main
from defenderskills.iocs import defang, extract_iocs
from defenderskills.log_triage import summarize_log_file
from defenderskills.mcp_server import (
    TOOLS_SCHEMA,
    _safe_path,
    handle_rpc_message,
    run_stdio_server,
)
from defenderskills.phish_triage import triage_eml_file
from defenderskills.timeline import load_timeline_entries, render_timeline_markdown

ROOT = Path(__file__).resolve().parent.parent
TRACK_COUNTS = {
    "soc-triage": 9,
    "email-defense": 6,
    "threat-hunting": 9,
    "incident-response": 11,
    "detection-engineering": 7,
    "vuln-defense": 6,
    "osint-enrichment": 5,
    "reporting-exec": 5,
}
EXPECTED_TOTAL_SKILLS = 58
TOOL_NAMES = [
    "list_skills",
    "get_skill",
    "triage_eml",
    "extract_iocs",
    "summarize_log",
    "build_timeline",
]


def _run_mcp(root: Path, reqs: list[dict[str, Any]]) -> tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    payload = "\n".join(json.dumps(r) for r in reqs) + "\n"
    code = run_stdio_server(root, stdin=io.StringIO(payload), stdout=out, stderr=err)
    return code, out.getvalue(), err.getvalue()


def _response_map(stdout: str) -> dict[Any, dict[str, Any]]:
    resps = [json.loads(line) for line in stdout.splitlines() if line.strip()]
    for resp in resps:
        if resp.get("id") is not None:
            pass
    return {r["id"]: r for r in resps if "id" in r}


class TestDefenderSkills(unittest.TestCase):
    def _cli(self, argv: list[str]) -> tuple[int, str, str]:
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = main(argv)
        return code, out.getvalue(), err.getvalue()

    def _scaffold(self, *args: str, cwd: Path | None = None) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, str(ROOT / "scripts" / "scaffold_skill.py"), *args],
            cwd=str(cwd or ROOT),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
        )

    def test_catalog_validates_all_skills_cleanly(self) -> None:
        skills = discover_skills(ROOT / "skills")
        self.assertEqual(len(skills), EXPECTED_TOTAL_SKILLS)
        self.assertGreaterEqual(len(skills), 50)
        self.assertEqual(
            {track: sum(1 for s in skills if s.category == track) for track in TRACK_COUNTS},
            TRACK_COUNTS,
        )
        self.assertEqual(len({s.name for s in skills}), EXPECTED_TOTAL_SKILLS)
        self.assertEqual(len({s.description for s in skills}), EXPECTED_TOTAL_SKILLS)
        for s in skills:
            self.assertEqual(s.warnings, (), f"Unexpected warnings in {s.name}: {s.warnings}")
            self.assertGreaterEqual(s.frontmatter_tokens, 1)
            self.assertLessEqual(len(s.description), 260, s.name)
            raw = Path(s.path).read_text(encoding="utf-8")
            match = FRONTMATTER_RE.match(raw)
            self.assertIsNotNone(match, f"Missing frontmatter regex match for {s.name}")
            assert match is not None
            self.assertLessEqual(len(match.group(0).rstrip("\r\n")), 260, s.name)
            self.assertIn("## Workflow", raw)
            self.assertIn("## Output Contract", raw)
            self.assertIn("## Human Approval Gate", raw)
        by_name = {s.name: s for s in skills}
        for starter, category in (
            ("alert-triage", "soc-triage"),
            ("phishing-forensics", "email-defense"),
            ("log-hunting", "threat-hunting"),
            ("incident-timeline", "incident-response"),
        ):
            self.assertEqual(by_name[starter].category, category)

    def test_bundled_catalog_fallback_for_installed_cli_and_mcp(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            with mock.patch("defenderskills.catalog.BUNDLED_SKILLS_DIR", ROOT / "skills"):
                code, out, err = self._cli(["validate", "--root", str(tmp)])
                self.assertEqual((code, err), (0, ""))
                self.assertIn("OK: validated 58 defensive skill(s)", out)
                code, out, err = self._cli(["doctor", "--root", str(tmp)])
                self.assertEqual((code, err), (0, ""))
                self.assertIn("58 discovered (0 with warnings)", out)
                code, out, _ = self._cli(["list", "--root", str(tmp), "--format", "json"])
                self.assertEqual(code, 0)
                self.assertEqual(len(json.loads(out)), EXPECTED_TOTAL_SKILLS)
                code, out, err = self._cli(
                    ["list", "--root", str(tmp), "--category", "threat-hunting"]
                )
                self.assertEqual((code, err), (0, ""))
                self.assertEqual(len(out.splitlines()), TRACK_COUNTS["threat-hunting"])
                reqs = [
                    {
                        "jsonrpc": "2.0",
                        "id": 1,
                        "method": "tools/call",
                        "params": {"name": "list_skills", "arguments": {}},
                    },
                    {
                        "jsonrpc": "2.0",
                        "id": 2,
                        "method": "tools/call",
                        "params": {"name": "get_skill", "arguments": {"name": "alert-triage"}},
                    },
                    {
                        "jsonrpc": "2.0",
                        "id": 3,
                        "method": "tools/call",
                        "params": {"name": "get_skill", "arguments": {"name": "no-such-skill"}},
                    },
                ]
                code, out, err = _run_mcp(tmp, reqs)
                self.assertEqual((code, err), (0, ""))
                resps = _response_map(out)
                self.assertEqual(
                    resps[1]["result"]["structuredContent"]["count"], EXPECTED_TOTAL_SKILLS
                )
                self.assertIn("# Alert Triage", resps[2]["result"]["content"][0]["text"])
                self.assertIn("error", resps[3])

    def test_catalog_flags_bad_frontmatter_budgets_and_network_scripts(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            skills_root = Path(td) / "skills"
            bad = skills_root / "bad-skill"
            (bad / "scripts").mkdir(parents=True)
            (bad / "SKILL.md").write_text(
                "---\n"
                "name: other-name\n"
                "description: " + ("x" * 261) + "\n"
                "---\n"
                "# Bad\n",
                encoding="utf-8",
            )
            (bad / "scripts" / "net.py").write_text(
                "import urllib.request\nurllib.request.urlopen('http://example.invalid')\n",
                encoding="utf-8",
            )
            bare = skills_root / "no-frontmatter"
            bare.mkdir()
            (bare / "SKILL.md").write_text("# Nothing here\n", encoding="utf-8")
            metas = {m.name: m for m in discover_skills(skills_root)}
            bad_warnings = "\n".join(metas["other-name"].warnings)
            self.assertTrue(metas["other-name"].has_scripts)
            self.assertIn("frontmatter name 'other-name' != directory 'bad-skill'", bad_warnings)
            self.assertIn("description exceeds 260 chars", bad_warnings)
            self.assertIn("missing category", bad_warnings)
            self.assertIn("frontmatter exceeds 260 chars", bad_warnings)
            self.assertIn("network pattern detected in net.py", bad_warnings)
            self.assertIn("missing YAML frontmatter", metas["no-frontmatter"].warnings)

    def test_scaffold_hardening_and_round_trip(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            res = self._scaffold(
                "cloud-audit-review",
                "--category",
                "threat-hunting",
                "--description",
                "Read-only cloud audit log review workflow.",
                "--root",
                str(tmp),
                cwd=tmp,
            )
            self.assertEqual(res.returncode, 0, res.stderr)
            skill_file = tmp / "skills" / "cloud-audit-review" / "SKILL.md"
            self.assertTrue(skill_file.is_file())
            self.assertNotIn(b"\r\n", skill_file.read_bytes())
            skills = discover_skills(tmp / "skills")
            self.assertEqual(len(skills), 1)
            self.assertEqual(skills[0].name, "cloud-audit-review")
            self.assertEqual(skills[0].category, "threat-hunting")
            self.assertEqual(skills[0].warnings, ())
            before = skill_file.read_bytes()

            again = self._scaffold(
                "cloud-audit-review",
                "--category",
                "threat-hunting",
                "--description",
                "Read-only cloud audit log review workflow.",
                "--root",
                str(tmp),
                cwd=tmp,
            )
            self.assertNotEqual(again.returncode, 0)
            self.assertIn("already exists", again.stderr)
            self.assertEqual(skill_file.read_bytes(), before)

            forced = self._scaffold(
                "cloud-audit-review",
                "--category",
                "threat-hunting",
                "--description",
                "Updated cloud audit workflow.",
                "--root",
                str(tmp),
                "--force",
                cwd=tmp,
            )
            self.assertEqual(forced.returncode, 0, forced.stderr)
            self.assertIn("Updated cloud audit workflow.", skill_file.read_text(encoding="utf-8"))

            invalid_cases = [
                (["../escape", "--description", "Escape.", "--root", str(tmp)], "kebab-case"),
                (["Bad_Name", "--description", "Bad name.", "--root", str(tmp)], "kebab-case"),
                (
                    ["valid-skill", "--category", "../bad", "--description", "Bad category.", "--root", str(tmp)],
                    "category must be kebab-case",
                ),
                (
                    ["valid-skill", "--description", "line one\nline two", "--root", str(tmp)],
                    "single line",
                ),
                (
                    ["valid-skill", "--description", "d" * 261, "--root", str(tmp)],
                    "260 characters or fewer",
                ),
                (
                    [
                        "cloud-audit-review",
                        "--category",
                        "threat-hunting",
                        "--description",
                        "A" * 200,
                        "--root",
                        str(tmp),
                    ],
                    "frontmatter would be",
                ),
            ]
            for argv, message in invalid_cases:
                bad = self._scaffold(*argv, cwd=tmp)
                self.assertNotEqual(bad.returncode, 0, argv)
                self.assertIn(message, bad.stderr, argv)
            self.assertFalse((tmp / "escape" / "SKILL.md").exists())
            self.assertFalse((tmp.parent / "escape" / "SKILL.md").exists())
            self.assertFalse((tmp / "skills" / "valid-skill").exists())

    def test_ioc_extraction_and_defanging(self) -> None:
        url = "https" + "://bad-host.invalid/p.bin"
        ftp = "ftp" + "://files.invalid/drop.zip"
        md5 = "b" * 32
        sha = "a" * 64
        sample = (
            f"Alert: 10.0.0.5 -> 203.0.113.77 and 224.0.0.1 and 999.1.1.1 "
            f"fetched {url} and {ftp} by User@Mail.Example.Invalid md5={md5} sha256={sha}"
        )
        b = extract_iocs(sample, include_private_ips=False, defang_output=True)
        self.assertIn("203[.]0[.]113[.]77", b.ipv4)
        self.assertNotIn("10[.]0[.]0[.]5", b.ipv4)
        self.assertNotIn("224[.]0[.]0[.]1", b.ipv4)
        self.assertNotIn("999[.]1[.]1[.]1", b.ipv4)
        self.assertIn("hxxps://bad-host[.]invalid/p[.]bin", b.urls)
        self.assertIn("fxp://files[.]invalid/drop[.]zip", b.urls)
        self.assertEqual(b.sha256, (sha,))
        self.assertEqual(b.md5, (md5,))
        self.assertIn("user@mail.example.invalid", b.emails)
        self.assertIn("bad-host[.]invalid", b.domains)
        self.assertNotIn("mail[.]example[.]invalid", b.domains)
        self.assertEqual(b.total, 8)
        self.assertEqual(defang("http" + "://example.invalid"), "hxxp://example[.]invalid")
        self.assertEqual(defang("HTTPS://EXAMPLE.INVALID/a"), "hxxps://EXAMPLE[.]INVALID/a")
        self.assertEqual(defang("FTP://example.invalid/a"), "fxp://example[.]invalid/a")

        raw = extract_iocs(sample, defang_output=False)
        self.assertIn("203.0.113.77", raw.ipv4)
        self.assertIn(url, raw.urls)
        self.assertIn(ftp, raw.urls)
        priv = extract_iocs("10.0.0.5", include_private_ips=True)
        self.assertEqual(priv.ipv4, ("10[.]0[.]0[.]5",))
        self.assertEqual(extract_iocs("no indicators here").total, 0)

    def test_offline_eml_phishing_triage(self) -> None:
        fixture = ROOT / "fixtures" / "sample_phish.eml"
        before_bytes = fixture.read_bytes()
        before_mtime = fixture.stat().st_mtime_ns
        v = triage_eml_file(fixture)
        self.assertEqual(v.verdict, "HIGH_RISK")
        self.assertEqual(v.risk_score, 100)
        self.assertEqual((v.auth_spf, v.auth_dkim, v.auth_dmarc), ("fail", "fail", "fail"))
        self.assertEqual(v.hop_count, 1)
        self.assertEqual(len(v.attachments), 1)
        att = v.attachments[0]
        payload = base64.b64decode("UEsFBgAAAAAAAAAAAAAAAAAAAAAAAA==")
        self.assertEqual(att.filename, "invoice_update.zip")
        self.assertEqual(att.content_type, "application/zip")
        self.assertEqual(att.size_bytes, len(payload))
        self.assertEqual(att.sha256, hashlib.sha256(payload).hexdigest())
        self.assertGreaterEqual(v.iocs.total, 2)
        self.assertIn("198[.]51[.]100[.]42", v.iocs.ipv4)
        self.assertIn("fxp://login-check[.]invalid/portal", v.iocs.urls)
        self.assertFalse(any(u.lower().startswith("ftp://") for u in v.iocs.urls))
        signal_text = " | ".join(v.signals)
        self.assertIn("Reply-To domain", signal_text)
        self.assertIn("Return-Path domain", signal_text)
        self.assertIn("High-risk attachment type", signal_text)
        as_dict = v.to_dict()
        self.assertEqual(as_dict["iocs"]["total"], v.iocs.total)
        self.assertEqual(as_dict["attachments"][0]["filename"], "invoice_update.zip")
        self.assertEqual(fixture.read_bytes(), before_bytes)
        self.assertEqual(fixture.stat().st_mtime_ns, before_mtime)

    def test_email_verdict_thresholds(self) -> None:
        headers = (
            "From: Alice <alice@example.invalid>\n"
            "Reply-To: alice@example.invalid\n"
            "Return-Path: <alice@example.invalid>\n"
            "Subject: Hello\n"
            "Received: from mail.example.invalid by mx.example.invalid; Sun, 20 Dec 2026 09:00:00 +0000\n"
            "MIME-Version: 1.0\n"
            "Content-Type: text/plain; charset=\"utf-8\"\n\n"
            "Hello team, no links here.\n"
        )
        with tempfile.TemporaryDirectory() as td:
            low_path = Path(td) / "low.eml"
            low_path.write_text(
                headers.replace("Subject: Hello\n", "Subject: Hello\nAuthentication-Results: mx.example.invalid; spf=pass; dkim=pass; dmarc=pass\n"),
                encoding="utf-8",
            )
            low = triage_eml_file(low_path)
            self.assertEqual((low.verdict, low.risk_score), ("LOW", 0))
            sus_path = Path(td) / "suspicious.eml"
            sus_path.write_text(
                headers.replace("Subject: Hello\n", "Subject: Hello\nAuthentication-Results: mx.example.invalid; spf=fail; dkim=pass; dmarc=pass\n"),
                encoding="utf-8",
            )
            sus = triage_eml_file(sus_path)
            self.assertEqual((sus.verdict, sus.risk_score), ("SUSPICIOUS", 20))

    def test_log_summary_and_mixed_offset_timestamps(self) -> None:
        p = ROOT / "fixtures" / "sample_events.jsonl"
        s = summarize_log_file(p)
        self.assertEqual(s.total_events, 2)
        self.assertEqual(s.time_start, "2026-12-20T08:10:00Z")
        self.assertEqual(s.time_end, "2026-12-20T08:12:00Z")
        self.assertEqual(s.level_counts, {"WARN": 1, "HIGH": 1})
        self.assertEqual(s.top_actors[0], ("svc-deploy", 2))
        self.assertEqual(s.top_sources[0], ("auth-gw", 2))
        self.assertIn("203[.]0[.]113[.]15", s.iocs.ipv4)
        self.assertIn("beacon[.]invalid", s.iocs.domains)
        as_dict = s.to_dict()
        self.assertEqual(as_dict["top_actors"][0], {"actor": "svc-deploy", "count": 2})
        self.assertEqual(as_dict["top_sources"][0], {"source": "auth-gw", "count": 2})

        with tempfile.TemporaryDirectory() as td:
            tmp_log = Path(td) / "mixed.jsonl"
            lines = [
                '{"timestamp":"2026-12-20T10:00:00+02:00","severity":"high","user":"bob","source":"idp","message":"login 10.1.2.3"}',
                "not json but mentions 198.51.100.7 and https://evil.invalid/x",
                '{"timestamp":"2026-12-20T09:00:00Z","level":"warn","account":"alice","host":"vpn","message":"ok"}',
                '{"timestamp":"bad-ts","severity":"info","user":"bob","host":"idp"}',
                "",
            ]
            tmp_log.write_text("\n".join(lines) + "\n", encoding="utf-8")
            mixed = summarize_log_file(tmp_log)
            self.assertEqual(mixed.total_events, 4)
            self.assertEqual(mixed.time_start, "2026-12-20T08:00:00Z")
            self.assertEqual(mixed.time_end, "2026-12-20T09:00:00Z")
            self.assertEqual(
                mixed.level_counts, {"HIGH": 1, "RAW": 1, "WARN": 1, "INFO": 1}
            )
            self.assertEqual(mixed.top_actors[0], ("bob", 2))
            self.assertEqual(mixed.top_sources[0], ("idp", 2))
            self.assertIn("198[.]51[.]100[.]7", mixed.iocs.ipv4)
            self.assertIn("hxxps://evil[.]invalid/x", mixed.iocs.urls)
            self.assertNotIn("10[.]1[.]2[.]3", mixed.iocs.ipv4)
            limited = summarize_log_file(tmp_log, max_lines=2)
            self.assertEqual(limited.total_events, 2)

    def test_timeline_mixed_offsets_normalized_and_sorted(self) -> None:
        p = ROOT / "fixtures" / "sample_events.jsonl"
        summary = render_timeline_markdown(load_timeline_entries([p]))
        tick = chr(96)
        self.assertIn("| " + tick + "2026-12-20T08:10:00Z" + tick + " |", summary)
        self.assertIn("| " + tick + "auth-gw" + tick + " | **WARN** |", summary)

        with tempfile.TemporaryDirectory() as td:
            tmp_log = Path(td) / "timeline.jsonl"
            events = [
                {
                    "timestamp": "2026-12-20T10:00:00+02:00",
                    "source": "idp",
                    "severity": "high",
                    "message": "first UTC but second lexical",
                },
                {
                    "timestamp": "2026-12-20T09:00:00Z",
                    "source": "vpn",
                    "severity": "warn",
                    "message": "second UTC but first lexical",
                },
                {
                    "timestamp": "2026-12-20T08:30:00",
                    "source": "edr",
                    "severity": "medium",
                    "message": "line1\nline2 | pipe",
                },
                {
                    "timestamp": "not-a-timestamp",
                    "source": "bad",
                    "severity": "low",
                    "message": "should be skipped",
                },
            ]
            tmp_log.write_text(
                "\n".join(json.dumps(e) for e in events) + "\nnot json\n", encoding="utf-8"
            )
            entries = load_timeline_entries([tmp_log, Path(td) / "missing.jsonl"])
            self.assertEqual(
                [e.timestamp for e in entries],
                [
                    "2026-12-20T08:00:00Z",
                    "2026-12-20T08:30:00Z",
                    "2026-12-20T09:00:00Z",
                ],
            )
            rendered = render_timeline_markdown(entries, title="Mixed\nOffsets | Test")
            self.assertTrue(rendered.startswith("# Mixed Offsets | Test\n"))
            self.assertIn("- **Events Captured:** 3", rendered)
            self.assertIn(
                "- **Window:** " + tick + "2026-12-20T08:00:00Z" + tick + " -> " + tick + "2026-12-20T09:00:00Z" + tick,
                rendered,
            )
            self.assertNotIn("+02:00", rendered)
            self.assertNotIn("should be skipped", rendered)
            rows = [line for line in rendered.splitlines() if line.startswith("| " + tick)]
            self.assertEqual(len(rows), 3)
            self.assertIn("first UTC but second lexical", rows[0])
            self.assertIn("line1 line2 \\| pipe", rows[1])
            self.assertIn("second UTC but first lexical", rows[2])
            empty = render_timeline_markdown([], title="Empty")
            self.assertIn("- **Events Captured:** 0", empty)
            self.assertIn("n/a", empty)

    def test_stdio_mcp_server_end_to_end_and_workspace_guard(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            outside = Path(td) / "outside.eml"
            outside.write_text("Subject: outside\n\nhello\n", encoding="utf-8")
            raw_url = "https" + "://bad-host.invalid/x"
            reqs: list[dict[str, Any]] = [
                {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
                {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
                {"jsonrpc": "2.0", "method": "notifications/initialized"},
                {
                    "jsonrpc": "2.0",
                    "id": 3,
                    "method": "tools/call",
                    "params": {"name": "triage_eml", "arguments": {"path": "fixtures/sample_phish.eml"}},
                },
                {
                    "jsonrpc": "2.0",
                    "id": 4,
                    "method": "tools/call",
                    "params": {"name": "triage_eml", "arguments": {"path": "/etc/passwd"}},
                },
                {
                    "jsonrpc": "2.0",
                    "id": 5,
                    "method": "tools/call",
                    "params": {"name": "triage_eml", "arguments": {"path": str(outside)}},
                },
                {
                    "jsonrpc": "2.0",
                    "id": 6,
                    "method": "tools/call",
                    "params": {"name": "triage_eml", "arguments": {"path": "../AGENTS.md"}},
                },
                {
                    "jsonrpc": "2.0",
                    "id": 7,
                    "method": "tools/call",
                    "params": {
                        "name": "extract_iocs",
                        "arguments": {"text": raw_url + " from 203.0.113.9"},
                    },
                },
                {
                    "jsonrpc": "2.0",
                    "id": 8,
                    "method": "tools/call",
                    "params": {
                        "name": "extract_iocs",
                        "arguments": {"text": raw_url, "defang": False},
                    },
                },
                {
                    "jsonrpc": "2.0",
                    "id": 9,
                    "method": "tools/call",
                    "params": {"name": "get_skill", "arguments": {"name": "alert-triage"}},
                },
                {
                    "jsonrpc": "2.0",
                    "id": 10,
                    "method": "tools/call",
                    "params": {"name": "get_skill", "arguments": {"name": "../../README"}},
                },
                {
                    "jsonrpc": "2.0",
                    "id": 11,
                    "method": "tools/call",
                    "params": {"name": "get_skill", "arguments": {"name": "no-such-skill"}},
                },
                {
                    "jsonrpc": "2.0",
                    "id": 12,
                    "method": "tools/call",
                    "params": {"name": "summarize_log", "arguments": {"path": "fixtures/sample_events.jsonl"}},
                },
                {
                    "jsonrpc": "2.0",
                    "id": 13,
                    "method": "tools/call",
                    "params": {
                        "name": "build_timeline",
                        "arguments": {"paths": ["fixtures/sample_events.jsonl"]},
                    },
                },
                {
                    "jsonrpc": "2.0",
                    "id": 14,
                    "method": "tools/call",
                    "params": {"name": "build_timeline", "arguments": {"paths": "fixtures/sample_events.jsonl"}},
                },
                {
                    "jsonrpc": "2.0",
                    "id": 15,
                    "method": "tools/call",
                    "params": {"name": "build_timeline", "arguments": {"paths": ["../AGENTS.md"]}},
                },
                {
                    "jsonrpc": "2.0",
                    "id": 16,
                    "method": "tools/call",
                    "params": {"name": "no_such_tool", "arguments": {}},
                },
                {"jsonrpc": "2.0", "id": 17, "method": "unknown/method", "params": {}},
                {
                    "jsonrpc": "2.0",
                    "id": 18,
                    "method": "tools/call",
                    "params": {"name": "list_skills", "arguments": {}},
                },
                {
                    "jsonrpc": "2.0",
                    "id": 19,
                    "method": "tools/call",
                    "params": {
                        "name": "summarize_log",
                        "arguments": {"path": str((ROOT / "fixtures" / "sample_events.jsonl").resolve())},
                    },
                },
                {
                    "jsonrpc": "2.0",
                    "id": 20,
                    "method": "tools/call",
                    "params": {"name": "summarize_log", "arguments": {"path": ""}},
                },
            ]
            code, out, err = _run_mcp(ROOT, reqs)
            self.assertEqual(code, 0)
            self.assertEqual(err, "")
            lines = [line for line in out.splitlines() if line.strip()]
            self.assertEqual(len(lines), len(reqs) - 1)
            for line in lines:
                parsed = json.loads(line)
                self.assertEqual(parsed["jsonrpc"], "2.0")
                self.assertIn("id", parsed)
            resps = _response_map(out)
            self.assertEqual(resps[1]["result"]["serverInfo"]["name"], "defenderskills-mcp")
            self.assertEqual(resps[1]["result"]["protocolVersion"], "2024-11-05")
            self.assertEqual(
                [t["name"] for t in resps[2]["result"]["tools"]], TOOL_NAMES
            )
            self.assertEqual(len(resps[2]["result"]["tools"]), 6)
            self.assertEqual(
                resps[3]["result"]["structuredContent"]["verdict"], "HIGH_RISK"
            )
            for guarded_id in (4, 5, 6, 10, 11, 14, 15, 16, 20):
                self.assertIn("error", resps[guarded_id], f"id={guarded_id}: {resps[guarded_id]}")
            iocs = resps[7]["result"]["structuredContent"]
            self.assertIn("hxxps://bad-host[.]invalid/x", iocs["urls"])
            self.assertIn("203[.]0[.]113[.]9", iocs["ipv4"])
            self.assertIn(raw_url, resps[8]["result"]["structuredContent"]["urls"])
            self.assertIn("# Alert Triage", resps[9]["result"]["content"][0]["text"])
            log_summary = resps[12]["result"]["structuredContent"]
            self.assertEqual(log_summary["total_events"], 2)
            timeline_text = resps[13]["result"]["content"][0]["text"]
            self.assertIn("# Incident Triage Timeline", timeline_text)
            self.assertIn("2026-12-20T08:10:00Z", timeline_text)
            self.assertEqual(resps[17]["error"]["code"], -32601)
            self.assertEqual(resps[18]["result"]["structuredContent"]["count"], EXPECTED_TOTAL_SKILLS)
            self.assertEqual(len(resps[18]["result"]["structuredContent"]["skills"]), EXPECTED_TOTAL_SKILLS)
            self.assertEqual(resps[19]["result"]["structuredContent"]["total_events"], 2)
            self.assertEqual(len(TOOLS_SCHEMA), 6)

    def test_mcp_tools_declare_explicit_read_only_annotations(self) -> None:
        code, out, err = _run_mcp(
            ROOT, [{"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}]
        )
        self.assertEqual((code, err), (0, ""))
        resps = _response_map(out)
        tools = resps[1]["result"]["tools"]
        self.assertEqual([tool["name"] for tool in tools], TOOL_NAMES)
        expected = {
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        }
        for tool in tools:
            annotations = tool.get("annotations")
            self.assertIsInstance(annotations, dict, f"{tool['name']} missing annotations")
            assert isinstance(annotations, dict)
            self.assertTrue(annotations.get("title"), f"{tool['name']} missing title")
            for key, value in expected.items():
                self.assertIn(key, annotations, f"{tool['name']} missing {key}")
                self.assertIsInstance(
                    annotations[key], bool, f"{tool['name']}.{key} must be a JSON boolean"
                )
                self.assertIs(annotations[key], value, f"{tool['name']}.{key}")
        # Re-parse the raw wire response to prove booleans survive JSON encoding.
        wire_tools = json.loads(out)["result"]["tools"]
        self.assertEqual(len(wire_tools), 6)
        for tool in wire_tools:
            for key in expected:
                self.assertIsInstance(tool["annotations"][key], bool, f"{tool['name']}.{key}")
                self.assertIs(tool["annotations"][key], expected[key], f"{tool['name']}.{key}")

    def test_mcp_get_skill_reads_all_catalog_entries(self) -> None:
        skills = discover_skills(ROOT / "skills")
        reqs = [
            {
                "jsonrpc": "2.0",
                "id": i + 1,
                "method": "tools/call",
                "params": {"name": "get_skill", "arguments": {"name": s.name}},
            }
            for i, s in enumerate(skills)
        ]
        code, out, err = _run_mcp(ROOT, reqs)
        self.assertEqual(code, 0)
        self.assertEqual(err, "")
        resps = _response_map(out)
        self.assertEqual(len(resps), EXPECTED_TOTAL_SKILLS)
        for i, s in enumerate(skills):
            resp = resps[i + 1]
            self.assertIn("result", resp, s.name)
            text = resp["result"]["content"][0]["text"]
            self.assertIn("name: " + s.name, text)
            self.assertIn("## Workflow", text)

    def test_mcp_blocks_symlink_escape_when_supported(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            outside_file = tmp / "outside.eml"
            outside_file.write_text("Subject: secret\n\nhello\n", encoding="utf-8")
            jail = tmp / "jail"
            (jail / "fixtures").mkdir(parents=True)
            link = jail / "fixtures" / "escape.eml"
            try:
                os.symlink(outside_file, link)
            except (OSError, NotImplementedError) as exc:
                self.skipTest(f"symlink creation unavailable on this host: {exc}")
            with self.assertRaises(ValueError):
                _safe_path(jail, "fixtures/escape.eml")
            resp = handle_rpc_message(
                jail,
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "tools/call",
                    "params": {"name": "triage_eml", "arguments": {"path": "fixtures/escape.eml"}},
                },
            )
            assert resp is not None
            self.assertIn("error", resp)
            self.assertEqual(
                _safe_path(jail, "fixtures/inside.eml"), (jail / "fixtures" / "inside.eml").resolve()
            )
            inside_abs = (ROOT / "fixtures" / "sample_events.jsonl").resolve()
            self.assertEqual(_safe_path(ROOT, str(inside_abs)), inside_abs)

    def test_stdio_mcp_server_malformed_and_notifications(self) -> None:
        out, err = io.StringIO(), io.StringIO()
        stdin = io.StringIO(
            "not json\n"
            + "[]\n"
            + json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"})
            + "\n\n"
            + json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
            + "\n"
        )
        code = run_stdio_server(ROOT, stdin=stdin, stdout=out, stderr=err)
        self.assertEqual(code, 0)
        resps = [json.loads(line) for line in out.getvalue().splitlines() if line.strip()]
        self.assertEqual(len(resps), 1)
        self.assertEqual(resps[0]["id"], 1)
        self.assertIn("Ignored malformed JSON-RPC frame", err.getvalue())

    def test_list_category_text_and_json(self) -> None:
        args = ["list", "--root", str(ROOT), "--category", "soc-triage"]
        code, text, err = self._cli(args)
        self.assertEqual((code, err), (0, ""))
        lines = text.splitlines()
        self.assertEqual(len(lines), TRACK_COUNTS["soc-triage"])
        self.assertTrue(all("[soc-triage" in line for line in lines))

        code, output, err = self._cli(args + ["--format", "json"])
        self.assertEqual((code, err), (0, ""))
        skills = json.loads(output)
        self.assertEqual([s["name"] for s in skills], [line.split()[0] for line in lines])
        self.assertEqual({s["category"] for s in skills}, {"soc-triage"})

    def test_list_unknown_category(self) -> None:
        code, output, err = self._cli(
            ["list", "--root", str(ROOT), "--category", "unknown", "--format", "json"]
        )
        self.assertEqual((code, output), (2, ""))
        self.assertIn("Unknown category 'unknown'", err)
        for track in TRACK_COUNTS:
            self.assertIn(track, err)

    def test_cli_validate_doctor_and_commands(self) -> None:
        code, out, err = self._cli(["validate", "--root", str(ROOT)])
        self.assertEqual((code, err), (0, ""))
        self.assertIn("OK: validated 58 defensive skill(s)", out)
        code, out, err = self._cli(["doctor", "--root", str(ROOT)])
        self.assertEqual((code, err), (0, ""))
        self.assertIn("58 discovered (0 with warnings)", out)

        code, out, _ = self._cli(["list", "--root", str(ROOT), "--format", "json"])
        self.assertEqual(code, 0)
        listing = json.loads(out)
        self.assertEqual(len(listing), EXPECTED_TOTAL_SKILLS)
        code, out, _ = self._cli(["list", "--root", str(ROOT)])
        self.assertEqual(code, 0)
        self.assertIn("alert-triage", out)
        self.assertIn("soc-triage", out)

        eml = str(ROOT / "fixtures" / "sample_phish.eml")
        code, out, _ = self._cli(["triage-eml", eml])
        self.assertEqual(code, 0)
        self.assertIn("Verdict: HIGH_RISK (risk 100/100)", out)
        code, out, _ = self._cli(["triage-eml", eml, "--format", "json"])
        self.assertEqual(code, 0)
        verdict = json.loads(out)
        self.assertEqual(verdict["verdict"], "HIGH_RISK")
        self.assertEqual(verdict["auth_spf"], "fail")

        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            sample = tmp / "indicators.txt"
            raw_url = "https" + "://x.invalid/a"
            sample.write_text("10.0.0.5 " + raw_url + " 203.0.113.77\n", encoding="utf-8")
            code, out, _ = self._cli(["extract-iocs", str(sample)])
            self.assertEqual(code, 0)
            iocs = json.loads(out)
            self.assertEqual(iocs["ipv4"], ["203[.]0[.]113[.]77"])
            self.assertEqual(iocs["urls"], ["hxxps://x[.]invalid/a"])
            code, out, _ = self._cli(["extract-iocs", str(sample), "--include-private", "--raw"])
            self.assertEqual(code, 0)
            raw_iocs = json.loads(out)
            self.assertEqual(raw_iocs["ipv4"], ["10.0.0.5", "203.0.113.77"])
            self.assertEqual(raw_iocs["urls"], [raw_url])
            with mock.patch("sys.stdin", io.StringIO("203.0.113.5")):
                code, out, _ = self._cli(["extract-iocs", "-"])
            self.assertEqual(code, 0)
            self.assertEqual(json.loads(out)["ipv4"], ["203[.]0[.]113[.]5"])

            events = str(ROOT / "fixtures" / "sample_events.jsonl")
            code, out, _ = self._cli(["summarize-log", events])
            self.assertEqual(code, 0)
            self.assertEqual(json.loads(out)["total_events"], 2)
            code, out, _ = self._cli(["timeline", events, "--title", "My Timeline"])
            self.assertEqual(code, 0)
            self.assertTrue(out.startswith("# My Timeline"))
            self.assertIn("2026-12-20T08:10:00Z", out)

            code, _, err = self._cli(["validate", "--root", str(tmp)])
            self.assertEqual(code, 1)
            self.assertIn("no skills discovered", err)
            code, _, err = self._cli(["doctor", "--root", str(tmp)])
            self.assertEqual(code, 1)
            self.assertIn("no skills discovered", err)

            broken = tmp / "skills" / "broken"
            broken.mkdir(parents=True)
            (broken / "SKILL.md").write_text("# No frontmatter\n", encoding="utf-8")
            code, out, _ = self._cli(["validate", "--root", str(tmp)])
            self.assertEqual(code, 1)
            self.assertIn("[FAIL] broken", out)
            code, out, _ = self._cli(["doctor", "--root", str(tmp)])
            self.assertEqual(code, 1)
            self.assertIn("1 discovered (1 with warnings)", out)

    def test_zero_network_source_gate_and_detector(self) -> None:
        gate = re.compile(
            r"(urllib\.request|http\.client|socket\.create_connection|socket\.socket|"
            r"requests\.|httpx\.|aiohttp|curl[ \t]+http|wget[ \t]+http)"
        )
        hits = []
        for py in (ROOT / "src" / "defenderskills").rglob("*.py"):
            match = gate.search(py.read_text(encoding="utf-8"))
            if match:
                hits.append((py.name, match.group(0)))
        self.assertEqual(hits, [], f"CI zero-network gate would fail: {hits}")

        positives = [
            "urllib.request.urlopen('x')",
            "http.client.HTTPSConnection('x')",
            "socket.create_connection(('x', 1))",
            "socket.socket()",
            "requests.get('x')",
            "httpx.get('x')",
            "aiohttp.ClientSession()",
            "curl http://example.invalid",
            "wget http://example.invalid",
        ]
        for sample in positives:
            self.assertIsNotNone(FORBIDDEN_NET_RE.search(sample), sample)
        for clean in (
            "http://example.invalid/path is text only",
            "contact analyst@example.invalid",
            "curl is a command name",
            "the word wget appears here",
            "requests are reviewed by an analyst",
        ):
            self.assertIsNone(FORBIDDEN_NET_RE.search(clean), clean)

    def test_manifest_metadata_and_readme_catalog(self) -> None:
        self.assertEqual(__version__, "0.1.3")
        manifest = json.loads(
            (ROOT / ".claude-plugin" / "plugin.json").read_text(encoding="utf-8")
        )
        self.assertEqual(manifest["name"], "defenderskills")
        self.assertEqual(manifest["version"], __version__)
        self.assertEqual(manifest["skills"], "./skills")
        server = manifest["mcpServers"]["defenderskills"]
        self.assertEqual(server["command"], "defenderskills")
        self.assertEqual(server["args"], ["mcp", "--root", "."])
        pyproject = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
        self.assertIn('name = "defenderskills"', pyproject)
        self.assertIn('version = "0.1.3"', pyproject)
        self.assertIn('Homepage = "https://www.shenouda.nl/defenderskills/"', pyproject)
        self.assertIn("dependencies = []", pyproject)
        self.assertIn('defenderskills = "defenderskills.cli:main"', pyproject)
        for name in ("README.md", "LICENSE", "SECURITY.md", "AGENTS.md", "setup.py", "MANIFEST.in"):
            self.assertTrue((ROOT / name).is_file(), name)
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        for skill in discover_skills(ROOT / "skills"):
            self.assertIn(chr(96) + skill.name + chr(96), readme, skill.name)


if __name__ == "__main__":
    unittest.main()
