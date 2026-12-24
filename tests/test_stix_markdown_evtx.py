"""Unit tests for evtxlens timeline connector (#10), STIX 2.1 export (#3), and Markdown log reports (#4)."""
from __future__ import annotations

import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path

from defenderskills.catalog import discover_skills
from defenderskills.cli import main
from defenderskills.iocs import extract_iocs
from defenderskills.log_triage import render_log_summary_markdown, summarize_log_file
from defenderskills.mcp_server import run_stdio_server
from defenderskills.stix import iocs_to_stix_bundle
from defenderskills.timeline import load_timeline_entries

ROOT = Path(__file__).resolve().parent.parent


class TestNewExportsAndEvtxConnector(unittest.TestCase):
    def _cli(self, argv: list[str]) -> tuple[int, str, str]:
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = main(argv)
        return code, out.getvalue(), err.getvalue()

    def test_evtx_triage_skill_validates_with_zero_warnings(self) -> None:
        skills = [s for s in discover_skills(ROOT / "skills") if s.name == "evtx-triage"]
        self.assertEqual(len(skills), 1)
        self.assertEqual(skills[0].warnings, ())
        self.assertEqual(skills[0].category, "incident-response")

    def test_timeline_ingests_evtxlens_query_sigma_and_jsonl(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            query_json = tmp / "query.json"
            sigma_json = tmp / "sigma.json"
            empty_json = tmp / "empty.json"
            jsonl = tmp / "auth.jsonl"

            query_json.write_text(json.dumps([
                {
                    "record_id": 10,
                    "timestamp": "2026-12-20T10:02:00Z",
                    "event_id": 4688,
                    "level": "INFO",
                    "channel": "Security",
                    "provider": "Microsoft-Windows-Security-Auditing",
                    "computer": "WKST-01",
                    "user": "alice",
                    "summary": "Process created: powershell.exe",
                    "event_data": {},
                }
            ], indent=2), encoding="utf-8")
            sigma_json.write_text(json.dumps([
                {
                    "rule_id": "sig-001",
                    "rule_title": "Suspicious PowerShell",
                    "level": "HIGH",
                    "record_id": 10,
                    "timestamp": "2026-12-20T10:01:00Z",
                    "event_id": 4688,
                    "summary": "Encoded command",
                }
            ]), encoding="utf-8")
            empty_json.write_text("[]\n", encoding="utf-8")
            jsonl.write_text(
                json.dumps({"timestamp": "2026-12-20T10:00:00Z", "source": "idp", "severity": "WARN", "message": "Login"}) + "\n",
                encoding="utf-8",
            )

            entries = load_timeline_entries([query_json, sigma_json, empty_json, jsonl])
            self.assertEqual(len(entries), 3)
            self.assertEqual([e.timestamp for e in entries], [
                "2026-12-20T10:00:00Z",
                "2026-12-20T10:01:00Z",
                "2026-12-20T10:02:00Z",
            ])
            self.assertIn("Suspicious PowerShell (sig-001)", entries[1].source)
            self.assertIn("ID:4688", entries[2].summary)

            # Malformed JSON array raises cleanly and CLI exits 2
            bad_json = tmp / "bad.json"
            bad_json.write_text("[{\"broken\": ", encoding="utf-8")
            rc, _, err = self._cli(["timeline", str(bad_json)])
            self.assertEqual(rc, 2)
            self.assertIn("Malformed JSON array", err)

            # MCP build_timeline works with evtxlens JSON too
            req = json.dumps({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {"name": "build_timeline", "arguments": {"paths": ["query.json", "sigma.json"]}},
            }) + "\n"
            out, err_buf = io.StringIO(), io.StringIO()
            self.assertEqual(run_stdio_server(tmp, stdin=io.StringIO(req), stdout=out, stderr=err_buf), 0)
            resp = json.loads(out.getvalue().splitlines()[0])
            self.assertIn("Suspicious PowerShell", resp["result"]["content"][0]["text"])

    def test_stix_bundle_export_for_iocs_and_triage_eml(self) -> None:
        empty_bundle = iocs_to_stix_bundle(extract_iocs("nothing here"))
        self.assertEqual(empty_bundle["type"], "bundle")
        self.assertEqual(empty_bundle["objects"], [])

        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            sample = tmp / "notes.txt"
            sample.write_text("Alert from 203.0.113.55 visiting https://evil.example.test/dropper.exe", encoding="utf-8")
            rc, out, _ = self._cli(["extract-iocs", str(sample), "--format", "stix"])
            self.assertEqual(rc, 0)
            bundle = json.loads(out)
            self.assertEqual(bundle["type"], "bundle")
            patterns = [o["pattern"] for o in bundle["objects"]]
            self.assertTrue(any("203[.]0[.]113[.]55" in p for p in patterns))
            self.assertTrue(any("hxxps://evil[.]example[.]test/dropper[.]exe" in p for p in patterns))

            eml = tmp / "phish.eml"
            eml.write_text(
                "From: CEO <ceo@spoof.example.test>\nTo: victim@corp.example\n"
                "Subject: Urgent Wire\nAuthentication-Results: spf=fail dkim=fail dmarc=fail\n\n"
                "Click https://phish.example.test/login\n",
                encoding="utf-8",
            )
            rc2, out2, _ = self._cli(["triage-eml", str(eml), "--format", "stix"])
            self.assertEqual(rc2, 0)
            eb = json.loads(out2)
            types = [o["type"] for o in eb["objects"]]
            self.assertIn("report", types)
            self.assertIn("observed-data", types)
            self.assertIn("indicator", types)

    def test_summarize_log_markdown_format_and_empty_metadata(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            log = tmp / "plain.log"
            log.write_text("plain error line from 198.51.100.7\n", encoding="utf-8")
            rc, out, _ = self._cli(["summarize-log", str(log), "--format", "markdown"])
            self.assertEqual(rc, 0)
            self.assertIn("# Log Summary: plain.log", out)
            self.assertIn("| RAW | 1 |", out)
            self.assertIn("198[.]51[.]100[.]7", out)
            self.assertIn("n/a", render_log_summary_markdown(summarize_log_file(log)))
