"""Unit tests for the 5 new SOC skills, MITRE ATT&CK/ATLAS matrix CLI, and llms.txt / skills-index.json."""
from __future__ import annotations

import contextlib
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from defenderskills.catalog import discover_skills
from defenderskills.cli import main as cli_main
from defenderskills.matrix import build_mitre_matrix, render_attack_navigator_layer


class TestMatrixAndDiscoveryIndex(unittest.TestCase):
    def test_five_new_skills_present_and_warning_free(self) -> None:
        skills = {s.name: s for s in discover_skills(ROOT / "skills")}
        expected = {
            "cloud-iam-compromise": "incident-response",
            "saas-oauth-abuse": "soc-triage",
            "ransomware-containment": "incident-response",
            "lotl-powershell-wmi": "threat-hunting",
            "ai-agent-prompt-injection-triage": "detection-engineering",
        }
        for name, cat in expected.items():
            self.assertIn(name, skills)
            self.assertEqual(skills[name].category, cat)
            self.assertEqual(skills[name].warnings, (), skills[name].warnings)

    def test_mitre_matrix_cli_formats_and_navigator_layer(self) -> None:
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = cli_main(["matrix", "--mitre", "--root", str(ROOT), "--format", "markdown"])
        self.assertEqual(rc, 0)
        md = buf.getvalue()
        self.assertIn("MITRE ATT&CK & ATLAS Coverage Matrix", md)
        self.assertIn("AML.T0051", md)
        self.assertIn("T1059.001", md)

        buf_nav = io.StringIO()
        with contextlib.redirect_stdout(buf_nav):
            rc_nav = cli_main(["matrix", "--mitre", "--root", str(ROOT), "--format", "navigator"])
        self.assertEqual(rc_nav, 0)
        layer = json.loads(buf_nav.getvalue())
        self.assertEqual(layer["domain"], "enterprise-attack")
        self.assertEqual(layer["versions"]["layer"], "4.5")
        self.assertGreaterEqual(len(layer["techniques"]), 15)

    def test_export_index_and_root_discovery_files_in_sync(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = cli_main(["export-index", "--root", str(ROOT), "--out-dir", td])
            self.assertEqual(rc, 0)
            llms = (Path(td) / "llms.txt").read_text(encoding="utf-8")
            idx = json.loads((Path(td) / "skills-index.json").read_text(encoding="utf-8"))
            self.assertEqual(idx["total_skills"], 58)
            self.assertIn("ai-agent-prompt-injection-triage", llms)

        self.assertTrue((ROOT / "llms.txt").is_file())
        self.assertTrue((ROOT / "skills-index.json").is_file())
        root_idx = json.loads((ROOT / "skills-index.json").read_text(encoding="utf-8"))
        self.assertEqual(root_idx["total_skills"], 58)


if __name__ == "__main__":
    unittest.main()
