"""Agent Skill discovery, YAML frontmatter validator, and zero-network safety gate."""
from __future__ import annotations

import re
from pathlib import Path

from defenderskills.models import SkillMeta

# Detector literals are split so the CI zero-network scanner does not match this file itself.
FORBIDDEN_NET_RE = re.compile(
    r"\b(?:"
    + "urllib" + r"\b|"
    + "http" + r"\.client\b|"
    + "socket" + r"\.(?:create_connection|socket)\b|"
    + "requests" + r"\.|"
    + "httpx" + r"\.|"
    + "aio" + "http" + r"\b|"
    + r"curl\s+http|"
    + r"wget\s+http"
    + ")"
)
FRONTMATTER_RE = re.compile(r"^---\s*\n(.*?)\n---\s*\n", re.S)
SKILL_NAME_RE = re.compile(r"^[a-z0-9]+(?:-[a-z0-9]+)*$")
MAX_FRONTMATTER_CHARS = 260
BUNDLED_SKILLS_DIR = Path(__file__).resolve().parent / "_skills"


def resolve_skills_root(root: Path) -> Path:
    """Return workspace skills/ when present, otherwise the wheel-bundled catalog."""
    candidate = root / "skills"
    if candidate.is_dir():
        return candidate
    if BUNDLED_SKILLS_DIR.is_dir():
        return BUNDLED_SKILLS_DIR
    return candidate


def resolve_skill_file(root: Path, skill_name: str) -> Path | None:
    """Return a workspace SKILL.md when present, otherwise the bundled one."""
    workspace_skills = root / "skills"
    if workspace_skills.is_dir():
        candidate = workspace_skills / skill_name / "SKILL.md"
        return candidate if candidate.is_file() else None
    bundled = BUNDLED_SKILLS_DIR / skill_name / "SKILL.md"
    return bundled if bundled.is_file() else None


def _parse_frontmatter(text: str) -> tuple[dict[str, str], str]:
    m = FRONTMATTER_RE.match(text)
    if not m:
        return {}, text
    meta: dict[str, str] = {}
    for line in m.group(1).splitlines():
        if ":" in line and not line.strip().startswith("#"):
            k, v = line.split(":", 1)
            meta[k.strip()] = v.strip().strip('"').strip("'")
    return meta, m.group(1)


def discover_skills(skills_root: Path) -> list[SkillMeta]:
    if not skills_root.is_dir():
        return []
    out: list[SkillMeta] = []
    for skill_md in sorted(skills_root.glob("*/SKILL.md")):
        raw = skill_md.read_text(encoding="utf-8", errors="replace")
        fm, fm_raw = _parse_frontmatter(raw)
        name = fm.get("name") or skill_md.parent.name
        desc = fm.get("description") or ""
        cat = fm.get("category") or "general-defense"
        warnings: list[str] = []
        if not fm:
            warnings.append("missing YAML frontmatter")
        if fm and not fm.get("name"):
            warnings.append("missing name")
        if fm.get("name") and fm["name"] != skill_md.parent.name:
            warnings.append(
                f"frontmatter name '{fm['name']}' != directory '{skill_md.parent.name}'"
            )
        if fm.get("name") and not SKILL_NAME_RE.match(fm["name"]):
            warnings.append("frontmatter name must be kebab-case")
        if not skill_md.parent.name or not SKILL_NAME_RE.match(skill_md.parent.name):
            warnings.append("skill directory name must be kebab-case")
        if not desc:
            warnings.append("missing description")
        if len(desc) > 260:
            warnings.append("description exceeds 260 chars (bloats startup context)")
        if not fm.get("category"):
            warnings.append("missing category")
        elif not SKILL_NAME_RE.match(fm["category"]):
            warnings.append("category must be kebab-case")
        if fm and len(fm_raw) + 9 > MAX_FRONTMATTER_CHARS:
            warnings.append("frontmatter exceeds 260 chars (bloats startup context)")

        scripts_dir = skill_md.parent / "scripts"
        has_scripts = scripts_dir.is_dir() and any(scripts_dir.iterdir())
        if has_scripts:
            for sp in scripts_dir.rglob("*"):
                if sp.is_file() and FORBIDDEN_NET_RE.search(
                    sp.read_text(encoding="utf-8", errors="replace")
                ):
                    warnings.append(f"network pattern detected in {sp.name}")

        tok_est = max(1, (len(fm_raw) + 3) // 4) if fm_raw else 0
        out.append(SkillMeta(name, desc, cat, str(skill_md), tok_est, has_scripts, tuple(warnings)))
    return out
