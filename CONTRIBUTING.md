# Contributing to defenderskills

Thanks for helping improve defenderskills. This project is a strictly defensive, offline, read-only Agent Skill suite with zero third-party runtime dependencies; contributions must keep it that way.

## Development setup

```bash
python -m pip install --no-deps -e .
python -m unittest discover -s tests -v
defenderskills validate
defenderskills doctor
```

Requires Python 3.10 or newer (stdlib only).

## Ground rules

- Keep `dependencies = []` in pyproject.toml and Python 3.10+ compatibility.
- Never add outbound network code, telemetry, API keys, or offensive payloads/capabilities; CI runs a zero-network gate over `src/defenderskills/` and the validator scans `skills/<name>/scripts/`.
- Keep every analyzer read-only: no writes to evidence, no payload execution, no host or account changes.
- Confine MCP file access through `_safe_path()`; keep defanged output as the default and reject invalid `paths` types.
- Add or edit skills through `scripts/scaffold_skill.py` or matching structure: frontmatter must contain `name`, `description` and `category`, stay at 260 characters or fewer, and use kebab-case names matching the directory.
- Keep forbidden-network detector literals split so the zero-network scanner does not match itself.
- New behaviour needs tests; run `defenderskills validate`, `defenderskills doctor` and the full test suite before opening a PR.

## Pull requests

- Keep PRs focused and describe what changed and how you tested it.
- CI must pass on Ubuntu and Windows across Python 3.10, 3.12 and 3.13 plus the zero-network gate and aggregate `ci-ok` (macOS passed the initial matrix run).
- Report security issues privately as described in SECURITY.md rather than opening a public issue.
