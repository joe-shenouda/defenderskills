## What does this PR change?

<!-- One or two sentences: what changed and why? -->

## Checklist

- [ ] No third-party runtime dependency added (dependencies = [] in pyproject.toml)
- [ ] No outbound network calls added (zero-network gate passes)
- [ ] Analyzers remain strictly read-only; no payload execution or host/account changes
- [ ] MCP path confinement via _safe_path() and defanged-by-default output preserved
- [ ] New or changed skills pass defenderskills validate and scaffold_skill.py rules
- [ ] Tests added or updated; full suite passes locally
- [ ] README / SECURITY.md / CHANGELOG.md updated where relevant
