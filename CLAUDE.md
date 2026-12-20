# CLAUDE.md

Guidance for Claude Code working in this repository.

## What this is

A Claude Code plugin marketplace hosting one plugin: `security-audit`. The plugin bundles the
audit skill and the three subagents it dispatches. Consuming repositories declare a pointer to
this marketplace; they do not vendor a copy.

## Layout

- `.claude-plugin/marketplace.json` — the marketplace manifest.
- `plugins/security-audit/.claude-plugin/plugin.json` — the plugin manifest. Only plugin.json
  lives under `.claude-plugin/`; skills and agents sit at the plugin root.
- `plugins/security-audit/skills/security-audit/` — the skill.
- `plugins/security-audit/agents/` — the three tiered subagents.
- `tests/` — the suite. Standard library only, no install step.

## Rules

**Every rule in the skill exists because something went wrong.** `CHANGELOG.md` records what.
Before relaxing or deleting a rule, read its entry. A rule that looks fussy usually cost a real
false result to learn.

**Every test names the failure it protects against**, in its docstring. A test whose purpose is
unclear gets deleted by someone who does not know what it cost.

**Standard library only, in both the skill and the tests.** The skill has no install step and must
not acquire one — it runs inside an audit that is forbidden from installing anything.

**Bump three things together** when releasing: `VERSION.txt` in the skill, `version` in
`plugin.json`, and the plugin's `version` in `marketplace.json`. They are checked by the suite.

**A version bump suppresses the next run's `fixed` count by design.** Fingerprint conventions are
not comparable across versions, so the delta refuses to guess. Expect it; it is not a defect.

## Before pushing

```bash
bash tests/run_tests.sh
```

Runs the unit tests, `py_compile` over every script, and `bash -n` over every shell script. CI runs
the same on Python 3.9 and 3.12.

## Dogfooding

The audit can be run against this repository. It parses untrusted JSON and YAML, shells out, and
downloads release binaries — a real target, not a toy one.
