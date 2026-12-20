# Optional subagent definitions

Three Claude Code subagent definitions used by the security-audit skill to run work units at
different model tiers. They are **optional**. The skill works without them.

## Install

```bash
mkdir -p ~/.claude/agents
cp security-scout.md security-chapter-reviewer.md security-deep-analyst.md ~/.claude/agents/
```

Project-scoped installation works too — copy them to `.claude/agents/` inside a repository if you
want them available there and nowhere else. Confirm with `/agents` in Claude Code.

| Agent | Model | Work |
|---|---|---|
| `security-scout` | haiku | Enumeration: entry points, sinks, dependency, CI and IaC facts, candidate secret locations. Facts and locations only, never findings. |
| `security-chapter-reviewer` | sonnet | One ASVS L2 chapter against a known checklist. Met / Partial / Not met / N/A / Undetermined with `path:line` evidence. |
| `security-deep-analyst` | opus | Cross-boundary work: object-level authorisation tables, taint traces, authentication and session flows, threat model, LLM and agentic review. |

## What installing them changes

Model tiering takes effect only once these definitions exist. `scripts/plan_run.py` always assigns a
tier and an agent name to every work unit, but those fields are advisory: they are instructions to
the orchestrator about which agent to dispatch, and an agent that is not installed cannot be
dispatched.

Without them the orchestrator runs every unit itself at the session model. The plan, the unit
ordering, the file layout, the concurrency cap and the resume behaviour are all unchanged, and the
review is functionally the same — it is slower and more expensive, because enumeration work that a
small model does correctly is being done by the largest one.

All three definitions inherit the skill's operating constraints: read-only with respect to the
application, no installation, no live testing, no secret values in output, and writes confined to
the single output file the unit was assigned inside the review run directory. They are also
forbidden from assigning bands, CVSS vectors or priorities — those are comparative judgements that
require the whole finding set, and the orchestrator makes them during consolidation. See
`references/orchestration.md` for the reasoning behind the tier boundaries and for what is never
delegated.
