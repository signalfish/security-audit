# security-audit skill

Deep, standards-mapped security audit for Claude Code. Assesses a codebase against
OWASP Top 10:2025, ASVS 5.0 Level 2, and where applicable the OWASP LLM Top 10:2026,
the Agentic Top 10 and MASVS 2.1.0, with a post-quantum cryptography check against NIST
FIPS 203/204/205 and NIST IR 8547 (NSA CNSA 2.0 optional). Produces evidence-backed findings, CVSS v4.0
scoring, and a risk-prioritised action plan under `security-audit/<YYYY-MM-DD>/`.

## This is not the built-in `/security-review`

Claude Code ships a `/security-review` command that checks the diff on the current
branch for vulnerabilities. It is fast, it leaves nothing behind, and for "is this pull
request safe to merge" it is the right tool.

This skill is invoked as `/security-audit` and does a different job: named-standard
mapping, CVSS banding, a route-level authorisation table, durable artifacts, and a
run-over-run delta so you can see whether the codebase is improving. It is deliberately
named so it does **not** shadow the built-in — a personal skill silently overrides a
bundled command of the same name, and losing the quick diff check would be a poor trade.

Use `/security-review` before a push. Use `/security-audit` when you want a defensible
assessment of the whole codebase.

## Install

Installed as a plugin from this repository's marketplace; see the repository's top-level
`README.md` for installation, where the audit can run (WSL, Linux, macOS and Claude cloud
sessions, but not a Windows shell), and the one-off settings a cloud session needs.

Output goes to `security-audit/<date>/` in the repo root. Python 3.9+ and git are the only
requirements; `PyYAML` is used when present and a built-in parser otherwise.

## Use

```
Run a security audit of this repo
Security audit, diff mode against origin/main
Audit this codebase against OWASP and ASVS
```

If you do not name a mode, the skill runs `full` and says so in its first message.

| Mode | Scope |
|---|---|
| `full` | Every phase across the whole codebase. First review, or a scheduled re-review. |
| `since-last-audit` | Files changed since the previous run's recorded commit; reuses its inventory and threat model. Routine re-audit. |
| `diff` | Phases 3–6 restricted to files changed since a git ref; reuses the prior inventory and threat model. Per-PR or per-release. |

Both partial modes report findings in code they did not open as `NotReassessed`, not Fixed,
and two partial runs in a row do not add up to full coverage. Run `full` periodically.

## What it produces

```
security-audit/
  waivers.yml                       committed, persists across runs
  2026-08-19/
    run-metadata.json               skill + standards versions, git SHA, mode
    00-summary.md                   one page for an engineering manager
    01-inventory.md                 stack, entry points, trust boundaries, data classification
    02-threat-model.md              STRIDE per boundary + unverifiable assumptions
    03-control-review.md            ASVS L2 chapter walk + the route authorisation table
    04-findings.md                  findings in prose
    05-action-plan.md               bands, quick wins, structural work, delta narrative
    06-coverage-and-limitations.md  what was not examined, and why
    findings.json                   canonical, drives everything below
    findings.csv                    one row per finding, spreadsheet-friendly
    evidence.csv                    one row per evidence location, keyed by finding ID
    findings.sarif                  SARIF 2.1.0 for GitHub code scanning
    delta.json / delta.md           Fixed / Persisting / Regressed / New / NotReassessed
    preflight.json                  where it ran, scanners, connectors, publish target
    stack-profile.json              detected stacks and chapter flags, with evidence
    crypto-inventory.json           algorithms the code names, classified for post-quantum readiness
    progress.json / progress.md     phase timeline: what ran, when, how long, what failed
    tools-detected.json             which scanners ran, failed or were absent, and where
    tool-output/                    raw scanner output, unprocessed
```

## Orchestration and model tiering

`scripts/plan_run.py` computes the work plan from the Phase 1 inventory — 28 work units,
of which 6 are mechanical enumeration (haiku), 14 are checklist-driven chapter review
(sonnet) and 8 need real reasoning (opus): authorisation modelling, taint tracing,
business logic, threat modelling, LLM review. Units are gated by what the inventory
actually found, so a repo with no OAuth, no WebRTC and no mobile client never dispatches
those chapters.

The plan is computed, not improvised, so two runs of the same repo dispatch the same
units. Work goes out in waves bounded by a concurrency cap that **defaults to 2**, because
environment limits rather than model capability are the binding constraint — an over-wide
fan-out fails the run and forces a restart, which is strictly worse than running slower.
Raise it with `--concurrency N` if your environment allows.

Subagents write to their own file under `03-control-review/` and return only a summary and
a path. Returning full findings through the agent result is what exhausts orchestrator
context on large repositories.

**Interrupted runs resume.** Re-run the planner with `--resume` and units whose output
file already exists are skipped. Splitting a large review across sessions is a supported
mode, not a failure.

Consolidation, deduplication, risk banding and self-verification are never delegated.
Subagents independently rediscover the same root cause and cannot see the whole picture,
so merging them requires one reasoner holding every finding at once.

## Standards version checking

`scripts/check_versions.py` runs at the start of every review. It parses the pinned
baseline out of `references/standards.md` — so that file is the single place a maintainer
edits — then probes for newer editions: year-based URLs for the OWASP Top 10 and LLM Top
10, GitHub tags for ASVS and MASVS, and a v5 probe for CVSS. Results go to
`version-check.json` and are reported to you before any review work begins.

The important property is that it distinguishes `current`, `newer_available` and
`could_not_check`, and never reports the third as the first. A blocked network produces
"the check could not be completed", not "the standards are current". It also tracks days
since the baseline was last verified and flags anything over 180 days, because an
inconclusive probe against a stale baseline is the genuinely risky state.

It never blocks a review — exit 0 even when updates exist. `--strict` exits 1 for CI use;
`--offline` reports the baseline and its age without probing.

## Linear integration (optional)

Off unless `security-audit/config.yml` sets `linear.enabled: true`, and even then it
requires explicit confirmation in the session before anything is written. Creating issues
is a side effect on an external system in an otherwise read-only review, and a review that
silently files tickets cannot be run exploratively.

Only P0 and P1 findings become issues — filing P2 and P3 buries the urgent work.
`scripts/linear_payloads.py` generates the payloads and sends nothing.

Each issue description carries a fingerprint trailer
(`<!-- security-audit-fingerprint: ... -->`), so a repeat review finds its own prior
issues, comments that the finding persists, and updates the priority if the band changed,
rather than filing a duplicate every run. Findings the delta reports as Fixed get a
comment but are **not** auto-closed: a static review ceasing to detect something is not
proof it was fixed.

See `references/linear-integration.md` for the full protocol and its limitations.

## Design decisions worth knowing

**Identifiers are fetched, not recalled.** `scripts/fetch_asvs.py` downloads the official
ASVS 5.0.0 catalogue before the review starts. Requirement IDs may only be cited from it.
If the fetch fails, the skill falls back to chapter-level citations marked
`ID unverified`. A confidently wrong `V6.2.3` damages the report more than an honest
chapter-level reference.

**Tools are detected, never installed.** `scripts/detect_tools.sh` runs semgrep,
gitleaks, osv-scanner, trivy, `npm audit`, `pip-audit`, `govulncheck`, `cargo audit`,
`bundler-audit` and checkov if they already exist. It installs nothing — a review that
mutates the machine cannot claim to be read-only, and pulling packages mid-audit adds
supply-chain exposure at the worst possible moment. Absent tools are recorded and must
appear in the coverage report, so thin coverage is visible rather than silent.

**Tool output is input, not findings.** Nothing from a scanner becomes a finding until
the code has been read and the reachability confirmed. Reachability is the difference
between a P0 and a P3, and no scanner determines it.

**Findings are deduplicated by root cause.** Twenty instances of one mistake is one
finding with twenty evidence locations. `findings_to_outputs.py` rejects duplicate
fingerprints to enforce this.

**Waivers expire.** `waivers.yml` requires `expires_on` on every entry. Expired waivers
are ignored and the finding returns at full priority. Deliberate friction — a waiver
with no expiry is a forgotten risk, not an accepted one.

**Delta fingerprints exclude line numbers**, so unrelated edits do not churn the
comparison. Renames still break matching; where a Fixed and a New finding share category
and weakness slug, `compare_runs.py` emits a `likely_rename` pair for human confirmation
rather than merging them silently.

**Self-verification is a required phase.** Phase 6 re-opens findings at random to confirm
cited line numbers, downgrades unverifiable identifiers, and demotes any P0 lacking an
unauthenticated path. Static review over-reports without this.

## Limitations, stated plainly

CVSS v4.0 scoring by a language model is directionally useful but **not reproducible** —
vector strings vary between runs on identical code. Every finding carries per-metric
reasoning so the reasoning can be audited rather than the number trusted.

EPSS applies only where a published CVE exists, which in a source review means dependency
findings almost exclusively. Everything else falls back to a stated qualitative estimate.

This is static review. It cannot observe runtime behaviour, infrastructure state,
deployed configuration, or anything that depends on a running system. Phase 2 records
every assumption it could not verify from source, and Phase 6 states what was not
examined. Those two sections are the honest boundary of the review.

## SARIF upload

`assets/upload-security-audit-sarif.yml` is a ready-to-use GitHub Actions workflow.
Copy it to `.github/workflows/` in the target repo. Findings then appear on the Security
tab and annotate pull requests inline. Requires a public repository, or GitHub Code
Security enabled on a private one.

Rule IDs are the finding fingerprints, so alert continuity is preserved across runs
rather than every alert closing and reopening on each review.

## Keeping the standards current

`references/standards.md` carries a `Last verified` date. The skill checks it and spends
one search confirming no major edition has shipped if the date is stale. Update that file
and `VERSION.txt` when a standard moves; nothing else needs to change.
