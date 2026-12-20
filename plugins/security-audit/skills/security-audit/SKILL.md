---
name: security-audit
description: Deep, standards-mapped security audit of an application codebase against OWASP Top 10:2025, ASVS 5.0 Level 2, and where applicable the OWASP LLM Top 10:2026 and MASVS 2.1.0. Produces evidence-backed findings, CVSS v4.0 scoring, a risk-prioritised action plan, and durable artifacts (findings.json, CSVs, SARIF, run-over-run delta) written to security-audit/<YYYY-MM-DD>/. Use when the user asks for a security audit, a comprehensive or full security review, an appsec assessment, an OWASP or ASVS assessment, a vulnerability assessment of a whole codebase, a threat model, or asks whether a codebase is secure. Do NOT use for a quick vulnerability check of uncommitted or pending changes -- the built-in /security-review command is faster for that. Supports a full audit, a re-audit of changes since the last audit, and a diff audit of changes since a git ref. Fails closed: if its preflight, scripts, scanners or required connectors are unavailable it stops and says why, and is never replaced by a manual review.
allowed-tools: Read, Glob, Grep, Bash, Write, Edit, WebFetch, WebSearch, Task, TodoWrite
---

# Technical Security Audit

Static, evidence-based security audit of an application codebase. Technical controls only —
governance, policy, training, vendor management and BC/DR are out of scope.

`SKILL_DIR` below means the directory containing this file.

**Not the same thing as the built-in `/security-review`.** That command does a fast vulnerability
pass over pending changes on the current branch and leaves nothing behind. This audit maps findings
to named standards, scores and bands them, and writes durable artifacts that later runs compare
against. If the user wants a quick check on a diff before pushing, say so and let them use the
built-in instead — it is the better tool for that job.

## Hard stops — read before anything else

These exist because the 2026-10-15 run against BYO-CISO went wrong in five ways before any
review work began, and carried on through every one of them (`CHANGELOG.md`, 2.7.0). The
operator's instruction since: **stop and say why, rather than guess and do something else.**

1. **This skill or nothing.** If this file's scripts are missing, if `scripts/preflight.py`
   does not exist (an outdated copy), or if any script exits with a status this file does not
   describe, STOP and report what failed, verbatim. Never substitute a manual review, the
   built-in `/security-review`, or "carrying on by hand". A cloud session that could not find
   this skill did exactly that on 2026-10-15, and the operator had to cancel its findings.
2. **Preflight decides whether the run starts** (Step 0.5). Exit 3 means stop. Do not work
   around a stop — do not install tools, change `PATH`, move to another directory, pull the
   repository or re-run with an override flag. Each stop's `fix` says what the operator can
   do; report it and end.
3. **Only the operator can waive a stop**, by saying so in this session, for that run:
   `--allow-missing <tool>` for a scanner they agree to go without, `--allow-stale` to audit
   code that is behind its remote. Never pass either on your own judgement.
4. **Required connectors must be working** (Step 0.6), or the run stops.
5. **A probe result belongs to the shell that produced it.** Never reuse a `tools-detected.json`
   from another run or session, and never resume a run directory created in a different
   environment or at a different commit. Start a new run instead.
6. **Report only what you saw succeed.** A push you did not see succeed did not happen; a
   scanner whose output you did not see did not run.

## Keeping the user informed

A full run takes well over an hour, and a user who hears nothing between "starting" and the
final report cannot tell a slow run from a dead one. Report progress as you go, one line at a
time, using the tracker's own words:

- At the **start and end of every phase**, once the run directory exists, run
  `python3 SKILL_DIR/scripts/progress.py <run_dir> --phase <id> --state start|done|skipped|failed`
  `[--note "<short reason>"]` and relay the one line it prints. A phase that stopped the run, or
  was cut short, is recorded `failed` with the reason as its note — never left open and never
  recorded `done`. Preflight runs before the run directory exists; record it (`start`, then
  `done`) straight after Step 1.
- **Before dispatching wave 1**, run `progress.py <run_dir> --estimate` and tell the user the
  time and token range it prints. It is a rough range from measured runs; say so.
- **After each wave**, run `progress.py <run_dir> --show` and relay its line.

| Phase id | Step |
|---|---|
| `preflight` | 0.5 and 0.6 |
| `init` | 1 and 1.5 |
| `inventory` | 3 |
| `prior-run-recheck` | 3.5 |
| `threat-model` | 4 |
| `control-review` | 5 |
| `findings` | 6 |
| `risk-and-delta` | 7 |
| `self-verification` | 8 |
| `summary` | 9 |
| `issue-sync` | 10 |
| `publish` | 11 |

Keep each message to one line. Do not recite file contents; the files are in the run directory,
and `progress.md` there holds the whole timeline.

## When a script fails

Every script states its exit codes. These are the ones you will meet, and what to do with each.
An exit status not in this table is rule 1 of the hard stops: stop and report it verbatim.

| Script | Exit | Meaning | What to do |
|---|---|---|---|
| any script | 70 | Internal defect in the skill (it prints `INTERNAL ERROR`) | STOP. Tell the user it is a fault in the skill, not a finding about their code, and give the message verbatim. |
| any script | 130 | Interrupted | Tell the user where it stopped. Offer to resume (Step 5, "If the run is interrupted"); do not restart on your own. |
| `preflight.py` | 0 | Ready (warnings may remain) | Report the summary line; carry warnings into coverage. |
| `preflight.py` | 3 | Stop | Tell the user each `stops` entry and its `fix`, then end. Nothing was created. |
| `preflight.py` | 2 | Bad arguments | Your invocation is wrong; correct it once. If it repeats, report verbatim. |
| `init_review.py` | 5 | `--preflight` file missing, not `ready`, from another commit or another repository. Nothing was created | Re-run preflight (Step 0.5), then Step 1. Never edit the file. |
| `init_review.py` | 6 | The run directory could not be created or written | Report the message verbatim; it says whether a partial directory was left. |
| `findings_to_outputs.py` | 1 | `findings.json` failed validation or is not valid JSON | Fix `findings.json` and re-run. Never hand-write the derived files. |
| `findings_to_outputs.py`, `compare_runs.py`, `linear_payloads.py` | 3 | An output file could not be written | Report verbatim; the message names what was already written. |
| `compare_runs.py`, `linear_payloads.py` | 1 | A `findings.json` (this run's or the previous run's) or the config is unreadable | STOP that step and report it. Never treat an unreadable file as an empty one: that reports every previous finding as Fixed. |
| `detect_stack.py` | 0 / 2 | Profile written / bad arguments / internal defect | On 0, continue. On 2, correct the invocation. On 70, see the first row. |
| `crypto_inventory.py` | 0 / 2 | Inventory written / bad arguments, or an unrecognised `crypto.profile` in `config.yml` | On 0, continue. On 2, correct the invocation, or tell the user the config value is wrong; never substitute a profile. |
| `detect_tools.sh` | 0 | Every applicable scanner ran | Continue. |
| `detect_tools.sh` | 2 | Could not enter the repository root | Report the message; the session is not in the repository. |
| `detect_tools.sh` | 3 | Windows shell — wrong place | STOP, as for a preflight stop. |
| `detect_tools.sh` | 4 | A scanner was absent or produced no usable result | STOP and report each `FAILED` line, unless the operator waived that tool at preflight. |
| `plan_run.py` | 0 | Plan written | Continue. |
| `plan_run.py` | 2 | Bad arguments, missing run directory, or no changed set for `since-last-audit` | Correct the invocation; for the last, re-run `init_review.py`. |
| `plan_run.py` | 3 | The work-unit table is inconsistent | A skill defect. STOP and report verbatim. |
| `plan_run.py` | 5 | `tools-detected.json` is from another place or an older version | Re-run `detect_tools.sh` here; never edit the file. |
| `progress.py` | 0 / 2 / 3 / 4 | Recorded / bad phase id or run directory / `--estimate` without a readable `plan.json` / progress files not writable | On 2, use an id from the table above. A progress failure never stops the audit: say the tracker failed and carry on. |

### A unit that fails

A subagent can fail outright, time out, or return without writing its `output_file` (a file
under 40 characters counts as not written). That is not a reason to stop the run, and it is
never a reason to drop the unit:

1. **Retry it once, on its own**, after the rest of its wave has returned — the same brief, the
   same shared context. Do not widen the wave to do it.
2. If it fails again, leave it. Record it in `candidate-ledger.md` and
   `06-coverage-and-limitations.md` as **not completed**, naming the unit, its chapter and what
   went wrong; record the phase's `progress.py` note accordingly; continue with the other units.
   A later `--resume` will pick it up, because its output file is still missing.
3. Say so in the report, under "What limited it". A run with an uncompleted unit is a partial
   run: never present it as complete, and its chapters cannot support a Fixed classification.

## Step 0 — Establish mode and scope

Determine the run mode. If the user did not say, use `full` and say so in your first message;
use `since-last-audit` or `diff` only when asked. Do not offer to resume an earlier run unless
the user asks to resume one — an earlier run directory from today is not a reason to ask, and
on 2026-10-15 the improvised "resume or restart?" question led straight into rule 5 above.

| Mode | When | What it does |
|---|---|---|
| `full` | First review of a repo, or a scheduled re-review | Every phase across the whole codebase |
| `since-last-audit` | Routine re-audit | Restricted to files changed since the **previous run's** recorded git SHA; reuses its inventory and threat model |
| `diff` | Per-PR or per-release | Restricted to files changed since a git ref you supply |

For `diff` you need a base ref; default to `origin/main...HEAD`. `since-last-audit` resolves its own
base ref and fails clearly if there is no previous run.

**Both partial modes carry a limitation you must state to the user, not bury.** A finding can live in
code this run never opened, so it is reported `NotReassessed` rather than Fixed — and an incremental
run can miss a weakness in unchanged code that only became reachable because *other* code changed.
Two incremental runs in a row do not add up to full coverage. Recommend a periodic `full` run, and
say why when you do.

## Step 0.5 — Preflight (every run, including a resumed one)

Run from the root of the repository to be audited, **once**:

```bash
python3 SKILL_DIR/scripts/preflight.py --json-out "${TMPDIR:-/tmp}/security-audit-preflight.json"
```

Keep that file: Step 1 hands it to `init_review.py`, which copies it into the run directory.
Until 2.8.0 preflight was run a second time after the run directory existed, only to save its
JSON — repeating the git fetch, every scanner's version command and the network checks.

It creates nothing. It checks, in this order: that the skill's own files are present; that the
shell is a place the scanners can run (a Windows shell — Git Bash, Cygwin, the Windows Claude
app — is not: the scanners live in WSL or Linux); that the directory is a git repository and is
not behind its remote's default branch; that **every** scanner this repository needs is
installed and executes; which connectors `security-audit/config.yml` requires; and whether the
GitHub repository is public or private.

- **Exit 0** — report the one-line summary it prints on stderr (place, repository and commit,
  scanners N of N, connectors, publish target) and continue. Carry every `warnings` entry into
  `06-coverage-and-limitations.md`.
- **Exit 3** — STOP. Tell the user, in plain language, each entry of `stops`: what is wrong and
  its `fix`. Then end. Nothing has been created, so nothing needs cleaning up.
- **Any other exit** — the skill itself is broken. STOP and report the error verbatim.

On a fresh run, do not re-run preflight to save its result: pass the file above to
`init_review.py --preflight` in Step 1. **On a resumed run** preflight still runs again — the
shell, the scanners and the checkout may all have changed since — and its result replaces the
saved one: `python3 SKILL_DIR/scripts/preflight.py --json-out <run_dir>/preflight.json` (with
the same override flags, if the operator gave any, and only then).

## Step 0.6 — Required connectors

For each name in the preflight's `config.required_connectors` (Linear is added automatically
when `linear.enabled` is true):

1. **Check it is really absent before declaring it so.** Connector tools are often *deferred*:
   they do not appear in your tool list until searched for. Search for the connector by name
   (ToolSearch, or your harness's equivalent) before concluding it is missing.
2. If its tools exist, make **one read-only call** that needs authentication — a whoami, a
   list of workspaces or zones. Retry once on a timeout or a 5xx.
3. STOP if the tools do not exist (**not connected**) or the call fails on authentication
   (**signed out** — a different state, and the one the user fixes fastest). Name the
   connector, say which of the two it is, and that it is reconnected in the Claude app under
   Settings, Connectors. Do not continue without it and do not substitute another source.

No `required_connectors` means this step is a no-op. Optional integrations stay optional:
Linear is required only when the repository's config enables it.

Read `SKILL_DIR/references/standards.md` now. It contains the version-pinned standards baseline and
the accuracy rules for citing identifiers. Do not proceed from memory of OWASP category names — the
2025 Top 10 renamed and reordered categories and absorbed SSRF into A01.

## Step 1 — Initialise the run

```bash
python3 SKILL_DIR/scripts/init_review.py --mode <full|diff|since-last-audit> [--base-ref <ref>] \
  --preflight "${TMPDIR:-/tmp}/security-audit-preflight.json"
```

This creates `security-audit/<YYYY-MM-DD>/` in the repository root (suffixing `-2`, `-3` if a
review already ran today), writes `run-metadata.json` stamping the skill version, the standards
versions, the git SHA and the mode, copies the preflight result to `preflight.json`, and prints a
JSON object containing `run_dir` and `previous_run_dir`. Use those paths for everything that
follows.

`--preflight` refuses — and creates nothing — if the file is missing or unreadable, if its status
is not `ready`, or if it was taken at a different commit from the current HEAD. Each means the
preflight decision no longer describes this run: re-run preflight (Step 0.5) and start again. Do
not edit the file to get past it.

Then check the standards baseline and fetch the ASVS requirement catalogue:

```bash
python3 SKILL_DIR/scripts/check_versions.py --json <run_dir>/version-check.json
python3 SKILL_DIR/scripts/fetch_asvs.py
```

**Report the version-check table to the user before doing any review work.** State the skill
version, the pinned standards versions, and whether any newer edition was detected. If the overall
status is `updates_available`, say so plainly and tell them the skill needs updating
(`references/standards.md` and `VERSION.txt`) before the output should be trusted for standards
mapping. If the status is `unverified`, say the check could not be completed — that is not the same
as confirming the baseline is current, and it must not be reported as if it were. Surface `counts`
alongside `overall_status`, because a single inconclusive probe otherwise makes a healthy check look
like a failed one.

If `fetch_asvs.py` exits non-zero, the catalogue is unavailable. You must then cite ASVS at
**chapter level only** and mark every mapping `chapter-level (ID unverified)`. Do not write
requirement IDs from memory under any circumstances.

## Step 1.5 — Detect the stack

```bash
python3 SKILL_DIR/scripts/detect_stack.py --json-out <run_dir>/stack-profile.json
python3 SKILL_DIR/scripts/crypto_inventory.py --json-out <run_dir>/crypto-inventory.json
```

The second command lists every cryptographic algorithm the code names and classifies it for
post-quantum readiness against the profile in `security-audit/config.yml` (`nist` unless it says
`cnsa2`). It is a set of leads for `SPEC-key-material`, which applies `references/post-quantum.md`;
it is never a finding on its own and its silence is not evidence of absence.

It reads the repository's manifests and source and proposes the stacks and the `--has-*` flags
that decide which chapters run, each with the file and line that justify it. It creates nothing
but the profile. Tell the user the detected stack in one line ("Python/FastAPI API with a React
frontend, JWT and an LLM integration").

Until 2.8.0 those flags were set by hand from the inventory, and a flag nobody set looks exactly
like a chapter that does not apply: the chapter is skipped and recorded as not applicable, and a
previous finding in it disappears looking fixed. So the profile and the inventory are combined,
and only ever upwards:

- `plan_run.py` reads `stack-profile.json` from the run directory automatically and **unions**
  its flags with any you pass. The profile can add a chapter; it can never remove one.
- If the Phase 1 inventory finds a feature the profile missed, pass that flag explicitly.
- If the profile flags something the inventory shows is not there, the flag stays — the cost is
  one unit — and `06-coverage-and-limitations.md` says the unit found the feature absent. Do not
  delete or edit the profile to drop it.
- Signals found only in tests and fixtures are listed as `test_only_evidence` and do not set a
  flag, because a test full of example strings is not the product's surface. Prose is never
  scanned. If the inventory shows the application itself has such a feature, set the flag.

Check a sample of the profile's evidence against the code before you rely on it; it is a
pattern match, not a reading.

## Step 2 — Operating constraints

These are not negotiable and apply for the whole run.

1. **Read-only.** Never modify application code, configuration or infrastructure. The only files you
   create or edit are inside `security-audit/<date>/`. Never run a formatter, linter fix, or
   `--fix` flag. The single exception is Step 11, which commits the run directory — and nothing
   else — to a new branch.
2. **No live testing.** No traffic to any deployed environment, no exploitation, no authentication
   attempts against any service. Source, config, IaC, CI definitions and dependency manifests only.
3. **No installation.** Do not install packages, tools or dependencies. `detect_tools.sh` runs only
   what already exists on the machine. Installing during an audit contradicts the read-only claim
   and adds supply-chain exposure at exactly the wrong moment.
4. **No secret values in output.** Record a credential's location and type, never its value. Use
   `<redacted>` plus at most the first four characters if the owner needs to identify it.
5. **Evidence or it is not a finding.** Every finding cites `path/to/file:line`. Anything you cannot
   anchor to specific code goes in Unverified Hypotheses instead.
6. **Never invent identifiers.** See the accuracy rules in `references/standards.md`.

## Step 3 — Phase 1: Inventory and attack surface

Skip in `diff` mode — reuse `01-inventory.md` from `previous_run_dir` and note that you did.

Produce a factual inventory, no judgements. Cover: stack and versions; every entry point (HTTP
routes, GraphQL resolvers, gRPC services, webhooks, queue consumers, scheduled jobs, CLI entry
points, upload handlers, WebSocket handlers, MCP servers and tool definitions); trust boundaries
enumerated explicitly; the identity and authorisation model; data classification and where each
class lives including caches, logs and third parties; dependency counts and pinning strategy; and
the deployment surface from IaC, containers, CI/CD and secrets configuration.

Write `01-inventory.md`.

Also run the tool probe now — in this shell, for this run, every time — and keep its output as
*input*, never as findings:

```bash
bash SKILL_DIR/scripts/detect_tools.sh <run_dir>
```

Preflight has already required every applicable scanner, so the probe should report every one
as run. **Exit 3 means the shell is a Windows one** and the run is in the wrong place: STOP, as
for a preflight stop. **Exit 4 means a scanner was absent or produced no usable result** —
including `failed-network`, a scanner refused its rule set or vulnerability database, which
otherwise looks exactly like a clean scan. STOP and report each `FAILED` line it printed, unless
the operator waived that tool at preflight. Two statuses need reading rather than counting:

- **`ok-nothing-to-scan`** — the scanner ran and found nothing of its kind to check (for
  example osv-scanner in a repository with no lockfiles). It is not a failure and does not
  cause exit 4, but it is not a clean scan either: list it in `06-coverage-and-limitations.md`
  as "nothing to scan", never as "no vulnerabilities".
- **`failed-unpinned`** — pip-audit could not check `requirements.txt` because its versions are
  not pinned, and checking them would mean installing packages, which this audit never does.
  When `requirements.txt` is unpinned, the probe first looks for the one root file compiled
  from it alone by `pip-compile` or `uv pip compile` (its header says so) and has pip-audit
  read that instead; the file read is `pip_audit_input` in `tools-detected.json`, and goes in
  `06-coverage-and-limitations.md` with the caveat that a lock may be older than the file it
  came from. The failure message says which case it is: no such file, or a file that holds an
  entry pip-audit will not take as pinned.
  It causes exit 4. The operator may waive pip-audit for the run; osv-scanner still covers the
  manifest. Report it as the reason, not as a generic failure.

Do not install anything:
provisioning is the separate, operator-run `scripts/setup_toolchain.sh` (`references/toolchain.md`).
The probe writes the environment it ran in into `tools-detected.json`; `plan_run.py` refuses
(exit 5) a file written in another shell or by a version before 2.7.0, and the answer to that is
to re-run this probe here, never to edit the file.

## Step 3.5 — Prior-run reconciliation (do this before the control review)

Skip only when there is no previous run.

Open the previous run's `findings.json` and **check each finding against the current code**. Write
`00-prior-run-recheck.md` recording, per finding: still present, genuinely fixed with the change that
fixed it, or undetermined and why. Anything still present enters the candidate ledger as a finding of
this run, carrying the previous run's remediation.

**This is the highest-return work in the entire audit and it is not a unit.** In the second real run
it took roughly 20,000 orchestrator tokens — under a dollar — and produced the four most valuable
findings of the run, including a live P0 that the delta had reported as fixed. The twenty-five
review units consumed 4.3 million tokens between them and found none of the four. Nothing else in
this skill has that return.

It stays with the orchestrator rather than becoming a unit because it needs the whole picture: what
the previous run concluded, what this run's inventory now says, and what the delta claims. A subagent
holding one chapter cannot do it.

Do it here, before the control review, not at the end. Findings recovered now inform every unit that
follows; findings recovered in Phase 6 arrive after the work they would have directed.

## Step 4 — Phase 2: Threat model

Skip in `diff` mode unless the change touches a trust boundary; if it does, update rather than
rewrite.

For each trust boundary from Phase 1, apply STRIDE and identify plausible attacker goals and the
controls currently in the way. Keep it to what the code demonstrates.

Record separately every **assumption you cannot verify from source** — "assumes the reverse proxy
strips `X-Forwarded-For`", "assumes TLS terminates at the load balancer". These are open questions,
not findings, and they belong in the coverage report.

Write `02-threat-model.md`.

## Step 5 — Phase 3: Control review

Read `SKILL_DIR/references/asvs-l2-guide.md` for the per-chapter review procedure and the
disproportionate-attention list, `SKILL_DIR/references/orchestration.md` for how the work is
dispatched, and `SKILL_DIR/references/code-atlas.md` for the read-once layer between inventory and
chapter review.

Compute the dispatch plan from the Phase 1 inventory rather than improvising it:

```bash
python3 SKILL_DIR/scripts/plan_run.py <run_dir> --mode <full|diff> --concurrency 2 \
  [--has-api] [--has-frontend] [--has-files] [--has-jwt] \
  [--has-oauth] [--has-oauth-interactive] \
  [--has-webrtc] [--has-llm] [--has-mobile]
```

The planner reads `<run_dir>/stack-profile.json` (Step 1.5) automatically and unions its flags
with the ones you pass; it prints where each flag came from. Set the `--has-*` flags from what
Phase 1 actually found, in addition to the profile's. `--has-oauth-interactive` is deliberately
narrower than `--has-oauth`: a service-account token grant is not an interactive flow, and the V10
chapter is only dispatched when a real authorisation-code flow exists.

The planner emits `plan.json`, a wave-by-wave schedule assigning each unit a model tier, and
`shared-context.md`. **Every unit brief must carry the shared context** — catalogue paths, the
evidence rules, the migration ledger, corrected facts, and the artefact-ownership map. In the first
real run the ASVS catalogue path reached the chapter briefs but not the threat model or the
specialist units, and those four units produced 25 of the run's 65 unverified-identifier markers as
a direct result.

The artefact-ownership map exists because six separate units independently analysed the same
session cookie in that run, and five analysed the same upload handler. **Cite the owning unit's
finding; do not re-derive it.**

Dispatch each wave with the Task tool, using the agent named in the unit's `agent` field, and **do
not exceed the concurrency cap**. Environment limits, not model capability, are the binding
constraint — an over-wide fan-out fails the run and forces a restart, which is strictly worse than
running slower. Wait for a wave to complete before starting the next. A unit that fails or returns without its output file is retried once and then
recorded as not completed — see "A unit that fails" above; it is never dropped silently.

Each subagent writes its own file under `03-control-review/` and returns only a short summary and
that path. Do not ask subagents to return full findings through the result — that is what exhausts
context on large repositories.

**If the run is interrupted**, and the user asks to resume it: re-run preflight (Step 0.5) and
`detect_tools.sh` in the shell you are now in, then re-run the planner with `--resume`. Units whose
output file already exists are skipped. This makes a split run a supported mode rather than a
failure. Do not resume — start a new run — if `run-metadata.json` records a different commit
from the current HEAD, or the planner exits 5: the earlier work describes other code, or was
planned from a probe taken somewhere else.

Then consolidate the per-unit files into `03-control-review.md` yourself. Consolidation,
deduplication, banding and self-verification are never delegated: subagents independently
rediscover the same root cause and cannot see the whole picture, so merging them requires one
reasoner holding every finding at once.

Consolidation is also where the first real run did its worst damage, so three rules bind it:

**Nothing may vanish.** Build `candidate-ledger.md` giving every candidate finding from every unit
exactly one of four dispositions: promoted to F-nnn, merged into F-nnn, withdrawn with a reason, or
deferred to a hypothesis id. In the first run roughly 116 candidates became 25 findings with no
ledger, and a candidate raised independently by *two* units — one of them the threat model —
reached no output at all. Not a finding, not a withdrawal, nothing. Silent loss is
the default without a ledger.

**Quote, never paraphrase.** A disagreement between units is recorded only by quoting both sides
verbatim with `file:line`, and only if the two quotes actually conflict. The first run shipped a
resolved disagreement in which one unit was described as claiming the opposite of what it wrote
three separate times, and a neighbouring unit had cited it approvingly.

**Corrections are written backwards as well as forwards.** When any unit refutes an upstream fact,
write the correction into the detail file that carries it, with a marker — not only into the
consolidated view. The first run left two refuted claims standing in the inventory detail files
while `01-inventory.md` declared those files authoritative on conflict.

In `diff` mode, restrict to chapters touched by the changed files and say which chapters you did
not revisit.

## Step 6 — Phase 4: Findings

Read `SKILL_DIR/references/finding-schema.md` for the schema and the calibration rules.

**Before writing anything, read the previous run's `findings.json` in full** — descriptions,
impacts, remediations and evidence, not just titles. `prior-art.md` in the run directory collects
the records that matter. This is the highest-quality prior art available: it was produced by this
same process at this same rigour, and it knows things this run's units have not rediscovered.

The second real run demonstrated the cost of skipping it. It re-derived the previous run's P0 and
proposed a remediation that silently does nothing, while the correct fix — the one that eventually
shipped — sat in the tracker the whole time. It also missed the sharpest part of the impact the
earlier run had established. Nothing in the process noticed the substitution.

**Where a previous finding persists, inherit its remediation.** If you disagree with it, say so
explicitly and show the evidence. The validator requires `remediation_change_reason` when a matched
finding's remediation changes materially, and rejects the finding without it. A previous run is
prior art, not a rough draft to be improved on by default.

Write findings as prose in `04-findings.md` **and** as structured data in `findings.json`. The JSON
is canonical — it drives the delta, the CSVs and the SARIF. The markdown is for humans.

Then generate the machine-readable outputs:

```bash
python3 SKILL_DIR/scripts/findings_to_outputs.py <run_dir>
```

This validates `findings.json` and writes `findings.csv`, `evidence.csv` and `findings.sarif`. If it
exits non-zero, fix `findings.json` and re-run — do not hand-write the derived files.

**It opens every file your evidence names and reads the lines you cited.** A symbol that does not
occur in the file is an error, because the fingerprint is built from it and the SARIF rule id *is*
the fingerprint: an invented symbol makes the finding unmatched on every future run and makes
GitHub close and reopen the alert each time. The first real run shipped eight of them. Spans over
25 lines are also an error — one finding cited 177 lines spanning six unrelated functions, which is
a chapter reference, not evidence. Use `--no-repo-check` only when running outside the tree.

Three schema changes carry the rest of the lessons, all documented in `finding-schema.md`:

- **Confidence is split.** `evidence_confidence` asks whether you read the code correctly;
  `claim_confidence` asks whether the finding is true. The first run reported 22 High and 0 Low, and
  then withdrew two findings as wrong, because every confidence statement was about the reading.
  Hypotheses now carry ids, findings declare `depends_on_hypotheses`, and a finding that depends on
  an unresolved hypothesis may not claim High.
- **Absence claims must state their scope.** Any finding saying "no", "none", "never" or "only N of
  M" needs `negative_claim_scope` giving the command, the paths searched and the exclusions. Both
  withdrawn findings were unstated universal quantifiers.
- **CVSS is no longer assumed.** `scoring_basis` is `cvss`, `control-gap` or `disclosure-accuracy`.
  CVSS models neither missing detective controls nor disclosure accuracy, and in the first run two
  such findings scored 0.0 — which published a P1 to GitHub code scanning in the lowest severity
  bucket. Non-CVSS bases now derive severity from the band.

## Step 7 — Phase 5: Risk prioritisation and delta

Read `SKILL_DIR/references/risk-scoring.md` for the banding method, then assign every finding a band
P0–P3 with its justification stated in prose. Do not present the priority arithmetic as a precise
number.

Compare against the previous run and apply waivers:

```bash
python3 SKILL_DIR/scripts/compare_runs.py <run_dir> [--previous <previous_run_dir>]
```

This writes `delta.json` and `delta.md` classifying each finding Fixed / Persisting / Regressed /
New, and suppresses findings covered by an unexpired waiver in `security-audit/waivers.yml`.
Read `SKILL_DIR/references/delta-and-waivers.md` before interpreting the output — fingerprint
matching is imperfect across refactors and the script flags likely rename-pairs for you to confirm
rather than resolving them itself.

Then write `05-action-plan.md` containing:

- The four bands with each finding placed and justified.
- **Quick wins** — P0/P1 with S or M effort, sequenced in the order to do them.
- **Structural work** — anything XL, or where three or more findings share a root cause. Name the
  architectural change, not the individual patches. This is where the review's real value sits.
- One paragraph each on: the top three *systemic* weaknesses (patterns, not instances); what an
  unauthenticated attacker would most likely do first given these findings; and the single most
  significant thing this review could not determine, and why.
- The delta summary: what was fixed since last time, what persists, what regressed.

## Step 8 — Phase 6: Self-verification (required, do not skip)

Before writing the summary, audit your own output.

1. **Open the previous run's `findings.json` and check every finding the delta reports as Fixed
   against the current code.** Do this first, because it is the highest-yield check available and
   nothing else substitutes for it. A static review ceasing to detect something is not evidence it
   was fixed — more often it is evidence that this run's units looked somewhere else. In the second
   real run this single check recovered four live findings the delta had reported as fixed,
   including the previous run's P0, and **none of the twenty-five review units had found any of
   them**. Treat a Fixed classification as a question, never an answer.
2. Re-open at least three findings chosen at random and confirm the cited line numbers actually
   contain what you claimed. Correct or withdraw any that do not.
3. Check every ASVS and CWE identifier against the verification rule. Downgrade anything you cannot
   confirm to chapter-level.
4. Confirm no finding was generated purely from tool output without code confirmation.
5. Re-read the P0 list and ask of each: is there genuinely an unauthenticated path to this? If not,
   demote it.
6. State what you did not examine and why — size, generated code, vendored dependencies, test
   fixtures, unfamiliar language. An honest coverage statement is part of the deliverable, not an
   admission of failure.
7. List every tool from `tools-detected.json` that was absent, so the reader can see where coverage
   was thin, and every tool whose status was `ok-nothing-to-scan`, as "nothing to scan".
8. List every unit that was not completed after its retry, and what that leaves unexamined.

Write `06-coverage-and-limitations.md`.

## Step 9 — Summary

Write `00-summary.md` **last**. One page, readable by an engineering manager in five minutes. Open
with what the review covered and did not cover, then the bands, then the top three systemic issues,
then the quick-win sequence, then the delta against the previous run. Include the standards baseline
and the version-check result in the header so a reader six months from now knows which editions the
review was assessed against. Do not overstate confidence and do not pad.

## Step 10 — Phase 7: Issue sync (optional, opt-in)

**Run this step every time, including when the integration is off.** Read
`SKILL_DIR/references/linear-integration.md` first.

```bash
python3 SKILL_DIR/scripts/linear_payloads.py <run_dir>
```

**Never skip this phase silently.** If the integration is off, the script says how many
findings would have been filed and writes `issue-drafts.md` containing them as pasteable
issues — and you must report both to the user. On the first real run the phase was skipped
without a word, the operator assumed nothing was needed, and then wrote the backlog
entries out by hand from the findings report. A phase that says nothing is
indistinguishable from a phase that found nothing.

Report separately if the Linear MCP is configured but unauthenticated in this session.
That is a different state from "not configured", and only one of the two is something the
user can fix in thirty seconds.

This generates `linear-payloads.json` for P0 and P1 findings and sends nothing. Creating or
updating issues is a side effect on an external system in an otherwise read-only review, so it
requires the config flag **and** explicit confirmation from the operator in this session. Never
create issues automatically, and never on the strength of the config file alone.

Follow the dedupe protocol in the reference file exactly. It matches on the fingerprint trailer
embedded in each issue description, so recurring reviews update existing issues rather than filing
duplicates. Strip every key beginning with an underscore from a payload before passing it to
`save_issue`, and do not send `labels` on an update — that field replaces the whole set and would
discard labels a human added.

Do not auto-close issues for findings the delta reports as Fixed. Comment that the review no longer
detects the finding and leave the issue open: a static review ceasing to detect something is not
proof it was fixed.

## Step 11 — Publish the results to GitHub

**Run this step every time** unless `security-audit/config.yml` sets `publish.github: off`. On
2026-10-16 a complete run left its report on the operator's machine and said nothing about it;
the operator expected it on GitHub. The default is `pull-request`; `branch` pushes without
opening one.

1. **Visibility first.** Use the preflight's `visibility`.
   - `public`: do **not** push. A pushed report publishes every unfixed weakness, with file and
     line, to anyone. Tell the user the results are local only, give the path, and ask how they
     want them delivered.
   - `private`: continue.
   - anything else: confirm with your own GitHub tooling (`gh api repos/<owner>/<repo>`, or a
     GitHub connector's get-repository call). If you cannot confirm private, do not push; say so.
2. **Branch** `security-audit/<run-dir-name>` from the audited commit:
   `git switch -c security-audit/<run-dir-name>`. If your session's instructions designate the
   branch you may push to (cloud sessions often do), use that branch instead. If you started on
   another branch, switch back to it at the end.
   If `.gitignore` excludes `security-audit/`, do not force-add it: stop and report that the
   repository is set to keep audit results out of git.
3. **Stage only the run directory, never `tool-output/`:**
   ```bash
   git add -- security-audit/<run-dir-name> ':(exclude)security-audit/<run-dir-name>/tool-output'
   git diff --cached --name-only
   ```
   `tool-output/` is raw scanner output: gitleaks and trufflehog reports carry the matched
   secret values in full, which constraint 4 forbids in output and which a commit would place
   in history permanently. Check the staged list: every path must be under the run directory and
   none under `tool-output/`. If anything else is staged, unstage it and stop to report.
4. **Commit** with the message `Security audit <run-dir-name>: <n> P0, <n> P1, <n> P2, <n> P3`.
5. **Push** with `git push -u origin security-audit/<run-dir-name>`. On failure, retry once; if it
   still fails, report the error verbatim and say the results are local only. Do not try other
   routes.
6. **`pull-request` mode: open a draft pull request** against the default branch, with
   `gh pr create --draft` or a GitHub connector, titled as the commit and with `00-summary.md`
   as its body. Never merge it.
7. Report the pull request URL (or branch) exactly as returned. If any step above did not
   visibly succeed, report the results as **not published** and why.

## Output layout

```
security-audit/
  waivers.yml                       # committed, persists across runs
  config.yml                        # committed, optional; Linear settings
  <YYYY-MM-DD>/
    preflight.json                  # where it ran, scanners, connectors, publish target
    run-metadata.json               # skill + standards versions, git SHA, mode
    version-check.json              # pinned vs published standards versions
    stack-profile.json              # detected stacks and feature flags, with evidence
    crypto-inventory.json           # algorithms the code names, classified for post-quantum readiness
    progress.json / progress.md     # phase timeline: what ran, when, how long, what failed
    plan.json                       # work units, tiers, weights, waves, resume state
    shared-context.md               # injected into every unit brief
    resolved-questions.md           # cross-unit facts, seeded before wave 1
    candidate-ledger.md             # every candidate finding and its disposition
    environment-limits.md           # absent dependency trees that bound what units can establish
    prior-art.md                    # the previous run's full records, read before Phase 4
    00-prior-run-recheck.md         # every previous finding re-checked against current code
    01-inventory/                   # one file per inventory unit
    03-control-review/              # one file per work unit, written by subagents
    linear-payloads.json            # only when Linear sync is enabled
    00-summary.md
    01-inventory.md
    02-threat-model.md
    03-control-review.md
    04-findings.md
    05-action-plan.md
    06-coverage-and-limitations.md
    findings.json                   # canonical
    findings.csv                    # one row per finding, spreadsheet-friendly
    evidence.csv                    # one row per evidence location, keyed by finding ID
    findings.sarif                  # SARIF 2.1.0 for GitHub code scanning
    delta.json / delta.md
    tools-detected.json             # includes the environment the probe ran in
    tool-output/                    # raw scanner output, unprocessed; never committed
```

## Reporting back

End with this report, in this order, in plain language for a reader who is not a developer. Do
not recite the whole report — they have the files.

1. **Where it ran:** the place (WSL, Linux, cloud…), the repository, the commit audited, and
   whether that commit was up to date with GitHub.
2. **Scanners:** N of N ran. Name any that failed or that the operator waived.
3. **Connectors:** each required connector and that it worked, or "none required".
4. **Standards:** the version-check status and whether the ASVS catalogue was fetched.
5. **Results:** the band counts, the top three systemic issues, and the first three quick wins.
6. **Where the results are:** the pull request link, or the branch, or — if not published — the
   local path and the reason. The run's timeline is in `progress.md` in the run directory.
7. **What limited it:** coverage gaps, waivers, warnings from preflight.

If the run stopped, the report is shorter and has one job: what stopped it, and what the user can
do about it. Never present a stopped or partial run as a completed one.
