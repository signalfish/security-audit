# Orchestration: tiering, concurrency and resumption

A full ASVS Level 2 walk over a real repository is more work than one context window holds, and
running it as a single sequential pass wastes the most expensive model on transcribing grep results.
The review is therefore split into independent **work units**, each assigned to a model tier, each
writing to its own file. `scripts/plan_run.py` computes which units apply, in what order, how many
run at once, which unit owns each cross-cutting artefact, and what context every unit gets
regardless of phase.

Splitting the work creates two problems that do not exist in a sequential review: units rediscover
each other's material, and material discovered by one unit fails to reach the others. Most of what
follows is about those two, and most of it is the outcome of measuring a real run rather than
reasoning about one.

## Model tiering

The tier is a property of the *work*, not of the chapter. The question is whether the answer is
visible locally — in one file, at one line — or whether it emerges from the relationship between
several places in the codebase.

### haiku — transcription only

`INV-files`, `INV-secrets`, `INV-migrations`. The file inventory, candidate secret locations, and
the per-object create/alter/grant/revoke/drop ledger read from the migrations in filename order.

These units produce raw material — paths, line numbers, counts, literal values — and nothing else.
They never produce a finding, a severity, or a judgement of any kind. A match is either at that line
or it is not, and transcription does not improve with a larger model.

**The tier boundary moved once, on measurement.** In the second real run six of seven scouts carried
material errors, and they were not transcription slips. `INV-sinks` named a function and a variable
that do not exist and asserted "no URL validation" on a guarded endpoint. `INV-routes` published a
table whose own column summed to 114 against a stated 104 and claimed there were no unauthenticated
write endpoints when there is one. `INV-deps` drew the registry conclusion backwards. `INV-files`
and `INV-secrets` were clean.

The pattern is not model quality in general; it is that a unit asked to **judge what a function
does** fails here, while a unit asked to **list what is there** does not. So the four interpretive
scouts moved up. Each of those errors then cost opus or sonnet budget to detect, and one would have
reached the report as a false finding — a scout's true cost is its correction burden, not its bill.

Because a scout cannot produce a finding, nothing it writes reaches the report unexamined. Its
output is input to a reviewer in exactly the way scanner output is, and the rule in
`asvs-l2-guide.md` applies unchanged.

### sonnet — bounded judgement and checklist review

`INV-routes`, `INV-sinks`, `INV-deps`, `INV-config` — the interpretive scouts, per the boundary
above. `INV-config` also reads workflows, checks and branch protection from the platform's read-only
API rather than the file tree, and must tell "no workflow directory" from "no CI", which is a
judgement rather than a listing. See "Read-only is not repo-only".

Then the chapter units whose control is known in advance and recognisable where it sits: V4 API and
Web Service, V13 Configuration, V14 Data Protection, V16 Security Logging and Error Handling, plus
V3, V5, V17 and the MASVS pass where the relevant surface exists.

`SPEC-key-material` is the collapse of what were four separate units — V9 Self-contained Tokens,
V11 Cryptography, V12 Secure Communication and the secrets confirmation. Measured together they cost
about $2.20 and produced four findings, none above P3, while each re-read the same key-loading code.
They are one subject: where a secret comes from, what algorithm consumes it, what a token does with
it, and what protects it in transit. The unit is deliberately **ungated**, so none of the three
chapters disappears with a feature flag that happens to be unset.

What these have in common is that the control being looked for is known in advance and is
recognisable where it sits: a TLS version, a cookie attribute, a cipher mode, a redirect URI
comparison, a log statement that does or does not include a user identifier. The reviewer reads the
relevant code and records Met / Partial / Not met / N/A / Undetermined with `path:line` evidence for
each. Real judgement is required, but it is bounded — "is this control present and correct here",
not "what happens when these three components disagree about who the user is".

### opus — reasoning across boundaries

V8 Authorization, V2 Validation and Business Logic, V1/V5 injection taint tracing, V6
Authentication, V7 Session Management, the A03 supply chain review, the Phase 2 threat model, and
all LLM and agentic review.

The supply chain review sits here on evidence rather than on shape. Run at sonnet it produced two of
the highest-value findings in the first run off an exhaustive per-package enumeration, which is the
one thing in that chapter that does not decompose: dependency confusion is a claim about a name's
resolution across every registry the build can reach, and a review that samples the tail cannot
make it. It is also the chapter where being wrong is cheapest to ship and most expensive to find.

These have in common that the answer is not present in any single file. Object-level authorisation
is decided by the relationship between a route, the identity attached to the request, and an object
fetched by an identifier the caller supplied; every file involved looks correct on its own, which is
precisely why missing ownership checks are the most common critical finding and the least likely to
be caught by pattern matching. Taint tracing follows a value across module and language boundaries
and has to distinguish a sanitiser that works from one that is bypassed two frames later.
Authentication and session management are properties of a flow, not of a function. The threat model
is about relationships by definition. Agentic review asks what a model can reach through its tools,
which is a whole-system question.

Downgrading these units is where a cheaper review becomes a wrong review — not a shallower one.

| Tier | Character of the work | Produces |
|---|---|---|
| haiku | Mechanical enumeration, high volume, no judgement | Facts and locations |
| sonnet | Known control, locally recognisable | Control status with evidence, candidate findings |
| opus | Cross-boundary reasoning, whole-flow analysis | Analysis, tables, traces, candidate findings |

## Unit scoping

A unit earns its place by producing something no other unit produces. Three changes came out of
measuring the first real run against that test.

**V15 Secure Coding and Architecture has no unit of its own.** As a standalone opus unit it wrote
99KB, contributed no unique surviving finding, and authored the single finding the run had to
withdraw. The failure is structural, not a bad draft: "find the fail-open paths" names a shape
rather than a place, so a unit given only that instruction has nowhere to start and generates
candidates by pattern-matching on `catch` blocks it has no reason to be standing in front of. The
two checks that matter are now attached to units that are already in the right place — fail-open
guards around a security decision go to V01, which is standing at the sink with the taint trace in
hand, and configuration that degrades to a permissive default instead of failing closed goes to
V13, which is already reading the wiring. The chapter is still walked; it is cited in those two
files rather than in one of its own.

**INV-migrations is a unit because migration history is not visible in the current schema.** Three
separate open questions in the first run reduced to the same missing artefact: nobody had read the
migrations in order and checked whether an earlier grant was still in force. A ledger of every
object's create, alter, drop, grant and revoke, in filename order, is mechanical work with no
judgement in it, which puts it at haiku, and it is a dependency of V04, V08, V13 and V14 — the four
units that would otherwise each cite whichever migration they happened to find first.

**Feature predicates must match the chapter, not the technology.** `has_oauth` fired on a
service-account JWT grant and dispatched a full V10 chapter that spent 20KB establishing that flow
selection, PKCE, redirect URI validation and state handling all had nothing to attach to. A
client-credentials exchange has no user, no redirect and no consent, so none of V10 applies to it.
V10 is now gated on `has_oauth_interactive` as well: an authorization-code or implicit flow with a
user-facing redirect, consent screen or PKCE exchange. The broad flag is kept because V06 and V09
do care that a token exchange exists at all — the fix is a narrower predicate on the chapter, not a
narrower meaning for the signal.

## Artefact ownership

Units are cut by ASVS chapter. A codebase's problems are located by artefact. Those two cuts do not
line up, and in the first run six units independently derived the same session cookie, five the
same upload handler, four the same contact form, and three each for three more artefacts. That is
not redundancy that buys confidence: each unit derived it from scratch, at its own tier, with its
own reading, and the orchestrator then had six accounts to reconcile instead of one to check.

`plan.json` therefore carries an **artefact-ownership map**. Each cross-cutting artefact — the
session cookie, the shared authorisation gate, the route table, the anon-reachable surface, the
upload path, the public write endpoints, outbound HTTP, the error shape, secret loading, the
dependency set, the database object history, prompt assembly, the trust boundaries — names exactly
one owning unit and that unit's output file. The owner derives it. Everyone else **cites it and does
not re-derive it**.

The newest of them exists because an artefact with no owner is a question nobody asks. The second run
had `route-table` and `authorisation-gate` but nothing owning **what the public credential can
reach**, so nobody walked it, and a column that should never have been public sat on a
correctly-published row for the whole review. `anon-reachable-surface` — every table, column, view,
function and RPC the anon or public key reaches, and what each exposes — is owned by V08 and cited by
V04 and V14. `asvs-l2-guide.md` carries the general form of the lesson.

Ownership is a preference order, not a single name, so an artefact is not orphaned when its usual
owner is gated out by a feature flag: with no `--has-files`, the upload path falls to V04. If every
candidate owner is excluded, the map says so explicitly and the artefact is listed as unowned,
which is a visible gap rather than an assumption that someone else has it.

A unit that reads the owner's account and disagrees with it does not quietly substitute its own.
It quotes both sides with `file:line` and says so, which routes the conflict into the disagreement
register below, where one reasoner resolves it once.

### Ownership is a scheduling constraint, not only a labelling one

A map that names the right owner still fails if the citer runs first. In the second run V14 and V07
were packed into the same wave; V14 was told to cite V07's `session-cookie` account, found no file at
the path the map gave it, and derived the cookie again — the duplication the map exists to remove,
reintroduced by the scheduler. Nothing in the plan was wrong. The ordering had simply never been
modelled.

Each artefact therefore carries a **`citers`** list beside its `owners` preference order, and every
named citer becomes a **soft dependency** on the owning unit. A soft dependency binds the scheduler
exactly as a declared one does — the citer lands in a later dependency level, so a later wave — and
the owner's output file is added to the citer's `depends_on_files`, which is the point of the
exercise: the file the map tells it to cite arrives in its prompt.

The lists are deliberately short. Every edge can push a unit down a level, and a level is a wave the
run pays for; naming every plausible reader would serialise the chapter walk to buy an artefact the
reader could rebuild from the inventory. A unit that is *not* named still reads the map and still
must not re-derive silently — what it does not get is a scheduling guarantee, and the shared context
says exactly that.

**Cycles are broken rather than tolerated, and the plan names the unit that re-derives.** Two units
can each own something the other cites: with `--has-llm`, V01 owns `outbound-http` and LLM-review owns
`prompt-assembly`, and they cannot both go second. Edges are considered in artefact declaration order,
so the first wins and the second is refused; the refused citer's brief tells it that the owner is not
scheduled ahead of it and that, if the file is absent when it needs it, it derives the artefact
itself, shows its working and says so in its output. `plan.json` records every edge under
`soft_dependencies` as `applied`, `redundant` — the citer already waited for the owner through a
declared dependency, which is what the migration-ledger edges resolve to — or `broken`.

The ordering is not free and is not claimed to be. On a repository with every feature flag set it
costs one extra wave at the default cap of two, and about 9% of expected wall-clock weight. It buys
the removal of a duplication that cost the first run six independent derivations of one session
cookie and the second run one more.

## Read scope versus analysis scope

Two different questions, and collapsing them into one is how a cost optimisation becomes a wrong
finding.

**Read scope** is what a unit pulls into a context window. **Analysis scope** is what the review is
answerable for. The first is narrowed for cost. The second is never narrowed for cost.

`scope.exclude_paths` in `security-audit/config.yml` narrows reading only — by default the audit's
own output, `node_modules/`, vendored trees and build output, with lockfiles and minified bundles
the usual per-repository additions. The list is carried in `shared-context.md` so that no unit
invents its own, and it is restated in `06-coverage-and-limitations.md` so a reader can see it.

The audit's own output is the entry nobody thinks of and the one that matters most here.
`security-audit/` is committed in repositories that track their reviews, and this skill adds roughly
1.9 MB across 48 files every time it runs — all of it quoting the code under review. A unit that
reads it rediscovers last run's findings as this run's, and the credential-shaped strings in a
findings report are redacted examples rather than credentials.

`detect_tools.sh` applies the same path exclusion to semgrep, trivy, checkov and — conditionally —
gitleaks and trufflehog, so the scanners do not in general report the previous report either. The two
conditions are worth knowing, because a secret scanner has already reported a hit inside the audit's
own prior output: gitleaks takes the exclusion through a config allowlist that builds older than
8.25.0 ignore, and trufflehog gets `--exclude-paths` only where the build has the flag, which the
script probes for rather than assuming. Where either condition bites, the scan walks the audit
directory exactly as it did before the exclusion existed. Both are documented in that script;
`tools-detected.json` states the exclusion unconditionally, which is the one place the wording is
wider than the behaviour. Separately, the read-scope list in `plan_run.py` also excludes
`security-review/` — the pre-v2.1 name for the same directory, still on disk in any repository that
ran this skill before the rename, and not covered by the scanners' `security-audit` path exclusion.

The supported way to consult an earlier run is `compare_runs.py` and the
`previous_run_dir` that `init_review.py` prints — that is what the delta is for.

**Lockfiles remain in analysis scope.** This is spelled out because it is the obvious way to
introduce a serious regression: a unit concluding "no lockfile exists" because it was told not to
read one. The lockfile is excluded from *reading* — transcribing twelve thousand resolved packages
buys nothing at any tier — and every question A03:2025 asks about it still gets answered:

- Where `osv-scanner` or `trivy` ran, the lockfile is assessed by them, and their output is a lead
  like any other.
- Where neither ran — the first run detected zero of seven tools — it is assessed from the manifest
  plus targeted commands: `git ls-files` for presence, a structural parse for the package count
  (`INV-deps` already does exactly this and is forbidden to estimate), `grep -c` for resolution
  hosts, and a targeted grep per package of interest.
- Either way the chapter answers: lockfile present and committed, versions pinned or floating,
  which registry resolves each name, install and prepare scripts present or absent.

**What an exclusion permits, and what it forbids.** An excluded path is excluded from being *read in
full*, not from being *known about*. Existence, size, path, `git ls-files`, a structural parse and a
targeted `grep -c` all remain available, and they are how the questions above get answered. What is
forbidden is the inference: **a read-scope exclusion never licenses an absence claim about the
excluded path.** `finding-schema.md` already requires `negative_claim_scope` to state the command,
the paths searched and the exclusions behind any "no", "none" or "only N of M". An exclusion that
made a file invisible to the unit would turn that field from a caveat into a false statement.

## Read-only is not repo-only

Nothing here narrows the operating constraints in `SKILL.md` Step 2. What follows is what two of
them have been read to mean, twice, and what they actually mean — both misreadings cost the second
run a weaker answer than it had the evidence for.

**No live testing means no traffic to a deployed environment.** No request to a deployed
application, no authentication attempt against a running service, no exploitation, and no write
anywhere outside the run directory. It does not mean "run nothing".

- **Evaluating a local expression is not live testing.** A language primitive, a parse of a file, a
  one-line expression in the project's own runtime: nothing leaves the machine and nothing is
  mutated. Whether a URL guard blocks the decimal and octal spellings of an IPv4 address, for
  example, is the difference between one missing guard and a bypass of every guarded site. A single
  local evaluation of `new URL(...).hostname` on those spellings settles it, and the finding gets
  sharper. Do it wherever it settles a question, and
  say in the output what was run.
- **Platform metadata queries are read-only and are expected.** `gh workflow list`, `gh run list`,
  `gh pr checks`, `gh api repos/{owner}/{repo}/branches/{branch}/protection`, and the deploy
  platform's read-only configuration API address a *control plane*, not a deployment. Nothing is
  mutated and no application traffic is generated. They are also far more accurate than inferring
  platform state from repository contents.

**Platform state is checked against the platform.** Run 2 asserted "no CI exists" from
`ls .github/workflows` plus a claim in a design document, and querying the platform contradicted
it. Whether a check runs on every pull request, and whether branch protection requires it to pass,
are not visible in the repository, and they are two different facts — **a workflow directory can be absent while checks
still run, and checks can run while nothing requires them to pass.** `INV-config` carries the
instruction and records each command beside its output, so a reader can tell an observation from an
inference.

**Where the query cannot run, the answer is Undetermined.** No `gh` on the PATH, no authentication,
no permission on the endpoint: record the claim as Undetermined and name the command that would
settle it. What is forbidden is the substitution — an inference from the file tree, presented as a
fact about the platform. `asvs-l2-guide.md` already holds that Undetermined is a legitimate result;
this is one of the places where it is the honest one.

## The atlas in the dispatch flow

`references/code-atlas.md` specifies the format and the consumer rules. This is where it sits in a
run.

**Inventory produces it.** Scout-tier units in the Phase 1 wave write the enclosing function of every
location the inventory recorded — quoted whole, with the file's total line count — into
`01-inventory/atlas/`, indexed in `01-inventory/atlas/INDEX.md`.

**Chapter and specialist units consume it.** The index is in their `depends_on_files` alongside
`shared-context.md`, and citing an atlas entry is a first-class alternative to opening the file.

This is the read-side counterpart of the artefact-ownership map above. Ownership stops six units
deriving six accounts of one session cookie; the atlas stops six units *reading* it, which ownership
does not address — a unit that cites V07's account may still need to see the construction for its
own chapter question.

Bypass the atlas and read source directly when:

- **the run is in `diff` mode.** Phases 1 and 2 are skipped and the previous run's inventory is
  reused, so any atlas on disk was built before the changes under review — and the changed files are
  exactly the ones its line numbers are wrong about. Read changed files directly; the atlas is
  usable for unchanged context only, and only with the line-count check.
- **the question is file-level rather than function-level** — imports, module-level side effects,
  what else the file contains, guards applied at registration rather than at the function.
- **the file is small.** An entry for a 40-line module saves nothing and the whole file answers more.
- **any of the six conditions** in `code-atlas.md` under "when a consumer must go back to source"
  applies. Re-reading is always permitted and is recorded, not justified.

A missing, empty or truncated atlas never blocks a unit: it reads source and says so in its output.
The atlas is an optimisation, and a unit that silently accepts an incomplete one is worse than a unit
that re-reads.

## Tooling modes: confirm and enumerate

Every unit runs in one of two modes, per class of issue, decided from `tools-detected.json` rather
than by preference:

- **`confirm`** — a scanner covering that class produced output (`status: ok` or `ok-nonzero-exit`).
  The unit reads the hits, confirms or refutes each one in code, **and** searches for the classes
  that tool does not cover.
- **`enumerate`** — nothing covered that class: the tool is listed in `absent`, or it ran and failed
  (`status: failed`, meaning a non-zero exit with no output). The unit searches the codebase itself.

**Confirm mode is not a lighter standard.** A scanner reports what its rules match, so its silence is
a statement about the rule set and not about the code. A confirm-mode unit therefore still owns
everything in the "does not cover" column of the tooling table in `asvs-l2-guide.md`, still traces
its own chapter's flows, and never records a control Met on the strength of a clean scan. The
fourth evidence rule in that file states the general form; this is what it means for a work unit.

**The mode is recorded.** Each unit states the mode it ran in, per class, and
`06-coverage-and-limitations.md` aggregates it. A clean chapter that had a second opinion and a clean
chapter that had none are different facts about the review, and the reader is entitled to tell them
apart.

**With no tooling installed, every unit is in `enumerate` mode and the review is exactly as thorough
as the first run** — which detected zero of seven tools and produced 25 valid findings. Slower and
more expensive, not thinner. The failure this section guards against runs the other way: a run that
*has* scanners quietly narrowing itself to what the scanners cover. That has never been observed
here, because there has not yet been a run with any.

## What is never delegated

The orchestrator retains, and must not hand out:

- consolidation and deduplication of subagent findings;
- risk banding (P0–P3);
- the delta narrative against the previous run;
- Phase 6 self-verification;
- writing `00-summary.md`;
- populating `resolved-questions.md` from the inventory, between the inventory waves and the threat
  model, and adding to it after every wave thereafter.

The reason is the same in each case: none of it can be done from inside one slice of the review.
Subagents work in parallel on different chapters and independently rediscover the same root cause —
one missing authorisation helper surfaces in the V8 route table, again in V2 as a business-logic
gap, again in V16 as an unlogged denial, and again in the threat model, described four different
ways. `finding-schema.md` requires deduplication by root cause, and a subagent cannot deduplicate
against findings it has never seen. Banding has the same structure: P0 versus P1 is a claim about
one finding *relative to the others in this report*, so it is not assignable locally. Phase 6 needs
the whole finding set and the authority to withdraw entries from it. The summary is a one-page
synthesis, which is the definition of work that does not decompose. Seeding the settled facts is the
same shape seen from the other end: a unit can settle a question, but only the orchestrator has read
every inventory file and can see which questions several units are each about to ask privately.

**The delta narrative has five states, and one of them is a statement about this run rather than
about the code.** `compare_runs.py` classifies each finding Fixed, Persisting, Regressed, New or
**NotReassessed**, and the last is reachable only in a partial run — incremental mode, or
`--mode diff`, where only the files changed since the previous run's SHA are audited and the prior
inventory and threat model are reused. A previous finding that disappears from a partial run is
Fixed only if this run opened **every** file it cited; one unaudited citation makes it
`NotReassessed` instead, carrying its band and its original `first_seen` forward untouched. The
orchestrator writes the scope into `plan.json` — the `not_reassessed` block naming the units it did
not dispatch, and the audited file set — and the delta reads it from there and from
`run-metadata.json`. Getting this wrong is the 2.4.0 failure with a new door on it: that run
reported 25 findings fixed on a clean tree, four of them live and one a P0, and a partial run that
counted unopened files as clean would say the same thing just as confidently. `delta-and-waivers.md`
holds the rule, the all-or-nothing scope test and the mixed-evidence case.

Two consequences the narrative must carry rather than leave to the reader. A partial run's `fixed`
count means *fixed within the audited scope* — a different measurement from a full run's, never to
be added to it or charted beside it, which is why the label sits inside the `counts` object. And
**two incremental runs in a row do not compound into full coverage**: a finding can sit in
`NotReassessed` indefinitely while every run looks green, and because it is absent from this run's
`findings.json` the next comparison cannot see it either. Run a full audit periodically, and say in
`00-summary.md` and `06-coverage-and-limitations.md` which kind of run this was.

Consequently subagents flag **candidate** findings with evidence and never assign a band or a CVSS
vector. Their instructions say so explicitly, so that a consolidated report cannot inherit twenty
locally-plausible severities that were never compared with each other.

Every unit ends with a Candidates section that gives each candidate a local id — `V01-C03`,
`SPEC-supply-chain-C07` — with its one-line claim and its evidence. Unnumbered candidates cannot be
reconciled, and what cannot be reconciled gets lost.

## The candidate reconciliation ledger

**Every candidate finding from every unit gets exactly one of four dispositions, and nothing may
vanish.** Consolidation writes `candidate-ledger.md` in the run directory with one row per
candidate id:

| Disposition | Meaning | Required |
|---|---|---|
| **promoted** | Became a finding in its own right | The `F-nnn` it became |
| **merged** | Same root cause as another candidate | The `F-nnn` it merged into |
| **withdrawn** | Refuted, or not a finding on inspection | The reason, and the `path:line` that refutes it |
| **deferred** | Real question, not establishable from source | The hypothesis id in the coverage report |

The ledger is written before `04-findings.md`, not after, because it is the working document that
produces the finding set rather than a record of one already written. Consolidation is complete
when every candidate id emitted by every unit appears in exactly one row.

This exists because the first run compressed roughly 116 candidates across 26 units into 25
findings in a single undelegated pass with no ledger, and things fell out of it silently. One
candidate — a specific gap at a specific line — was raised independently by the threat model *and*
by V01, and appears nowhere in the delivered output. Not as a finding, not as a withdrawal, not as
a hypothesis. Another, raised by three separate units, went the same way. Both may well have deserved to be dropped; that is not the point. Two units
agreeing on a specific gap at a specific line is the strongest signal this process produces, and it
disappeared without anyone deciding to drop it.

A finding that is withdrawn with a stated reason is a good outcome and belongs in the ledger. A
finding that is never mentioned again is lost work that the report cannot account for, and it costs
the reader nothing to see the difference.

## The disagreement register: quote, never paraphrase

When two units reach incompatible conclusions about the same code, `03-control-review.md` records
the disagreement. Two rules govern it:

1. **Both sides are quoted verbatim, each with its `file:line`.** Not summarised, not paraphrased,
   not characterised. The quote is the evidence that the disagreement exists.
2. **A disagreement is recorded only if the two quotes actually conflict.** Assemble the quotes
   first and read them side by side; if they do not contradict each other, there is no disagreement
   to record, however different the two units sounded.

The first run shipped disagreement #5 as resolved fact: V07 was recorded as claiming the signals
cookie has no internal expiry. V07 says the opposite three times — at `V07:260-261`, `:292` and
`:602` — and V09 cites V07 approvingly on the same point. There was no disagreement. It was
manufactured by paraphrasing two units from memory of having read them, and it reached the customer
as a settled conclusion about their code. Quoting would have made it impossible: the two quotes
would have agreed on the page.

Paraphrase is where a consolidated report acquires claims that no unit ever made. It is cheap to
quote and the quotes are the reusable part of the artifact anyway.

## Correction write-back is bidirectional

When any unit refutes a fact from an upstream unit, the correction is written **into the detail
file that stated it**, with a correction marker, not only into the consolidated view.

`01-inventory.md` declares the per-unit files under `01-inventory/` authoritative on conflict.
So a correction that lands only in the consolidated summary leaves the authoritative copy wrong,
and every later reader — including the next run's delta, and including any unit that reads the
detail file as a dependency — gets the wrong fact from the file the report told them to trust.

In the first run the threat model caught three inventory errors and one propagated.
`INV-sinks.md:189` still claims a fetch has no timeout after the timeout was proven present;
`INV-routes.md:151` still shows a raw admin call after it was proven to delegate to a gated helper.
Zero correction markers exist in any detail file. The `INV-routes` error is the more expensive one:
the orchestrator promoted it into a candidate authorisation gap, and four separate units then spent
budget refuting the same wrong fact, because the file they were told to trust still asserted it.

The mechanics: the refuting unit writes a line beginning `CORRECTION:` naming the upstream file and
line. The orchestrator applies it to that file — leaving the original text struck through or
quoted, never silently rewritten, so the correction is auditable — and adds the settled fact to
`resolved-questions.md`, which every subsequent unit reads before it starts.

## Threat model scope

The Phase 2 threat model produces four things and nothing else:

- the **trust-boundary list**;
- **attacker goals ranked** by expected value to the attacker;
- the **register of assumptions that cannot be verified from source**;
- **corrections to Phase 1 inventory facts** found to be wrong.

It does **not** produce a STRIDE-per-boundary matrix, a deep dive on any single control, or a deep
dive on any single boundary. Those were about 69% of the first run's 78KB threat model, and every
one of them was covered again, later and better, by a chapter unit: the `requireAdmin` deep dive by
V08 two waves afterwards, the trust-boundary deep dives by the chapters that own those boundaries.
Zero of the run's 25 findings cite the threat model as evidence.

The four retained sections are the ones nothing else produces. They are also the reason the threat
model is a declared dependency of every control-review and specialist unit rather than a peer
scheduled alongside them: ranked attacker goals and corrected inventory facts are inputs to the
chapter walk, and are worth nothing if they arrive after it.

STRIDE remains the right analytical frame for arriving at the boundary list and the ranked goals.
It is the *matrix as a deliverable* that is dropped — enumerating six categories against every
boundary generates rows to fill in rather than questions worth answering, and the rows that
matter are re-derived by a chapter unit anyway.

## Shared context

Some things every unit needs regardless of which phase it is in. The planner computes them once,
writes `shared-context.md` into the run directory, and lists it in every unit's `depends_on_files`:

- **catalogue paths** — the cached ASVS 5.0.0 requirement file, and CWE, with the rule that an
  identifier is cited only if it appears there;
- **the evidence rule** — implementation `path:line` or it is a hypothesis; documentation is not
  evidence; scanner output is a lead and scanner silence is not evidence; absent-control claims must
  span the enclosing function; exact counts only;
- **what the operating constraints permit** — local evaluation and read-only platform-metadata
  queries are in scope and are expected where they settle a question; traffic to a deployed
  environment is not, and an unavailable query produces Undetermined rather than an inference;
- **the migration ledger path** and the supersession rule;
- **the corrected-facts file**, `resolved-questions.md`, and the write-back rule above;
- **the environment limits**, `environment-limits.md` — the dependency and build trees this machine
  does not have, each with an id the unit quotes verbatim instead of describing in its own words;
- **the artefact-ownership map**, with the citers ordered behind each owner and any refused
  ordering named;
- **the read-scope exclusions**, with the rule that they bound reading and not analysis;
- **the atlas index path** where one was built, with the commit and dirty flag it was built at, and
  the instruction to read source and say so if it is missing;
- **the tooling mode** for this run — which classes are `confirm` and which are `enumerate`, derived
  from `tools-detected.json` rather than from what the unit would prefer;
- **the excluded-scope note** — which units are not running, so no unit assumes someone else has
  something nobody has.

It is one block for every phase because per-phase assembly is exactly what failed. In the first run
the ASVS catalogue path was hand-injected into the chapter briefs and not into the threat model,
LLM-review, SPEC-supply-chain or SPEC-secrets. `02-threat-model.md:11` states it outright: "No
verified CWE or ASVS catalogue was supplied with this brief." Twenty-five of the run's 65
unverified-ID markers came from that one omission, and the catalogue was sitting cached on disk the
whole time.

`resolved-questions.md` is seeded before wave 1 and is a declared dependency of every unit for the
same reason. In the first run it was improvised partway through, appeared in no unit's dependency
list, and held two entries — one of which was the corrected `requireAdmin` fact that four units had
already spent budget re-deriving. A file that settles cross-unit questions has to exist before the
units that would otherwise ask them.

Existing early turned out not to be enough. In the second run it was seeded **empty**, and it stayed
empty until a human wrote it up after wave 2 — by which point the units that needed the facts had
run. A heading over a blank page reads as "nothing goes here"; a required entry shape reads as an
instruction. So `init_review.py` seeds it with the entry template and a worked example — `plan_run.py`
seeds the same shape when that script did not, and neither overwrites an existing file, so a resumed
run keeps whatever the earlier waves recorded — and **the orchestrator populates it from the
inventory between the inventory waves and the threat model**. That step is in `plan.json` as
`orchestrator_steps`, printed between the two waves it separates, and it is not delegated: one entry
per cross-unit fact the inventory settled — what the shared gate actually checks, which routes are
public by design, the final state of any object the migration ledger shows granted and then revoked,
the environment limits that bound an answer — each with its `path:line` evidence and its scope
limits.

**`environment-limits.md` sits in the same position and arrived for the same reason.**
`init_review.py` detects, before dispatch, which dependency and build trees a manifest in the
repository implies but the disk does not have. In the second run three units independently hit an
absent `node_modules/`, could not read a library's actual contract, and each wrote its own caveat
about it; a fourth was bounded by an absent `dist/`. None of the four descriptions reached the
coverage report, so a reader could not tell a control that is missing from one that could not be
seen. The file gives each condition an id, the shared context names the file, every unit's
`depends_on_files` includes it, and a unit bounded by one quotes the id verbatim rather than
paraphrasing the condition. A limit bounds what could be **read** and never licenses an absence
claim: an uninstalled dependency has an unknown contract, not a missing one.

## Concurrency

The default cap is two concurrent subagents; `--concurrency N` changes it.

The cap exists because of environment limits, not model capability. It is not a statement that two
agents are enough — it is a statement that exceeding whatever the environment tolerates does not
degrade gracefully. The run fails, and a failed run is restarted from the beginning, discarding
work that was already correct. Running slower is strictly better than restarting. Raise the cap only
after confirming the environment sustains it, and lower it again the moment a run dies mid-wave.

Work is dispatched in **waves**. Each wave completes before the next is dispatched, so the number of
outstanding subagents never exceeds the cap even briefly. Waves are produced by taking each
dependency level of the plan and cutting it into chunks of at most `concurrency` units, so a level
of sixteen units at a cap of two becomes eight waves rather than one oversubscribed dispatch.
Dependency levels are computed from the declared dependencies **and** the artefact-ownership
orderings above, which is what keeps a citer out of its owner's wave.

**Waves are packed by expected unit size, not by fixed slots.** A wave costs what its slowest unit
costs, so the wall clock of a dependency level is the sum of the per-wave maxima — not the sum of
the units. Sorting a level by descending weight and cutting it into consecutive chunks minimises
that sum, because each heavy unit is grouped with the next-heaviest units and their cost is
absorbed instead of paid again in a later wave. Filling waves in declaration order does the
opposite: the first run put 78KB, 72KB and 70KB units in one wave and 20KB, 44KB and 45KB units in
another, paying the heavy maximum twice while a light wave sat on unused headroom. Repacking the
same units by weight cuts expected wall clock by 13% at a cap of two and 21% at a cap of three,
with the same number of waves and the same units.

Each unit carries a `weight` field: its expected output size in KB, measured from the first full
run, estimated from the nearest comparable chapter for units that have not run yet. It is a
duration proxy and nothing else. It does not rank units by importance and a heavy unit is not a
better unit — the heaviest unit in the first run produced no surviving finding and has since been
retired. `plan.json` reports the resulting `expected_wall_clock_weight` so a change to the table
can be seen to help or hurt.

At the default cap, a full review of an application with every feature present is sixteen waves —
fifteen before the artefact orderings were modelled. That is the expected shape, not a sign that
something is wrong.

## Context discipline

Every subagent writes its output to its own file under the run directory and returns **only** a
short summary and that file path. The orchestrator reads the files during consolidation, not during
dispatch.

An agent's result is appended to the orchestrator's context verbatim. If twenty-eight subagents each
return their full chapter review, the entire report is pasted into the orchestrator's context before
consolidation has started, and the run dies at Phase 4 — after every expensive unit has already been
paid for. Writing to files instead means the orchestrator pays for each unit's content once, at the
point where it actually needs it, and can read selectively: the V8 table in full, a clean chapter
by its summary alone.

This is also what makes resumption possible, so the two properties are not independent.

## When a unit fails

A unit can fail outright, time out, or return without writing its `output_file`; a file under 40
characters counts as not written, the same threshold `--resume` and `progress.py` use. None of
these stops the run, and none of them removes the unit from it:

1. **Retry once, alone**, after the rest of the wave has returned, with the identical brief,
   shared context and `depends_on_files`. Never widen a wave to fit the retry in: the concurrency
   cap exists because over-wide dispatch kills runs.
2. **If it fails again, record it and continue.** Name the unit, its chapter and the failure in
   `candidate-ledger.md` and `06-coverage-and-limitations.md` as *not completed*, add a note to
   the phase's `progress.py` event, and carry on with the remaining waves. Units that depend on it
   still run: tell each, in its prompt, that the upstream file is missing, so that it reads
   source itself and says so in its output rather than citing a file that does not exist.
3. **The run is now partial.** The report says which unit did not complete. Its chapters establish
   nothing this run, so a previous finding in them is not reassessed, never Fixed. A later
   `--resume` re-dispatches it, because its output file is still missing.

Silently dropping a failed unit is the candidate-ledger failure in another form: a chapter that
was never reviewed reads, in the report, exactly like a chapter that was reviewed and found clean.

## Resumability

Each unit writes its output file the moment it finishes. An interrupted run is resumed by re-running
the planner against the same run directory with `--resume`: units whose output file exists and is
non-empty are marked complete, excluded from the waves, and reported as a skipped count. Nothing is
recomputed and nothing already correct is lost.

This turns splitting a review across several sessions into a supported mode rather than a failure.
Previously the only recovery from an environment limit was to restart the review or to divide it by
hand and reassemble the pieces afterwards; both discard work, and the second also loses the
guarantee that the pieces used the same plan. Resume is also a deliberate strategy: run the
inventory wave, stop, resume the control review later.

One case needs judgement. An empty file counts as *not* complete, so a unit killed before it wrote
anything is re-run. A partially written file counts as complete, because the planner cannot know
what a finished chapter looks like. If a run was interrupted mid-write, delete the file for the unit
that was in flight before resuming.

## Determinism

The plan is computed by `scripts/plan_run.py` rather than improvised by the model, so two runs over
the same repository with the same flags dispatch the same units in the same order. Unit ids are
stable, which means `03-control-review/V08-authorization.md` is the same artifact in every run and
the delta between runs compares like with like — provided both runs looked at the same thing. A
partial run does not, so `plan.json` records what it did look at (`not_reassessed` plus the audited
file set) and the delta reports what fell outside rather than assuming it was clean. Within a
dependency level, units are ordered by
descending weight with declaration order as the tie-break, so wave composition is fixed rather than
incidental.

The planner also validates its own table — duplicate ids, unknown dependencies, colliding output
paths, non-positive weights, artefacts owned or cited by units that do not exist, an artefact with no
`citers` key at all, and dependency cycles all exit non-zero rather than producing a plan that
silently drops a chapter. Artefact orderings are considered in table order, so when two of them would
order the same pair both ways round, the same edge is refused on every run and the plan records which
one.

## Running it

```bash
python3 SKILL_DIR/scripts/plan_run.py <run_dir> --mode full --concurrency 2 \
    --stack python --stack react --has-api --has-jwt --has-frontend
```

The planner creates `03-control-review/` and `01-inventory/` under the run directory, writes
`plan.json` and `shared-context.md`, seeds `resolved-questions.md` and `environment-limits.md` if
`init_review.py` has not already written them, and prints the waves. Then, for each wave in order:
dispatch its units to the agent named in `agents_by_tier` for that unit's tier, wait for every unit
in the wave to return, and move on.

Between two of those waves there is one step of the orchestrator's own. `plan.json` carries it as
`orchestrator_steps` and the CLI prints it under the wave it follows: after the last inventory wave
and before the threat model, populate `resolved-questions.md` from the inventory. Dispatching the
next wave without it is how the second run left that file as seeded until after wave 2.

Each subagent prompt carries, without exception and regardless of phase:

- the unit id, its `brief`, and the absolute path of its `output_file`;
- the contents of `shared-context.md`;
- every path in the unit's `depends_on_files`, which the planner has already resolved to the
  shared-context file, `resolved-questions.md`, `environment-limits.md`, the output files of its
  `depends_on` units, and the output file of any artefact owner it was ordered behind;
- the operating constraints from Step 2 of `SKILL.md`.

A prompt missing the shared context or a dependency path is a defective dispatch, not a shorter
one. The planner emits `depends_on_files` per unit precisely so that assembling a prompt requires
no judgement about what this particular unit needs — judgement is what dropped the catalogue path
from four briefs last time.

The feature flags come from a first pass over the repository — manifests, directory names, obvious
framework markers — which necessarily happens before the detailed Phase 1 inventory that the plan
itself produces. Since 2.8.0 that first pass is mechanical: `scripts/detect_stack.py` writes
`stack-profile.json` with evidence for each flag, and the planner unions it with the flags passed on
the command line — the profile can add a chapter, never remove one. This is fine: the flags only gate chapter applicability, so a wrong flag costs one
unnecessary unit or one missing chapter, and the fix is to re-run the planner with the corrected
flags once the inventory is in. `--resume` makes that re-run nearly free. `--has-oauth-interactive`
is the one flag worth pausing over, because the cheap signal — a token endpoint, an OAuth library
in the manifest — is exactly the signal that fires on a machine-to-machine grant.

If the subagent definitions in the plugin's `agents/` directory (`plugins/security-audit/agents/`) are not installed, the `tier` and `agent` fields are
advisory: the orchestrator runs each unit itself at the session model. The plan, the ordering, the
file layout and the resume behaviour are unchanged — only the cost and the wall-clock time differ.
