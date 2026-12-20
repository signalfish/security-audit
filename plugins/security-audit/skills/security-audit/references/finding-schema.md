# Finding schema and calibration

## Markdown form (`04-findings.md`)

```
### F-NNN  <short imperative title>

- **Category**: A0X:2025 <name>  [+ LLM0X:2026 / MASVS-<X> if applicable]
- **ASVS 5.0**: V<n> <chapter name> [requirement ID only if verified against the fetched catalogue]
- **CWE**: CWE-NNN [or "unverified"]
- **Evidence**: `path/file.ext:120-134` (list every location; at most 25 lines each, and the
  symbol you name must be the one the lines are actually inside — the enclosing function, or the
  module-level binding where the lines sit at module scope)
- **Evidence confidence**: High | Medium | Low — did I read this code correctly, and why
- **Claim confidence**: High | Medium | Low — is the finding true as stated, and why
- **Depends on**: H-NNN, ... — the unverified hypotheses that would change this finding
- **Description**: what is wrong, mechanically
- **Search scope**: for any claim of absence, the exact command, the paths, and the exclusions
- **Exploit path**: the concrete sequence an attacker follows. If you cannot construct one, say so
  — that materially lowers the priority and must be stated, not omitted
- **Preconditions**: authentication? specific role? network position? feature flag?
- **Impact**: what the attacker obtains, specifically — which data, which systems
- **Severity basis**: CVSS v4.0 vector, base score and per-metric reasoning; or, where CVSS does
  not model the finding, the basis (control gap / disclosure accuracy) and the severity argument
- **EPSS**: only where a published CVE exists; otherwise `N/A (no CVE)`
- **Contextual modifiers**: reachability, exposure, data sensitivity, compensating controls
- **Band**: P0–P3, justified on risk alone, plus the band this would become if a stated
  condition were confirmed. P0 additionally requires a constructible exploit path and no unresolved
  dependency — see *P0 has mechanical preconditions*
- **Root cause**: the slug shared with every other finding produced by the same mistake
- **Remediation**: the specific change, referencing the file. If a secure pattern already exists
  elsewhere in this codebase, point at it — "do it the way `auth/guards.py:40` does". Where a
  previous run reached a remediation for this finding, that one is the starting point
- **Supersedes**: F-NNN — the previous run's finding this one continues, where it continues one
- **Remediation change**: why the previous run's remediation was not carried forward. Required as
  soon as the wording materially differs — see *Prior art*
- **Fix effort**: S (<1 day) | M (1–5 days) | L (>5 days) | XL (architectural)
- **Verification**: how the fix should be tested
```

## JSON form (`findings.json`) — canonical

```json
{
  "schema_version": "2.0",
  "generated": "2026-08-19T14:02:00Z",
  "findings": [
    {
      "id": "F-001",
      "fingerprint": "a01|api/routes/user.py|get_user|missing-object-ownership-check",
      "title": "User detail endpoint returns any user's record without ownership check",
      "category": "A01:2025 Broken Access Control",
      "extra_categories": [],
      "asvs": { "chapter": "V8", "chapter_name": "Authorization",
                "requirement_id": null, "id_verified": false },
      "cwe": "CWE-639",
      "cwe_verified": true,
      "evidence_confidence": "High",
      "evidence_confidence_reason": "Route handler read and traced; no authorization call on any path",
      "claim_confidence": "Medium",
      "claim_confidence_reason": "The handler is unambiguous, but the claim assumes no gateway policy filters by object id, and H-002 is unresolved on that.",
      "depends_on_hypotheses": ["H-002"],
      "description": "...",
      "negative_claim_scope": null,
      "exploit_path": "...",
      "exploit_path_constructible": true,
      "preconditions": "Any authenticated user",
      "impact": "...",
      "scoring_basis": "cvss",
      "cvss_v4": { "vector": "CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N",
                   "base_score": 8.7, "reasoning": "..." },
      "severity_rationale": null,
      "epss": null,
      "context": { "reachability": "authenticated", "exposure": "internet",
                   "data_sensitivity": "high", "compensating_controls": "none identified" },
      "band": "P1",
      "band_justification": "...",
      "band_if_confirmed": { "band": "P0", "condition": "the gateway applies no object filter",
                             "resolves_via": "H-002" },
      "root_cause_id": "missing-authorisation-layer",
      "remediation": "...",
      "supersedes": "F-004",
      "remediation_change_reason": null,
      "fix_effort": "S",
      "verification": "...",
      "evidence": [
        { "path": "api/routes/user.py", "start_line": 120, "end_line": 134,
          "symbol": "get_user", "note": "no authorization check" }
      ]
    }
  ],
  "sound_controls": [
    { "area": "V7 Session Management",
      "note": "Session rotation on privilege change implemented at auth/session.py:88" }
  ],
  "unverified_hypotheses": [
    { "id": "H-002", "hypothesis": "...", "why_unverifiable": "...", "how_to_resolve": "..." }
  ],
  "withdrawn": [
    { "id": "F-019",
      "claim": "Only 4 of 9 writers validate the body before persisting it",
      "rebuttal": "The other five validate inside writeChecked(), which they all call.",
      "raised_by": "repository owner, during review of 04-findings.md",
      "original_evidence": [
        { "path": "api/writers/post.py", "start_line": 44, "end_line": 51,
          "symbol": "save_post", "note": "no validation call at this level" }
      ],
      "rebuttal_evidence": [
        { "path": "api/writers/base.py", "start_line": 12, "end_line": 20,
          "symbol": "write_checked", "note": "validates; called by all nine writers" }
      ] }
  ],
  "structural_work": [
    { "theme": "One authorisation layer for object reads",
      "finding_ids": ["F-001", "F-002", "F-011"],
      "change": "Route every object read through a single ownership predicate.",
      "effort": "L" }
  ]
}
```

The example is abridged to one finding; `structural_work` and `withdrawn` reference ids a real run
would also carry, and the validator rejects `finding_ids` that name no finding in the run.

## Evidence is checked against the repository

`findings_to_outputs.py` opens every file an evidence entry names and reads the lines it cites.
This exists because the first real run of this skill shipped **eight** evidence entries naming
symbols that do not appear anywhere in the file cited — `rateLimit` where the function is
`checkRateLimit`, `getTagPage` where no such function exists. The fingerprint is
`category|path|symbol|slug` and the SARIF `ruleId` **is** the fingerprint, so an invented symbol
makes both non-reproducible: `compare_runs.py` reports the finding fixed-and-new on every
subsequent run, and GitHub closes and reopens the alert each time. Nothing about that is visible
from reading findings.json, and all of it is mechanically checkable.

**Errors** — the run does not produce outputs until these are fixed:

| Rule | Why |
|---|---|
| `path` must exist under the repository root, relative, no `..` | A path not in the tree can never be re-resolved on a later run |
| `start_line` and `end_line` must be within the file | A citation past the end of the file was never read |
| Where `symbol` is not `"module"`, the literal string must occur in the file | The fingerprint is built from it |
| A span may not exceed **25 lines** | See below |

**Warnings** — reported, not blocking:

- `symbol: "module"` on a code file (`.ts .tsx .js .mjs .py .go .rb .java`). Name something instead:
  the enclosing function, method or class where there is one, and where the cited lines genuinely
  sit at module scope — a CSP array, an exported config object, a constant — the module-level
  binding they belong to (`CSP_DIRECTIVES`, `config`). A named binding is checked against the file
  exactly as a function name is, so it costs nothing in verifiability, and it gives the fingerprint
  something that survives line-number churn, which `"module"` does not. `"module"` stays correct
  where the file names nothing at all — `.sql`, `Dockerfile`, `.gitignore`, plain config — and those
  never warn.

  The validator does not try to tell the two cases apart. "First non-blank cited line at column zero
  implies module scope" is the obvious heuristic and it is wrong in the expensive direction: a grep
  hit lands on an import, on an `export function handler(` declaration or on a closing brace, all of
  which sit at column zero, so the heuristic would wave through precisely the citations this warning
  exists to catch while still nagging a module-scope object nested inside a namespace. The warning
  therefore fires on every `"module"` in a code file and the message carries the distinction.
- The symbol occurs in the file but neither inside the cited lines nor in the 200 lines above them.
  A declaration precedes the body it encloses, so citing a line inside a function is normal; a
  symbol that appears only *below* the citation means the cited lines are inside something else.
  This is what catches a citation that has drifted several hundred lines from the code it describes.

`--no-repo-check` disables the checks that read the repository. The span limit, the `"module"`
warning and every schema rule still apply, because none of them needs the tree.

**Why 25 lines.** The first run cited `admin.functions.ts:203-379` — 177 lines spanning six
unrelated functions. A span that wide is a chapter reference: it hides how many unrelated
constructs sit inside it and makes the reader locate the defect themselves, which is the work the
finding was supposed to have done. If a claim genuinely rests on four places, that is four evidence
entries, each pointing at the lines that prove it.

## Scoring basis

`scoring_basis` is required and takes one of three values.

| Value | Use when | `cvss_v4` | `severity_rationale` |
|---|---|---|---|
| `cvss` | The finding is a vulnerability CVSS describes | required, `base_score` > 0.0 | not used |
| `control-gap` | The finding is a missing preventive or detective control | must be `null` | required |
| `disclosure-accuracy` | The finding is a published statement that is untrue or incomplete | must be `null` | required |

The first run banded two findings — no security event logging, and a privacy notice omitting two
active data processors — at CVSS `base_score: 0.0`, because CVSS models neither. A zero base score
does not mean the finding is harmless; it means the model does not describe it. Two things then
went wrong downstream. The CSV wrote an empty cell, because `0.0` is falsy in Python and the code
tested truthiness. The SARIF published `security-severity: 0.0`, which put a **P1** into GitHub
code scanning below every informational alert. Both are now impossible: `0.0` and "unscored" are
distinguishable in the CSV, and where `scoring_basis` is not `cvss` the SARIF severity is derived
from the band — P0 9.0, P1 7.0, P2 4.5, P3 2.0.

## Confidence is two questions, not one

`confidence` is replaced by two fields, each with its own reason.

- **`evidence_confidence`** — did I read this code correctly? Answered by tracing, and the reason
  cites what was read.
- **`claim_confidence`** — is the finding true as stated? Answered by arguing that no other code
  path, configuration, deployment state or quantifier makes it false.

The first run reported 22 High, 3 Medium and 0 Low — and two of those findings were subsequently
withdrawn as simply wrong. That is not a calibration failure; the ratings were accurate answers to
the wrong question. Every `confidence_reason` in that run was a statement about whether the code
had been read correctly ("route handler read and traced; grant, policy and column writer all read
directly"), and every one of them was true. A correctly read file supports a false conclusion the
moment the conclusion generalises beyond what was read.

`claim_confidence_reason` must argue the claim. If it can be written without mentioning anything
outside the cited lines, it is an evidence reason wearing the wrong label.

## Hypotheses are joined to the findings they threaten

Every entry in `unverified_hypotheses` carries an `id` matching `H-NNN`, and every finding carries
`depends_on_hypotheses` — possibly empty — listing the ids that would change it.

The first run recorded 11 unverified hypotheses with no ids and no back-links. Several would have
gutted the finding they silently attached to, including the run's only P0, which depended on
"the deployed policies match what the setup script declares". Unlinked, that reads as a general
caveat about the review. Linked, it says the P0 is conditional.

- A non-empty `depends_on_hypotheses` **forbids** `claim_confidence: High`. High means nothing
  outstanding could falsify the claim; a declared dependency is exactly such a thing.
- `exploit_path_constructible: true` with a non-empty `depends_on_hypotheses` is an error unless
  `claim_confidence` is Medium or lower. Asserting a constructible exploit while an unresolved
  assumption could remove it is the shape both withdrawn findings had.
- `band: "P0"` with a non-empty `depends_on_hypotheses` is an error at any confidence — a conditional
  P0 is banded at what today's evidence supports, with the P0 in `band_if_confirmed`. See
  *P0 has mechanical preconditions* below.
- A hypothesis no finding references is warned about: either something depends on it, or it is noise.

## Absence claims carry their scope

Any finding whose title or description matches `no`, `none`, `nothing`, `never`, `only N of M`,
`not X anywhere` or `absent` requires `negative_claim_scope`:

```json
"negative_claim_scope": {
  "command": "rg -n --type ts 'validateBody\\(' src/",
  "paths_searched": ["src/", "supabase/functions/"],
  "exclusions": "test files, generated types"
}
```

Both findings withdrawn from the first run were absence claims — "only 4 of 9 writers validate"
and "no human step exists" — asserted over a scope that was never written down. An absence claim
is a universal quantifier, and a universal quantifier with an unstated domain cannot be checked by
the reader or defended by the author. Write `"exclusions": "none"` explicitly if nothing was
excluded; an omitted field is indistinguishable from an unconsidered one.

## Withdrawals are recorded, not narrated

`withdrawn` is a required top-level list (empty is a valid answer). Each entry records the original
`id`, the `claim` as it was stated, the `original_evidence` it rested on, the `rebuttal_evidence`
at `path:line` that refutes it, the `rebuttal` in prose, and `raised_by`.

In the first run a retraction existed only as a paragraph in `06-coverage-and-limitations.md`,
while `findings.json` still carried a live finding asserting the withdrawn claim as established
fact. findings.json is what the CSV, the SARIF, the Linear payloads and every other consumer read;
a retraction that is not in it has not happened. The validator therefore rejects any surviving
finding whose prose references a withdrawn id — restate the finding on its own evidence, or
withdraw it too.

`rebuttal_evidence` is validated to the same standard as finding evidence: it is the claim that
now stands, and prose alone reproduces the original error in the opposite direction.
`original_evidence` is checked only for shape, because a finding is often withdrawn precisely
because its evidence was wrong, and a withdrawal must stay recordable.

## Prior art — a previous run's remediation is inherited, not replaced

`findings_to_outputs.py` reads the previous run's `findings.json` — the most recent earlier sibling
of this run directory that has one, derived exactly as `compare_runs.py` derives it — and joins
this run's findings to it. Where a finding continues an earlier one and its `remediation` has
materially changed, `remediation_change_reason` is **required**, and its absence is an **error**.

On 2026-08-20 this skill re-derived the previous run's P0 and proposed a weaker instrument that
silently does nothing, while the working remediation sat in the tracker throughout. Where a fix
needs a column-level grant because RLS cannot express a field-level rule, swapping in a row policy
reads as plausible and changes nothing. The same run also lost the sharpest element of the impact
the earlier run had established.

The delta matched the fingerprint and said *Persisting*. That was correct and no help: **it
compares fingerprints, it does not compare understanding.** `sound_controls` and `withdrawn` record
what a run concluded, and nothing at all recorded what a run knew. `supersedes`,
`remediation_change_reason` and `prior-art.md` are that mechanism.

### How findings are joined to the previous run

| Join | Key | Strength |
|---|---|---|
| `supersedes` | the previous finding id this one continues, stated by the author | strongest — an explicit claim of lineage |
| Fingerprint | exact `category\|path\|symbol\|slug` match | strong — the same finding by the delta's own definition |
| Secondary key | `category\|path`, the fingerprint's first two fields | weak — **warns**, never errors |

The secondary key is used only where it is unique on both sides, and never against a previous
finding already claimed by a stronger join. Two findings in one file under one category are
ordinary, and pairing them arbitrarily would attribute a remediation to a finding that never had
one. Because the two may not be the same finding at all, a changed remediation on that join asks a
question rather than making a claim, and a warning is the honest shape for a question.

Where a finding is joined on its fingerprint but declares no `supersedes`, the validator says so
once for the run and lists the ids. This is worth doing rather than leaving to the fingerprint:
lineage stated in the data survives a fingerprint-convention change, and lineage re-derived from
the fingerprint on every run does not — which is exactly how, between skill versions 1.2.0 and
2.2.0, every finding from the earlier run looked fixed, its P0 included.

A previous run that is missing, unreadable or empty degrades **silently**. The check adds rigour
where there is a previous run and blocks nothing where there is not.

### What "materially changed" means

Not string equality. A moved comma or a renamed file would then demand a written justification, the
rule would be read as noise, and it would be routed around inside one run. The comparison is over
**content words** — lowercased, crudely stemmed, function words dropped, negations deliberately
kept — scored with the Dice coefficient `2|A∩B| / (|A|+|B|)` over the two token sets. Below
**0.60** the remediation counts as materially changed.

The threshold is placed from measurement. Against the 2026-08-19 remediation above, rewording,
shortening and elaborating the *same* instrument score 0.74–1.00, because a reword keeps the nouns
that name the instrument and its objects and changes the words around them. Swapping the instrument
— an RLS policy, an application-side select list, moving the column to another table — scores
0.00–0.19. The two populations are far apart and 0.60 sits in the gap.

One case sits between them and is treated as a change deliberately: a rewrite that replaces every
noun and verb with a synonym scores 0.33. A reader cannot distinguish that from a substitution by
reading it either, and the answers are one sentence of `remediation_change_reason`, or keeping the
previous wording — which is the better answer when the fix is the same.

Dice rather than `|A∩B| / min(|A|,|B|)` because it is symmetric and falls when either side loses
the other's words. The overlap coefficient scores a short subset as identical, which is precisely
the shape of a fix quietly narrowed to less than the one before it.

### `prior-art.md`

`compare_runs.py` writes `prior-art.md` beside `delta.md`: the previous run's **full record** —
description, impact, exploit path, remediation, verification and evidence, verbatim — for every
finding this run re-derived (`Persisting`, `Regressed`) and every one it does not account for
(`unmatched_previous`). `delta.json` carries the same lineage as `prior_art`, keyed by this run's
finding ids and holding the previous id and its remediation, for anything reading the delta rather
than the prose.

Read it **before** finalising this run's findings, not after. Nothing in it is summarised, because
a summary of the previous run is what `delta.md` already is — and a summary is what the 2026-08-20
run had in front of it when it substituted its own remediation for the one that worked.

## Root causes and structural work

`root_cause_id` is a free-form lowercase slug shared by every finding produced by the same
mistake. In the first run four findings were one root cause with four fixes, and the only place
that said so was a paragraph in the action plan — invisible to anyone sorting the CSV or triaging
the GitHub alerts.

`structural_work` names the architectural change rather than the patches:
`{theme, finding_ids[], change, effort}`, where `effort` is `M`, `L` or `XL`. Structural work is
never `S`; if the change takes under a day it is a finding's remediation. Where a `root_cause_id`
groups three or more findings and no `structural_work` entry names any of them, the validator
warns: three findings from one cause is one change and several fixes, and left as separate tickets
the shared cause is never fixed.

## Conditional bands

`band_if_confirmed` is optional: `{band, condition, resolves_via}`. It records the band the finding
would take if a stated condition held, and the check or hypothesis id that would settle it. It
exists so that a finding can be banded honestly at what today's evidence supports without losing
the argument for the higher band — which is otherwise what pushes an author to band on the
unconfirmed reading and defend it afterwards.

### P0 has mechanical preconditions

`P0` is the only band the validator gates on other fields. Both of these are **errors**:

| Rule | Why | The honest alternative |
|---|---|---|
| `band: "P0"` requires `exploit_path_constructible: true` | P0 asserts the finding is exploitable *now*; where no path could be constructed the band claims more than the finding establishes | Construct the path, write it in `exploit_path` and set the flag — or band it P2/P3 |
| `band: "P0"` requires an empty `depends_on_hypotheses` | A P0 resting on an unchecked assumption is conditional, and nothing in the band says so | Band at what today's evidence supports, usually P1, and record `band_if_confirmed` with `band: "P0"`, the condition, and `resolves_via` naming the hypothesis id |

The second was a warning until the second run. It is an error now because the schema already has the
field that says the thing correctly: a P0 that rests on an unresolved assumption *is* a P1 with a
`band_if_confirmed` of P0, so there is no case where the warning was the right outcome.

`context.reachability` other than `unauthenticated` on a P0 stays a **warning**, and the asymmetry is
deliberate. The two rules above are self-contradictions inside the finding — a field the author
filled in denies the band, and editing one of the two settles it. Reachability is an argued claim
about the world: a `privileged` path whose privilege is self-service, or a chain whose first hop is
unauthenticated, is honestly P0 with reachability recorded as it stands. Promoting it to an error
would mostly be cleared by relabelling reachability — a field that feeds the scoring factors in
`risk-scoring.md` — rather than by demoting the band, which moves the falsehood into a place where it
is harder to see and does more damage than the band it was protecting.

### Field constraints

- `id` — `F-` plus three digits, unique within the run, and not also present in `withdrawn`.
- `fingerprint` — see `delta-and-waivers.md`. Lowercase, pipe-separated, **no line numbers**.
- `category` — must be one of the exact Top 10:2025 labels in `standards.md`.
- `asvs.requirement_id` — `null` unless verified against the fetched catalogue.
- `evidence_confidence`, `claim_confidence` — `High` | `Medium` | `Low`, each with its own reason.
- `depends_on_hypotheses` — list of `H-NNN` ids, empty if none. Every id must exist.
- `scoring_basis` — `cvss` | `control-gap` | `disclosure-accuracy`.
- `severity_rationale` — required when `scoring_basis` is not `cvss`; `null` when it is.
- `negative_claim_scope` — `{command, paths_searched, exclusions}`, required on absence claims.
- `context.reachability` — `unauthenticated` | `authenticated` | `privileged` | `unreachable`.
- `context.exposure` — `internet` | `internal` | `local`.
- `band` — `P0` | `P1` | `P2` | `P3`. `P0` additionally requires `exploit_path_constructible: true`
  and an empty `depends_on_hypotheses`; no other band has preconditions.
- `band_if_confirmed` — `{band, condition, resolves_via}` or absent; `band` must differ.
- `root_cause_id` — lowercase hyphenated slug, or `null`.
- `supersedes` — the previous run's `F-NNN` that this finding continues, or absent. Where the
  previous run is reachable it must name a finding that exists in it: a lineage pointing at nothing
  reads as a checked continuation and is not one.
- `remediation_change_reason` — required when this run's `remediation` differs materially from the
  one the previous run reached for the same finding. See *Prior art*.
- `fix_effort` — `S` | `M` | `L` | `XL`.
- `evidence` — at least one entry. `symbol` is the enclosing function, method or class — or, where
  the cited lines are at module scope, the module-level binding they belong to — and matters because
  it anchors the fingerprint across line-number churn. `"module"` only where the file names nothing.

## Calibration rules

**Do not inflate.** A missing security header on an internal admin tool is Low, whatever CVSS
returns. The scoring exists to rank findings against each other, not to justify urgency.

**Do not pad the count.** Twelve real findings are worth more than forty with thirty speculative
ones. A padded report trains the reader to skim, which costs you the P0.

**Deduplicate aggressively.** If one root cause produces twenty instances, that is **one** finding
with twenty evidence entries, and the remediation addresses the root cause. Twenty findings for one
mistake distorts every count in the report and buries the structural problem under repetition.

**One finding, one remediation.** If the remediation joins two independent changes with "and", or
a reader could waive one half and reject the other, split it. A bundled finding takes one band, one
effort estimate and one waiver decision for problems that deserve three of each — and the first run
proved the failure mode by bundling four defects into a single P2 and then nominating one of the
four as a waiver candidate, which is impossible while they share an id.

**Where a previous run's finding persists, inherit its remediation. If you disagree with it, say
why, with evidence.** A previous run is prior art produced by the same process at the same rigour,
not a rough draft to be improved on by default, and the remediation it reached may encode a
constraint this run has not rediscovered — that RLS cannot express a field-level rule, for
instance. Read `prior-art.md` before writing this run's remediations. Where you do change one,
`remediation_change_reason` says what is wrong with the earlier answer, and the validator makes its
absence an error rather than a warning: silently substituting a weaker fix is what happened on
2026-08-20 to a P0, and nothing in the process noticed.

**Bands state risk, never cost.** "P1 rather than P2 on effort-adjusted risk" and "P1 on leverage
rather than direct risk" are both category errors: a band that has absorbed effort cannot be
compared with a band that has not, and the reader has no way to tell which they are looking at.
Cost enters exactly twice — in `fix_effort`, and in the ordering of the quick-wins list. The
validator warns on `effort`, `leverage`, `cheap` and `trivial` in `band_justification`.

**P2 is not the default.** When more than 40% of findings land in P2 the band has stopped
discriminating and become the place where anything not obviously urgent goes. Split them on
`exploit_path_constructible`: with a constructible path they belong at P1, without one at P3.

**Uncertainty is stated, not resolved.** If you cannot tell whether something is exploitable, mark
claim confidence Low and say precisely what you would need to check — as a hypothesis with an id,
referenced from the finding. Never resolve doubt by asserting.

**No exploit path is itself a result.** A weakness with no constructible exploit path is real and
worth recording, but it is P2 or P3, and `exploit_path_constructible` must be `false`.

**Record what is sound.** `sound_controls` is a required output. Controls you verified as correctly
implemented tell the reader what was actually examined and distinguish "reviewed and fine" from
"not looked at". Silence is ambiguous; this removes the ambiguity.

**Tool output is input.** Nothing from `npm audit`, semgrep, gitleaks or any other scanner becomes a
finding until you have read the code and confirmed it. Where a finding originated from tooling, say
so and say what you confirmed.
