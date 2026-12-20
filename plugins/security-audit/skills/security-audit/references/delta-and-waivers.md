# Delta comparison and waivers

## Fingerprints

Every finding carries a `fingerprint` that must remain stable across runs so the same weakness is
recognised as the same weakness. Format, lowercase, pipe-separated:

```
<category-code>|<normalised-path>|<symbol>|<weakness-slug>
```

- `category-code` — `a01` … `a10`, or `llm01` … `llm10`, or `masvs-storage` etc.
- `normalised-path` — repo-relative POSIX path of the primary evidence location.
- `symbol` — the enclosing function, method or class. Use `module` if the finding is file-level.
- `weakness-slug` — a short stable kebab-case description of the mechanism, e.g.
  `missing-object-ownership-check`, `raw-sql-string-concat`, `unpinned-ci-action`,
  `secret-in-repo`, `broad-except-around-authz`.

**No line numbers.** Line numbers shift on every unrelated edit; a fingerprint containing them
produces a wave of spurious Fixed/New pairs after any formatting change.

The slug matters more than it looks. Two reviewers describing the same weakness must land on the
same slug, so prefer the mechanism (`raw-sql-string-concat`) over the consequence
(`sql-injection-in-search`). Where a prior run exists, reuse its slug for the same weakness rather
than inventing a better one.

## Classification

`compare_runs.py` classifies each finding against the previous run's `findings.json`:

- **Fixed** — present previously, absent now, **and this run audited every file it cited**.
- **Persisting** — present in both. Carries forward the original `first_seen` date, which makes age
  visible; a P0 persisting across four runs is itself a finding about the process.
- **Regressed** — present, then absent, then present again. Worth surfacing separately because it
  usually means a fix was reverted or a pattern was reintroduced by copy-paste.
- **New** — absent previously, present now.
- **NotReassessed** — present previously, absent now, and at least one file it cited was outside
  the files this run audited. Only reachable in a partial run. It carries forward the previous
  run's band and its original `first_seen` unchanged, because nothing this run learned bears on it.

Four of the five assert something about the current code. **`NotReassessed` is the one that asserts
nothing**, and that is its entire purpose: a partial run has to be able to say "I did not look"
without that being mistaken for "there is nothing there". See *Rule 3* below.

## The known failure mode

Fingerprint matching is imperfect across refactors. Rename a function and the same weakness looks
like one Fixed plus one New. Move a file and the same thing happens.

The script mitigates this rather than solving it: where a Fixed and a New finding share category and
weakness-slug but differ in path or symbol, it emits a **`likely_rename` pair** for human
confirmation. It does not resolve these itself, because silently merging them would let a genuinely
fixed finding and a genuinely new one cancel out.

When you see `likely_rename` pairs in `delta.json`, read the code and state your conclusion in
`05-action-plan.md`. Do not pass them through unexamined.

A second consequence: **do not trust a "Fixed" count as evidence of progress** without checking. A
large refactor between runs inflates both Fixed and New. Say so in the delta narrative when the
diff between runs is large.

## What a fixed count has to earn

The failure mode above is not hypothetical and the warning above was not enough. On 2026-08-20 the
delta returned `{new: 66, persisting: 0, regressed: 0, fixed: 25}` for a repository in which nothing
had been fixed: the working tree was clean and the only commits since the previous run were that
run's own artefacts. The skill version had gone 1.2.0 → 2.2.0 and the category-code and
weakness-slug conventions moved with it, so **not one** fingerprint from the earlier run matched and
every one of its findings — including its P0 — looked resolved. Four live findings were one
paragraph away from being published as remediated. The reviewer caught it by disbelieving the
number, which is not a control.

The lesson is about where a caveat lives. This file already said fingerprint matching is imperfect.
That warning sat in a reference document while the top-line JSON counts, which are what a reader
actually sees, carried no qualification at all. **A caveat somewhere else does not neutralise an
unqualified number.** So `compare_runs.py` now enforces three rules on itself, and every emission of
the count carries its qualification inline — in `delta.json` (inside the `counts` object, beside the
number, so it cannot be copied away from it), in `delta.md` under its own heading rather than in a
footnote, and on stdout.

### Rule 1 — no fixed count across skill versions

Both runs stamp `skill_version` in `run-metadata.json`. When the two differ, **no fixed count is
emitted at all**: `counts.fixed` is `null`, `counts.fixed_suppressed_reason` says why, and the
top-level `fixed` list is `null` rather than empty — an empty list would assert that nothing
disappeared, which is a different and false claim.

The findings that disappeared are still listed, in `unmatched_previous` and under an **Unmatched**
heading in `delta.md`, each with its fingerprint. They have to be: reconciling them by hand is the
only route to the answer, and hiding them would trade a false "fixed" for a silent loss.

A missing or `unknown` `skill_version` on either side suppresses the count the same way. An unknown
version is not evidence that the conventions matched; it is the absence of evidence that they did.

The count is withheld rather than qualified because a wrong number with a caveat attached is still
read as a number. There is nothing to say about 25 disappearances under a changed convention except
that the comparison was not made.

### Rule 2 — a fixed count with no supporting commits is challenged

Within a single skill version, a non-zero fixed count is corroborated against the repository. The
script takes the git SHA each run recorded and asks `git log <old_sha>..<new_sha> --name-only`
whether any commit touched a file that could hold a control. This skill's own output directory
(`security-audit/`, and `security-review/` under its pre-2.1 name) and prose files are excluded;
everything else counts as source, deliberately — a CI workflow, a Dockerfile, a lockfile and an IaC
policy can each fix a finding, and a false warning costs a reader one check while a missed one
publishes a live finding as remediated.

If nothing source-bearing changed, `delta.md`, `delta.json` and stdout all carry a loud warning:
findings do not fix themselves, so a non-zero fixed count over a range that changed no code is
almost certainly fingerprint churn. The check reports the recorded `dirty` flag alongside, because
an uncommitted edit is the one remaining explanation and the reader needs to rule it in or out.

The check degrades explicitly, never silently. Where git is unavailable, the directory is not a
checkout, a SHA is missing from either run's metadata, or a commit no longer resolves (a shallow
clone or a rebase does that), `fixed_corroboration.status` is `unavailable` and the output says the
check **could not be performed** — which is not the same as passing it, and must never be reported
as though it were.

### Rule 3 — a partial run cannot report a fix outside the files it audited

Incremental mode audits only the files changed since the previous run's git SHA and reuses the
prior inventory and threat model. It is worth having, and it introduces the 2.4.0 failure again
through a different door: **a finding that disappears from a run that never opened its file has not
been fixed, it has not been assessed.** Under Rules 1 and 2 alone the delta would count it Fixed,
having compared fingerprints as usual and noticed nothing, exactly as it counted 25 live findings
fixed on a clean tree a week earlier.

So the scope of the run is read before anything is classified. `compare_runs.py` takes it from
`plan.json` (the `not_reassessed` block naming the units that were not dispatched, and the audited
file set) and from `run-metadata.json` (`mode`, and the changed-file list `init_review.py` also
writes to `changed-files.txt`). A previous finding whose citations fall outside the audited set is
**`NotReassessed`**: out of the comparison entirely, not counted and then footnoted.

**The scope rule is all-or-nothing: every path the finding cited must have been audited.** The
paths are the finding's `evidence` entries plus the normalised path inside its fingerprint.

- **All cited paths audited** → eligible for Fixed, subject to Rules 1 and 2 as before.
- **Any cited path not audited** → `NotReassessed`.
- **No cited path at all** → `NotReassessed`. "Every cited path was audited" is vacuously true of
  an empty set, and vacuous truth is precisely how an unchecked finding would enter the count.

`likely_rename` pairing stays on the in-scope disappearances only. A `NotReassessed` finding makes
no claim of a fix, so there is no fix for a rename to cancel out — and it already demands the manual
check that a rename pair would have asked for.

**Why mixed evidence stays `NotReassessed`.** A finding routinely cites two locations that only
mean something together — the sink and the guard that should protect it, the caller and the callee,
the policy and the column it fails to cover. A run that opened one of the two has read half a
sentence: the weakness may have moved into the file it did not open, or the guard it cannot see may
be the thing it would have had to read to know. **Partial coverage of a finding's evidence cannot
establish the finding's absence.** The tie-break is the asymmetry this whole file is built around —
a finding wrongly held back as `NotReassessed` costs a reader one look at the code, and a finding
wrongly released as Fixed publishes a live weakness as remediated and nobody looks again. Where two
errors cost that differently, the rule goes to the cheap one.

**A partial run's `fixed` count is not comparable with a full run's.** It means *fixed within the
audited scope* — a different measurement wearing the same name, and two runs' worth of it laid side
by side is a trend line that lies. So the label travels inside the number, the same discipline Rule
1 applies to the cross-version suppression: `counts.fixed_scope` sits in the `counts` object beside
`counts.fixed` where it cannot be copied away from it, the `delta.md` column is headed **Fixed
(audited scope only)**, and stdout says so too. Never add, chart or trend a partial run's `fixed`
against a full run's.

**`delta.md` opens with the scope**, before the counts table rather than after it: which files were
audited, how many findings were not reassessed, and the plain statement that an incremental run can
miss a finding in unchanged code that only became reachable because other code changed — a new
route, a lifted guard or a widened grant elsewhere can make a file nobody has edited for a year
newly exploitable. A reader who takes only the table has then already been told what the table is a
table of.

**`prior-art.md` carries the `NotReassessed` records in full**, in their own section. They are
precisely the ones a reader must not assume are gone.

A partial run whose audited file set cannot be read anywhere is still partial. Everything then lands
in `NotReassessed`, loudly. Knowing that a run was partial and not knowing what it covered is not
grounds for concluding anything about what it did not cover — and an unreadable scope record is a
defect to fix, not a reason to fall back to the reading that publishes unchecked findings as fixed.

A run that says nothing about scope is a full run and is classified exactly as it was before this
rule existed, so nothing changes for a full audit. `--mode diff` counts as partial: it predates
incremental mode and has always meant "audit the diff", which is a partial audit whether or not
anyone called it one.

### Two incremental runs in a row do not compound into full coverage

This is the operator-facing consequence and it is easy to get wrong, because nothing looks wrong. A
finding can sit in `NotReassessed` indefinitely while every run reports green: run 2 skips the file
because run 1 changed nothing in it, run 3 skips it for the same reason, and the P0 underneath is
never contradicted by anything. Two partial runs cover the union of two diffs, which is not the
repository, and no number in either output goes up to say so.

It is worse than a gap in coverage, because the lineage breaks as well. A `NotReassessed` finding is
not in the run's own `findings.json` — it was not re-derived — so the *next* comparison, which reads
that file as its baseline, cannot see it at all. One incremental run parks it; the one after that
loses it from the chain entirely. `prior-art.md` and `delta.json`'s `not_reassessed` list are what
keep it visible, and they are only read if somebody reads them.

**Run a full audit periodically** — monthly, or before any release that leans on the delta, or after
any run whose `not_reassessed` count is a material share of the previous run's findings. Until then,
reconcile `not_reassessed` against the last **full** run rather than against the run before this
one, and never plan work on the assumption that a finding absent from an incremental run is closed.

### What this does not do

None of the three rules decides whether a finding was fixed. All three narrow the claim the delta is
allowed to make on its own: **absence from a static review is not evidence of remediation**, and
absence from a review that never opened the file is not even absence. Confirming a fix still means
opening the code at the location the previous run cited. Report a finding as fixed only after doing
that, and say in `05-action-plan.md` that you did.

## Waivers

`security-audit/waivers.yml` is committed to the repo and persists across runs. Findings matched by
an unexpired waiver are suppressed from the bands and listed in a separate Waived section.

```yaml
version: 1
waivers:
  - id: W-001
    fingerprint: "a02|infra/nginx.conf|module|missing-hsts-preload"
    reason: >
      Domain is not yet eligible for preload; HSTS is set with a 1-year max-age.
      Preload submission is tracked in PLAT-412.
    accepted_by: security-lead@example.com
    accepted_on: 2026-08-19
    expires_on: 2027-02-19
    band_at_acceptance: P3
```

`expires_on` is **mandatory**. The script rejects a waiver without one, and treats an expired waiver
as absent — the finding reappears at full priority and is flagged as `waiver_expired`.

This is deliberate friction. A waiver with no expiry is not an accepted risk, it is a forgotten one,
and the whole value of a recurring review is destroyed by an accumulating pile of permanent
suppressions. Forcing a re-decision on a stated date is the point. Six to twelve months is a
reasonable default; anything longer should be justified in `reason`.

Waivers suppress a finding from the priority bands. They do **not** delete it — it still appears in
`findings.json` with `waived: true`, still appears in the CSVs, and is still counted in the coverage
statement. An auditor reading the output can see exactly what was accepted, by whom, when, and until
when.
