# Linear integration — optional Phase 7

Files P0 and P1 findings as Linear issues, deduplicated by fingerprint so that a recurring review
updates the issue it filed last time instead of creating a new one on every run.

This phase runs **last** — after `05-action-plan.md` is written and after Phase 6 self-verification.
Phase 6 exists to withdraw findings whose cited lines do not say what was claimed and to demote P0s
whose unauthenticated path did not survive scrutiny. Filing before that step would put retracted
findings into the tracker, where they acquire an authority the review itself never claimed for them.

## It is opt-in, and it is a side effect

Every other phase of this review is strictly read-only, and that constraint is what makes the review
safe to run on any repository without asking anyone first. Writing to Linear breaks it: it mutates a
system outside the repository, one that other people read and act on.

So the phase requires two independent gates, and both must be satisfied on every run:

1. `security-audit/config.yml` exists in the repository with `linear.enabled: true`. This is a
   committed, reviewable statement that this repo's findings belong in Linear.
2. The operator confirms in the session, after seeing the list of issues that would be created or
   updated. A general "yes, use Linear" given earlier in the conversation is not this confirmation,
   and neither is silence.

Never file automatically. A review that silently opens tickets cannot be run exploratively — the
operator has to weigh, before every single run, whether they want the artefacts, which means they
stop running it on a hunch. That is a much larger loss than the convenience gained, because the
review is most valuable precisely when it is run speculatively.

Note also that filing exports review detail — file paths, line numbers, exploit paths, the shape of
the weakness — into a third-party service, usually with a wider audience than the repository itself.
The no-secret-values rule in Step 2 of `SKILL.md` already keeps credential values out of
`findings.json` and therefore out of the issue body, but the operator should understand that
everything else in the finding travels.

## Scope: P0 and P1 only

The script defaults to `--bands P0,P1`. Widening it is possible and usually a mistake.

A tracker holding four urgent findings gets read. The same tracker holding four urgent findings and
sixty hygiene items gets filtered, then ignored, and the `security-audit` label becomes a thing
people mute. P2 and P3 are not discarded — they remain in `findings.json`, the CSVs, the SARIF and
`05-action-plan.md`, all of which are better formats for work that is scheduled rather than urgent.
Filing them as tickets buries the two findings that needed to be read this week.

## Configuration

`security-audit/config.yml`, committed to the repository, sits beside `waivers.yml`:

```yaml
linear:
  enabled: true                 # nothing is filed unless this is true
  team: "Platform"              # team key or name; required to create an issue
  project: "Security Hardening" # optional
  label_prefix: security-audit  # optional, defaults to security-audit
  extra_labels: [web-app]     # optional; applied to every issue as well
```

Every one of those names is asserted by the preflight before anything is filed. None of them is
checked when the file is written, by this script or by anything else, so a typo here is invisible
until the preflight runs.

`assets/config.example.yml` is the annotated version. The file is parsed with PyYAML when it is
importable and with a small built-in parser otherwise, the same arrangement `compare_runs.py` uses
for waivers, so that the skill never needs an install step.

## Building the payloads

```bash
python3 SKILL_DIR/scripts/linear_payloads.py <run_dir>
```

This writes `<run_dir>/linear-payloads.json` and sends nothing. It contains one ready-to-use
`save_issue` argument object per in-scope finding, a `dedupe_index` mapping fingerprint to finding
ID, a `secondary_index` mapping the weaker fallback key to the findings that share it, a
`search_queries` array of ready-to-use `list_issues` arguments, a `required_labels` list, a
`preflight` block of assertions to check against the workspace, and a `warnings` array. Resolve
every warning before filing anything — an unset `linear.team` means `save_issue` has nowhere to
create the issue, and the fix is `list_teams` plus a config change, not a guess.

If the integration is disabled or the config is absent, the script exits 0 with an explanatory
message and writes no payload file. It also deletes a payload file left behind by an earlier
enabled run, so that a repository where the integration has been switched off cannot leave stale
payloads lying around for an orchestrator to act on.

### Strip the sidecar fields

Every payload and every search query carries keys beginning with an underscore — currently
`_fingerprint`, `_secondary_key`, `_finding_id`, `_fallback` and `_fallback_rule`. These are
matching data for the orchestrator, not Linear API parameters. **Strip every underscore-prefixed key
before passing the object to `save_issue` or `list_issues`.** Passing them through will at best be
ignored and at worst rejected. The authoritative list is `protocol.strip_before_save_issue` in the
payload file, but the rule to follow is the shape, not the list: anything with a leading underscore
is ours.

## The trailer

Each payload's description ends with a trailer, as its final line:

```
<!-- audit-fingerprint: a03|bun.lock|module|third-party-registry-resolution | finding=F-001 | run=2026-08-20 | key=a03|bun.lock -->
```

An HTML comment was chosen because Linear renders it invisibly, preserves it through the editor,
and returns it in the `description` field, so it survives a round trip and can be found by full-text
search. It is the entire basis of deduplication.

**The marker `audit-fingerprint` is a constant and is deliberately not derived from this skill's
name.** It was derived from the name until the constant was introduced, and that quietly broke
deduplication the moment the skill was renamed. Run 1, as `security-review`, filed nine issues carrying
`<!-- security-review-fingerprint: … -->`. Run 2, as `security-audit`, searched for
`<!-- security-audit-fingerprint: … -->`, matched none of them, and would have filed nine duplicates
alongside their existing twins — the exact failure this protocol exists to prevent. Nothing in the
script's output showed it; it was caught because the reviewer happened to open one of the old issues
and read its description. A skill's name is presentation and will change again. A dedupe key is a
wire protocol between runs that may be months apart, and the two must not share a source.

**Readers accept three spellings, and always will:**

| Marker | Written by |
|---|---|
| `audit-fingerprint` | this version onwards — the stable one, and the only one ever written again |
| `security-audit-fingerprint` | 2.2.0 – 2.3.0 |
| `security-review-fingerprint` | up to 1.2.0 |

The script publishes them as `protocol.trailer_markers_accepted`, with a combined regex in
`protocol.trailer_pattern` that captures the fingerprint from any of them. **Use the published
pattern rather than writing one**, and never match on the skill's current name. There is no
migration step and there must never need to be one: an issue filed under an older marker is matched
by the same protocol, and when its description is refreshed on an update it carries the stable marker
from then on. Migration happens as a side effect of ordinary matching, which is the only kind that
cannot be forgotten.

**Four fields, because the fingerprint alone was not enough.** The fingerprint is first and is still
the machine key. Behind it, `finding=` gives the finding ID in `findings.json` and `run=` gives the
run date, so a human can reconcile an issue against a run by hand when the machine match misses —
which it does whenever the fingerprint drifts, and the fingerprint drifts on any rename. `key=` is
the secondary key described below. Field patterns are published as
`protocol.trailer_field_patterns`; each is optional by construction, and a trailer where they find
nothing is simply an issue filed before the fields existed. Note that both the fingerprint and the
secondary key contain `|` characters, so a pattern reading either must terminate on whitespace and
never on a pipe.

## The secondary key

Alongside the fingerprint, every payload carries `_secondary_key` and every search query carries a
`_fallback` query built from it. The key is `<category-code>|<normalised-path>` — nothing else.

Both components are mechanical: the category code is validated by `findings_to_outputs.py`, and the
path is the primary evidence location, which the same script checks exists in the tree. The path is
lowercased and stripped of any leading `./`, so a trivial spelling difference does not split the
key; a leading dot is never stripped, because `.github/workflows/ci.yml` and
`github/workflows/ci.yml` are different files. The two components the key leaves out are the two the
model writes: the enclosing symbol, which changes on any rename, and the weakness slug, which is
prose and drifts by construction. It drifted between the first two real runs — the same dependency
finding was `a03|bun.lock|module|third-party-registry-dependency-resolution` in one and
`a03|bun.lock|module|third-party-registry-resolution` in the next. Nothing was wrong with either
slug. The exact fingerprint simply missed, and dedupe fell through to creating a second issue.

**A secondary-key match is weaker, and it requires a human.** Two genuinely different findings in
the same OWASP category against the same file collide on this key, which is not an edge case — a
single file commonly carries both a missing-authorisation finding and an input-validation one. So:

- Run the fallback query **only** when the exact fingerprint search returns no match.
- Treat a hit as a question, never an answer. Show the operator the existing issue and the new
  finding, and ask whether they are the same weakness.
- **Never update, reopen or comment on an issue on the strength of a secondary-key match alone.**
  The correct outcome of an unconfirmed fallback hit is a new issue, because a duplicate is
  recoverable and overwriting the wrong issue's description is not.
- Where the operator confirms the match, edit the older issue's trailer to the current fingerprint.
  That repairs the exact match for every future run, which the fallback does not.

The script also reports `secondary_key_collisions` — keys covering more than one finding in this
run alone — as warnings. A key already ambiguous within one run cannot disambiguate anything across
two.

## Preflight: assert the workspace before the first write

Every name in a payload that refers to something in Linear — the team, the project, each label —
comes from `config.yml`, which nobody has checked against the workspace. The script cannot check it
either: it has no MCP access and no credentials. **A payload file naming a team that does not exist
is byte-for-byte as convincing as one naming a team that does**, and that is exactly the
false confidence this skill exists to avoid.

It has already happened. The second real run's config named the team by a shortened form of its
name; the workspace team's actual name was longer. Nine payloads were written against a team that
does not exist and the script printed a success line. The error would first have surfaced at `save_issue`,
after the operator had approved the run, part-way through the loop. The same config's
`label_prefix` named labels that did not exist either, while the labels the workspace actually used
— `security-review`, `Security`, `web-app` — were all present and unreferenced.

So the payload file carries a `preflight` block: one entry per assertion, each naming the tool call
to make, the exact value to expect, the config key it came from, and what to do when it fails. The
same block is printed prominently to stdout, because an operator who reads only the terminal must
still see that these names are unverified claims.

| Assertion | Tool | On failure |
|---|---|---|
| The configured team exists, named exactly | `list_teams` | Stop. Report the teams that do exist, ask which is meant, fix `linear.team` in the config, re-run the script. Do not edit a team name into the payloads by hand — the config is what the next run reads |
| The configured project exists, if one is set | `list_projects` | Correct `linear.project` or remove it; filing against the team alone beats failing every `save_issue` on a name that will not resolve |
| Every label the payloads reference exists — the three derived from the prefix and every `extra_labels` entry | `list_issue_labels` | Create it with `create_issue_label`, passing `teamId` where the workspace scopes labels to teams. Where a similar label already exists, ask before adding a parallel scheme |

Work the block top to bottom before the first `save_issue` of the run, not lazily as each payload is
filed. A failure found on payload one costs a config edit; the same failure found on payload seven
has already left six issues in a state nobody planned.

## The dedupe protocol

Automatic issue creation without deduplication is the failure mode that ends these integrations: the
second run doubles the backlog, the third triples it, and someone switches the review off. Work
through the following in order, per payload.

**1. Run the preflight.** Work through the `preflight` block described above — team, project, every
referenced label — once, before the loop and before any confirmation. Everything it asserts came
from a config file that has never been checked against the workspace.

**2. Confirm with the operator.** Show the titles, bands and the create-or-update disposition, and
wait for explicit approval.

**3. Search.** Take the matching entry from `search_queries`, strip the underscore keys, and call
`list_issues` with the fingerprint as `query`. The query is the fingerprint alone and deliberately
not filtered by label, because a human who removed the label would otherwise cause a duplicate.

**4. Verify the match.** Full-text search is fuzzy. Treat a result as a match only if its
`description` contains a trailer whose fingerprint equals this one, under **any** of the accepted
markers — apply `protocol.trailer_pattern`, which covers all three. A result that merely mentions
the file path is not a match.

**5. No match — try the secondary key, and ask.** Run the `_fallback` query. A hit is a question for
the operator, not a match: confirm it by hand as described above, and where it is confirmed, correct
the old issue's trailer to the current fingerprint. Where it is not confirmed, or where the operator
is unsure, treat it as no match and create.

**6a. No match — create.** Strip the underscore keys and call `save_issue` with no `id`. Record the
returned identifier and URL.

**6b. Match, and the issue is open — update.** Call `save_comment` on it stating that the finding is
still present as of this run's date, giving the current band and the run directory. Then call
`save_issue` with the existing `id` and the refreshed `description`, and with `priority` only if the
band has changed since the issue was filed. The refreshed description carries the stable trailer, so
an issue filed under an older marker migrates here without a separate step. Do not pass `labels` on
an update unless you are passing the merged set: `save_issue` replaces an issue's entire label
collection, so sending the three generated labels alone silently deletes any label a human added. If
the band changed, the `<prefix>/<band>` label is now wrong, and correcting it means reading the
current labels from `list_issues` and sending the merged list explicitly.

**6c. Match, and the issue is closed — regression.** Reopen it: call `save_issue` with the `id` and
a `state` naming an open status, resolved from `list_issue_statuses` rather than assumed, because
status names differ per team. Comment that the finding has regressed, give the run date, and
cross-reference the delta classification from `delta.json`. Note that Linear and the delta can
legitimately disagree here: `compare_runs.py` compares against the previous run only, so a finding
absent for several runs is classified `New` while Linear still holds the closed issue from months
ago. Linear has the longer memory; say so in the comment and treat it as a regression.

**7. Record what happened.** Add the issue identifiers to `05-action-plan.md` and state them when
reporting back, so the run's own output says which issues exist and what was changed. Say which
matches were exact and which were confirmed off the secondary key — the second kind rests on a human
judgement made in that session, and the next run will want to know it was made.

This protocol depends on the trailer surviving in the description. A human who edits it out — or who
rewrites the description wholesale — breaks the exact link, and only the human-confirmed fallback
stands between that and a duplicate. The failure is silent and it is one-directional: it produces
noise, never data loss. That is the safer of the two failure modes, which is why the exact match is
strict and the fallback is never automatic, but it is still worth telling the team that the comment
on the last line is load-bearing.

## Labels

Three labels per issue, derived from the configured prefix:

| Label | Purpose |
|---|---|
| `<prefix>` | Everything this review has ever filed, for a single filter |
| `<prefix>/<band>` | `security-audit/P0`, for triage |
| `<prefix>/<category-code>` | `security-audit/a01`, to aggregate by OWASP category |

The category code comes from the first segment of the fingerprint, which is already the canonical
code and is validated by `findings_to_outputs.py`, so the label scheme cannot drift from the finding
data. On a first run none of these labels exist, and `create_issue_label` must create them before
the issues are filed; `save_issue` will not create a label implicitly. `required_labels` in the
payload file lists exactly the labels the payloads reference — bands with no findings this run are
not included, because creating a label nothing carries is clutter.

**The prefix defaults to this skill's name, and unlike the trailer marker that is fine — provided it
is set in the config.** A rename changes the default, which strands the labels the previous runs
applied: after `security-review` became `security-audit`, the workspace held issues labelled
`security-review` while the payloads asked for `security-audit`. Nothing breaks, because labels are
presentation and dedupe does not depend on them, but the single filter the `<prefix>` label exists to
provide now returns half the issues. Where a workspace already carries labels from an earlier prefix,
set `label_prefix` to the existing one rather than creating a parallel scheme, and relabel by hand if
you would rather move. The preflight is where this surfaces: a label assertion failing on a name that
is nearly the same as one already in the workspace is that situation, not a first run.

## Fixed findings

When `delta.json` classifies a finding as Fixed and a matching open Linear issue exists, comment on
the issue that this run no longer detects the finding, give the run date and directory, and **stop
there. Do not close it.**

A static review ceasing to report something is not evidence that it was fixed. The code may have
been renamed or moved, in which case the fingerprint changed and the weakness is still present under
a new identity. The run may have been `diff` mode, which only examines changed files, so the finding
was never in scope. The reviewing model may simply have missed it this time, since these reviews are
not reproducible run to run. Each of those produces exactly the same signal as a real fix.

Closing writes an authoritative "resolved" into the tracker on the strength of a heuristic that
cannot distinguish any of them, and it does so for security issues specifically — the class of work
where a false negative is least recoverable, because nobody re-opens a closed ticket. A comment
gives a human the same information and leaves the decision, and the accountability for it, with the
person who can actually verify the fix.

## Limitations

Stated plainly, because each of these will occur eventually.

**Fingerprints change under refactoring, and under rewording.** A fingerprint contains the path, the
enclosing symbol and a model-authored slug. Rename the function, move the file, or describe the same
mechanism in slightly different words, and the same weakness produces a different fingerprint, so
this phase will file a new issue and orphan the old one, which stays open describing a location that
no longer exists. The secondary key catches the symbol and slug cases and nothing else — it is keyed
on the path, so a moved file defeats it too, and it needs a human either way.
`compare_runs.py` flags these as `likely_rename` pairs, and this phase does not act on them
automatically for the same reason the delta script does not resolve them itself. Read `delta.md`,
and when a rename is confirmed, edit the old issue's trailer to the new fingerprint by hand — that
repairs the exact link for every future run.

**The review cannot tell resolution from closure.** A closed issue may have been fixed, duplicated,
cancelled, or closed to tidy a backlog. The only signal available is open versus closed, so treat
the reopen-on-regression step as a prompt for a human rather than a verdict.

**It requires the Linear MCP to be connected and authorised in the session.** The script itself has
no network access and no Linear credentials; it only builds payloads. If the MCP is unavailable the
script still runs and still writes `linear-payloads.json`, and the contents can be filed by hand or
on a later run — nothing is lost, and nothing is silently half-applied. The preflight cannot run
either, so anything filed by hand in that state is being filed against unverified team and label
names; say so when reporting, rather than presenting the payload file as ready.
