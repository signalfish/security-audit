# Tests for the security-audit skill

The skill's scripts decide what a review is allowed to publish: which evidence is
admissible, what counts as fixed, which chapters get reviewed at all. They ship with no
dependencies, no build and no install step, so this suite is the only thing between a
regression and a wrong answer in somebody's security review.

Everything here is **Python standard library only** — `unittest`, no pytest, nothing to
install. That is a constraint, not a preference: the skill has no dependency step and
its tests must not introduce one.

## Running it

```bash
bash tests/run_tests.sh              # unittest + py_compile + bash -n
bash tests/run_tests.sh -v           # extra arguments are passed to unittest

python3 -m unittest discover -s tests                      # the Python half only
python3 -m unittest discover -s tests -k remediation       # one topic
cd tests && python3 -m unittest test_plan_run              # one module
cd tests && python3 -m unittest test_plan_run.Waves        # one class
```

`tests/` is deliberately not a package: the modules import `support` directly, so run
a single module from inside `tests/` rather than as `tests.test_plan_run` from the
repository root. `discover` puts the directory on the path for you.

Nothing here touches the network, and nothing writes outside a temporary directory.
Two tests exercise the "no network" path by pointing HTTP at a closed port on the
loopback interface; a handful shell out to `git` and skip themselves if it is absent.

## Finding the skill

`SKILL_DIR` in the environment wins. Otherwise the suite looks, in order, at:

| Candidate | When it applies |
|---|---|
| `<repo>/skill` | the skill vendored into this repository under `skill/` |
| `<repo>/security-audit-skill` | vendored under its own name |
| `<repo>` | this repository *is* the skill, with `tests/` alongside `scripts/` |
| `<repo>/../security-audit-skill` | a working copy with the two checked out side by side |

`python3 tests/support.py` prints what it resolved and the scripts it found; a
mismatch there explains most confusing failures. If none of the candidates matches,
the suite refuses to run rather than testing nothing.

## Layout

| File | Covers |
|---|---|
| `support.py` | fixtures, the skill lookup, `run_script`, the base `TestCase` |
| `test_findings_to_outputs.py` | evidence validation, scoring basis, split confidence, P0 preconditions, absence claims, withdrawals, prior art |
| `test_compare_runs.py` | classification, the two fixed-count guards, waivers, rename pairs, `prior-art.md` |
| `test_plan_run.py` | waves and dependencies, feature flags, tooling modes, read scope, artefact ordering, resume |
| `test_linear_payloads.py` | the dedupe trailer, band and waiver filtering, labels, preflight, the YAML fallback |
| `test_init_review.py` | run directories, previous-run resolution, environment limits, seeded files |
| `test_check_versions.py` | offline reporting, failed probes, staleness, `--strict` |
| `test_script_hygiene.py` | every script compiles, parses, starts with nothing installed, and reports a defect as exit 70 |
| `test_detect_stack.py` | stack and feature-flag detection, evidence, prose exclusion, truncation |
| `test_crypto_inventory.py` | post-quantum classification, hybrid groups, profiles, test and prose exclusion, key material never copied |
| `test_detect_tools.py` | the scanner probe: portable time limit, applicability, exit-code meanings |
| `test_progress.py` | phase events, the one-line status, estimates, a damaged progress file |
| `fixtures/` | files whose exact bytes matter (see below) |

## Adding a test

**Every test names, in its docstring, the real failure it protects against.**

This is the rule that matters most here, and it is not a style preference. These rules
exist because specific things went wrong in two real runs: eight evidence entries
naming symbols that appear nowhere in the file cited; a 177-line "span" covering six
unrelated functions; a P1 published to GitHub code scanning at severity 0.0; 25
findings reported as fixed over a clean tree, one of them a live P0; nine Linear issues
that would have been duplicated because a rename silently changed the dedupe marker; a
P0's remediation quietly replaced with a weaker one that does nothing.

A test whose purpose is unclear gets deleted by the next person who finds it
inconvenient, and the rule it was guarding goes with it. So write the docstring first,
in the form *what broke, and what it cost*:

```python
def test_symbol_must_occur_in_the_file(self):
    """The first run shipped eight evidence entries naming symbols that appear
    nowhere in the file cited -- `rateLimit` where the function is
    `checkRateLimit`. The fingerprint is category|path|symbol|slug and the SARIF
    ruleId is the fingerprint, so an invented symbol makes both irreproducible."""
```

If you cannot name the failure, the test is probably asserting an implementation
detail rather than a rule, and the assertion will break on the next honest refactor.
The reference documents under `references/` are where the incidents are recorded —
`finding-schema.md`, `delta-and-waivers.md`, `orchestration.md`, `code-atlas.md` and
`linear-integration.md` all argue their rules from the run that produced them.

Other conventions:

- **Test the rule, not the sentence.** Assert the behaviour and a short distinctive
  fragment of the message — enough that the right rule fired — never the whole
  paragraph. Those messages get reworded, and they should be able to be.
- **Assert the positive case too.** Half the rules here are refusals, and a validator
  that rejected everything would pass a suite made only of refusals. Every gate needs
  at least one test proving it opens.
- **One rule per test.** Break exactly one thing out of `support.finding()` so a
  failure names the rule that fired rather than the eleven that did not.
- **Prefer the CLI.** `run_script()` exercises the contract the orchestrator actually
  depends on, exit codes included. Reach for `load_script()` only where the input
  cannot be produced through the CLI — the CSV writer's handling of a 0.0 score, for
  instance, which the validator now blocks upstream.
- **Never write outside `self.tmp`.** `SkillTestCase.setUp` makes a temporary
  directory and cleans it up; `make_repo()` builds a repository inside it laid out the
  way the skill expects.

## Fixtures

Build a fixture in `setUp` where that is clearer. Commit it under `fixtures/` when its
exact bytes matter:

- `repo_tree/` — the repository evidence is validated against. The tests cite specific
  line numbers in these files, so editing one moves the assertions with it.
- `findings-pre-2.0.json` — a findings.json as skill 1.2.0 wrote them, with one
  `confidence` field and no `scoring_basis`. Back-compatibility is a claim about bytes
  that already exist on somebody's disk; rewriting this file stops it testing that.
- `remediation-pairs.json` — the real 2026-08-19 remediation, three rewordings of the
  same instrument and four substitutions of a different one, with the Dice scores they
  produced when recorded. This is what pins the line between "reworded" and "quietly
  replaced".
- `waivers-mixed.yml` — one unexpired waiver, one expired, one with no `expires_on`.
  Also the input to the built-in-parser-versus-PyYAML comparison, so its formatting is
  part of the test.
- `tools-detected-*.json` — the three shapes `detect_tools.sh` emits: a full toolset, a
  partial one with a failed tool, and a per-ecosystem auditor with no whole-graph
  scanner.

## Known gaps pinned by the suite

One test asserts behaviour the skill's own documentation contradicts, and says so in
its docstring:
`test_line_numbers_in_the_path_segment_are_not_rejected`. The fingerprint format check
promises "no line numbers" and does not enforce it. The suite does not own the
validator, so the gap is recorded rather than fixed; if the regex is tightened, that
test is the thing to delete.

## CI

`.github/workflows/ci.yml` runs `tests/run_tests.sh` on push and pull request against
Python 3.9 and 3.12 — the floor the skill claims and a current release. There is no
dependency-installation step on purpose: a `pip install pyyaml` would test a
configuration no user has, and the built-in YAML fallback would then never run in CI.
`shellcheck` runs in a separate advisory job that cannot block a merge.
