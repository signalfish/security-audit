# Changelog

Every rule in this skill exists because something specific went wrong. This file records what,
so that a rule which later looks fussy can be weighed against what it cost to learn.

Two real runs against a production web application produced almost all of it. Run 1 is 2026-08-19
(25 findings, zero security tools available). Run 2 is 2026-08-20 (66 findings, five scanners).

---

## Unreleased

- **The SARIF upload template ran its `run_date` input as code.** It pasted
  `${{ inputs.run_date }}` into a shell script, and GitHub substitutes an expression before bash
  parses the script. Only someone with write access could trigger it, but it is a template this
  skill tells people to copy. The input now arrives as an environment variable and must be
  `YYYY-MM-DD`. A test refuses any shipped workflow that pastes caller input into a `run:` script.
- `SECURITY.md` and `CONTRIBUTING.md` added for the public repository.

## 2.9.2 — 2026-12-19

- **The `cnsa2` profile credited three things CNSA 2.0 rejects.** It was written from secondary
  sources, because media.defense.gov refuses automated downloads. Checked against the CNSA 2.0 FAQ
  Ver. 2.2 (October 2026), supplied by the maintainer: SHA-3 and SHAKE are not approved as a
  general-purpose hash (SHA3-384/512 only inside hardware integrity functions); of SP 800-208, only
  single-tree LMS and XMSS are allowed, not HSS or XMSS^MT; and a hybrid is compliant only where NSA
  has published guidance for that protocol, so `SecP384r1MLKEM1024` is not credited automatically.
  Each is now `below-profile` under `cnsa2` and unchanged under `nist`. SHA-3 and HSS/XMSS^MT are
  their own families (`sha3`, `hss-xmssmt`); `sha-384-512-sha3` is renamed `sha-384-512`.
- `standards.md` now cites CNSA 2.0 at source, with its dates from CNSSP 15 (December 2024):
  required in all new products and services from 1 Jan 2027, non-updatable equipment replaced by
  31 Dec 2030, mandated for all protocol use by 31 Dec 2031, transition complete by 2035 — and
  what it does not approve. Every row
  of the post-quantum baseline has now been read in its primary text.
- The version bump withholds the next run's `fixed` count, by design.

## 2.9.1 — 2026-12-19

- **The post-quantum baseline is now checked against the primary texts.** 2.9.0 was written from
  secondary sources because the session could not reach NIST or the RFC Editor. With those hosts
  allowed, every NIST, IETF and NCSC row in `standards.md` was read at source on 2026-12-19: FIPS
  203/204/205 (13 Aug 2024), SP 800-208, NIST IR 8547 final (27 Oct 2026; RSA, ECDSA, EdDSA, DH and
  MQV deprecated after 2030 and disallowed after 2035), RFC 10024 (Standards Track, Aug 2026,
  defining the three hybrid TLS groups) and the NCSC timelines (20 Mar 2025). All the dates 2.9.0
  stated held. CNSA 2.0 could not be retrieved — media.defense.gov refuses automated downloads —
  so its row is marked secondary-only and reports must cite it as such.
- **SHA-224 was classified as acceptable, and is not.** 2.9.0 grouped it with SHA-256. IR 8547's
  primary text gives SHA-224, SHA-512/224 and SHA3-224 a 112-bit collision strength, below
  security category 1, and disallows 112-bit symmetric standards in 2030. They are now their own
  family with the new status `legacy-112-bit`; SHA-512/224 is no longer also counted as SHA-512.
  The `sha-224-256` family is renamed `sha-256`.
- The version bump withholds the next run's `fixed` count, by design.

## 2.9.0 — 2026-12-19

- **The audit had no position on quantum-vulnerable cryptography.** The V11 review asked only
  whether an algorithm is broken today, so RSA, ECDSA, Ed25519, ECDH, X25519 and Diffie-Hellman
  passed silently, although NIST IR 8547 (final 27 Oct 2026) deprecates them after 2030 and
  disallows them after 2035, and ASVS 5.0 V11 already asks for a cryptographic inventory with a
  post-quantum migration plan and for crypto agility. `SPEC-key-material` now carries a fifth part,
  post-quantum readiness, following the new `references/post-quantum.md`: classify each
  quantum-vulnerable use by purpose and by what it protects, flag classical-only key exchange
  (harvest now, decrypt later), pre-standard Kyber and Dilithium, long-lived signing keys, missing
  agility and a missing plan, and establish what library defaults and the TLS terminator
  negotiate rather than assume. No such finding can be P0: no exploit path can be constructed
  today. Every run reports a post-quantum readiness paragraph, so "no finding" is never read as
  "quantum-safe".
- **`crypto_inventory.py`.** Lists every algorithm, cipher, hash and key or certificate header the
  code names, with `path:line`, and classifies each (`quantum-vulnerable`, `hybrid-pqc`, `pqc`,
  `pre-standard-pqc`, ...). Hybrid TLS groups such as `X25519MLKEM768` are matched before their
  parts, so they are not also reported as X25519 and ML-KEM. Tests and fixtures are counted
  separately, prose is never scanned, and no key material is copied. Its output is leads only.
- **Profiles.** The default is NIST (FIPS 203/204/205, IR 8547), under which AES-128 and SHA-256
  remain acceptable, as NIST and the NCSC both say. `crypto.profile: cnsa2` in `config.yml` applies
  NSA CNSA 2.0 instead and additionally reports AES-128/192, SHA-256, ML-KEM-512/768, ML-DSA-44/65
  and SLH-DSA. An unrecognised profile stops the script (exit 2) rather than falling back. The
  default was chosen by the maintainer on 2026-12-19: CNSA 2.0 by default would have flagged
  algorithms NIST and the NCSC accept in ordinary applications.
- **`standards.md` gains a post-quantum baseline**, with the UK NCSC dates (2028 / 2031 / 2035)
  beside NIST's. It was checked against secondary sources only: the session could not reach
  csrc.nist.gov or rfc-editor.org, and the section says so and requires primary confirmation
  before a report cites a date or an RFC number.
- The version bump withholds the next run's `fixed` count, by design.

## 2.8.1 — 2026-12-09

- **pip-audit reads the lock compiled from an unpinned `requirements.txt`.** On 2026-12-09 a run
  against Emma would have stopped `failed-unpinned`: its `requirements.txt` holds `>=` ranges,
  while `requirements.lock` beside it — 101 exact, hashed versions compiled from it by
  `uv pip compile`, and the file its image installs — went unread. When `requirements.txt` is
  unpinned, the probe now finds the root file whose `pip-compile` / `uv pip compile` header has
  `requirements.txt` as its only input and points pip-audit at it, recording the choice as
  `pip_audit_input` in `tools-detected.json`. The header is matched rather than the name; the
  values of constraint flags (uv's plural `--constraints` included) are not inputs, so a render
  lock is not mistaken for it; a dev lock with a second input is not either, though it sorts
  first; and with several candidates and no `requirements.lock`, none is guessed. A pinned
  `requirements.txt` is still read itself, since a lock beside it may be stale.
- **The setup scripts never installed pip-audit, which preflight requires.** Since 2.8.0 preflight
  stops any repository with a root `requirements.txt` when `pip-audit` is absent, but neither
  `setup_toolchain.sh` nor `assets/cloud-environment-setup.sh` installed it. A cloud session
  provisioned by the setup script therefore stopped at preflight on 2026-12-09 against Emma, with
  every other scanner present. Both scripts now install `pip-audit` at a pinned version, and a test
  fails if preflight requires a standalone scanner that either setup script does not install.
  On its own it changed no audit behaviour.

## 2.8.0 — 2026-12-08

A review of the skill against five questions — does it run everywhere it claims to, are its
scanner results true, does it do work that does not apply, does the operator know what is
happening, and does it fail clearly — found three scanner results that were false, one platform
it claimed and could not run on, and no feedback at all between phases of a 100-minute run.

**Scanner results that were not true**
- **pip-audit audited itself.** It was run with no `-r`, which checks the virtual environment
  pip-audit is installed in, not the project. It now reads `requirements.txt` with
  `--no-deps --disable-pip`, so nothing is installed or built mid-audit. An unpinned file is
  `failed-unpinned` (waivable: osv-scanner covers the manifest). `pyproject.toml` alone no longer
  makes pip-audit applicable.
- **npm audit's ENOLOCK error was recorded as a clean scan.** npm audit now applies only with
  `package-lock.json` or `npm-shrinkwrap.json`, and an error object in its output is `failed`.
  cargo audit applies only with `Cargo.lock`. Preflight warns about a `package.json` with no
  lockfile, and names manifests below the root that only osv-scanner sees.
- **Exit codes now mean what the tools mean.** semgrep exits 0 with findings unless `--error`
  is passed, so any non-zero exit is a failure. osv-scanner's 128 ("no package sources") is
  `ok-nothing-to-scan`: not a failure, not a stop, and not a claim that packages were checked.
  `plan_run.py` treats it as neither present nor failed.
- **An unreadable findings.json was read as empty.** `compare_runs.py` then reported every
  previous finding Fixed and rewrote the file; `linear_payloads.py` reported "0 findings would
  have been filed". Both now stop and say why. A broken waivers file applies no waivers, loudly.

**Portability**
- **On macOS every scanner failed.** Each ran under `timeout`, which macOS lacks, so each exited
  127. The probe now uses `timeout`, then `gtimeout`, then a perl `alarm` fallback.
  `SECURITY_AUDIT_SCAN_TIMEOUT` overrides the 900-second limit.

**Work that did not apply, and work done twice**
- **`detect_stack.py`.** An unset `--has-*` flag dropped a whole chapter as "not applicable", and
  nothing distinguished "the repository lacks this" from "nobody passed the flag". The detector
  raises each flag from manifests, paths and code, always with a `path:line` or dependency to
  check, and errs towards detecting. `plan_run.py` unions `stack-profile.json` with the CLI
  flags — it can add a chapter, never remove one — and records `feature_sources`. Prose is never
  scanned, and signals only in tests or fixtures are reported but do not set a flag: against this
  repository the detector's own test file raised three chapters the product does not have.
- **Preflight runs once.** The second run existed only to save its JSON and repeated the git
  fetch, every scanner probe and the network checks. `init_review.py --preflight` copies the
  first result in, and refuses (exit 5, nothing created) one that said stop or was taken at
  another commit or in another repository. Version probes and host checks now run concurrently.

**Feedback**
- **`progress.py`.** A full run takes about 100 minutes and the operator saw nothing between
  phases. Each phase boundary is recorded and printed as one plain-language line to relay
  verbatim; during the control review it counts completed units from disk and names the wave.
  Before wave 1, `--estimate` gives a rough time and token range from run 2's measured cost.

**Errors**
- **A defect says it is a defect.** Every script ends an unexpected exception with exit 70 and
  one fixed sentence saying it is a fault in the skill, not a finding; 130 on interrupt. A test
  holds every script to it.
- **A malformed `config.yml` is a `config-invalid` stop** with the parser's line and column, not
  a traceback. `detect_tools.sh` exits 2 with a message when it cannot enter the repository.
- **SKILL.md has one table of exit codes and what to tell the user**, and a rule for a unit that
  fails: retry once alone, then record it as not completed, carry on, and call the run partial.
- `toolchain.md` no longer says missing tooling is "not a blocker", which 2.7.0 reversed.

---

## 2.7.0 — 2026-10-16

The 2026-10-15 run against BYO-CISO failed in five ways before any review work started, and the
skill noticed none of them. Then a dry run of the toolchain in a cloud session found a sixth,
quieter one. The operator's instruction afterwards: **stop and say why, rather than guess and do
something else.** This release is that instruction, applied to each failure.

- **Preflight, before anything is created.** `scripts/preflight.py` runs first on every run,
  including a resumed one, and its exit status decides whether the run starts. It checks the
  skill's own files, the place, the checkout, the scanners, the connectors to check and the
  publish target, and prints a one-line summary of each.
- **Wrong place is a stop.** The run was started from the Windows Claude app, so its shell was
  Git Bash. All seven scanners were installed in WSL, working, and invisible from there. Preflight
  stops in a Windows shell and says to start Claude Code inside WSL; `detect_tools.sh` exits 3
  there as a second line of defence. The WSL answer the probe already computed (`elsewhere`) was
  dropped before it reached the output; it is now written to `tools-detected.json` as
  `absent_here_but_in_wsl` and printed.
- **A probe result belongs to the shell that produced it.** A later session, correctly in WSL,
  resumed the Git Bash run and planned every unit from its "zero of seven". `tools-detected.json`
  now records the environment it ran in, and `plan_run.py` refuses (exit 5) a file from another
  shell, machine or home directory, or from a version that recorded none.
- **Missing scanners are a stop.** This reverses a documented design choice ("missing tooling is
  a coverage fact, not a blocker"), on the operator's instruction: the first BYO-CISO run carried
  on with zero of seven and nobody wanted its output. Every applicable scanner must be installed
  and must execute; the operator can waive a named tool for one run, and only the operator.
- **A scanner that could not reach its database failed; it did not pass.** In a cloud session
  osv-scanner was refused `api.osv.dev`, wrote `{"results": []}` for 344 packages and exited 1,
  which the probe recorded as `ok-nonzero-exit` — a clean dependency scan that never happened.
  semgrep was refused `semgrep.dev` in the same run. A network refusal in a scanner's stderr now
  records `failed-network` (refusals of checkov's and semgrep's side services excepted), and
  preflight checks the hosts the scanners need before the run starts. The probe's summary line
  counted failed tools as detected ("Detected: 7" with two empty outputs); it now prints Ran,
  Failed and Absent separately and exits 4 when either of the last two is non-zero.
- **A stale checkout is a stop.** The run that finally completed audited a checkout one merged
  pull request behind GitHub, and the newest code was never reviewed. Preflight fetches and stops
  if the checkout is behind the remote's default branch, unless the operator says otherwise.
- **This skill or nothing.** A cloud session that could not find the skill performed a manual
  review instead. SKILL.md now opens with the hard stops, the first of which forbids substituting
  any other process when the skill's scripts cannot run. A skill that is not loaded cannot enforce
  this, so the consuming repository says it too.
- **Required connectors.** `connectors.required` in `config.yml` names connectors the audit
  cannot run without. Each is searched for (deferred tools included) and called once before the
  run; not connected and signed out are reported as the different states they are.
- **Results are published.** The report stayed on the operator's machine. Step 11 commits the run
  directory to a `security-audit/<run>` branch and opens a draft pull request — never on a public
  repository, never `tool-output/` (the secret scanners' raw reports contain the secrets), and
  never reported as done unless the push was seen to succeed. `publish.github` turns it off.
- **Cloud sessions.** `assets/cloud-environment-setup.sh` provisions the scanners in a cloud
  environment, with the same pinned versions as `setup_toolchain.sh` (a test pins that). It
  installs the Python tools with uv where present: with pipx it took seven minutes, past the
  roughly five-minute limit beyond which a setup script is not cached.
- **Reporting back has a fixed shape**, beginning with where the run happened and how many
  scanners ran, and ending with where the results are.

---

## 2.6.1 — 2026-08-21

- **Tooling and VCS configuration dispatches nothing.** Costed against the real changed
  set of a repository due a re-audit: one migration, one CI workflow, `.gitattributes`,
  `CLAUDE.md` and `.claude/settings.json` dispatched **eleven units, six of them opus**.
  Four of the six — injection taint, business logic, authentication, session management
  — were pulled in solely because `.gitattributes` and a settings file matched no class
  pattern and fell through to the `source` default. Roughly $2–4 of opus reasoning
  applied to a line-ending policy.

  The same set now dispatches **six units, two of them opus**: V08 on the grant
  migration, supply chain on the CI workflow, and four sonnet chapters whose ground is
  the database and the build. Estimated cost falls from about $10–20 to about $5–12.

  The `source` default is unchanged and correct — an unrecognised `.ts` must dispatch
  the reasoning chapters, and a test pins that. What changed is an explicit list of
  paths that cannot alter what the running application does, checked before the class
  patterns. Three lookalikes were deliberately kept out of it: `.npmrc` and friends are
  `dependency`, because registry configuration is the supply chain; `.gitignore` and
  `.eslintrc` are `ci-config`, because removing a line from one is how a secret becomes
  committed and removing a rule from the other is a control that stopped running.

---

## 2.6.0 — 2026-08-20

Measured cost data from run 2. Every subagent reported its own token total: opus 8 units / 1.72M
tokens / 42 findings / 7 of the 9 P1s; sonnet 10 units / 1.98M / 19 findings / 2 P1s; haiku 7 units
/ 0.60M / 0 findings by design. About 100 minutes of wall clock and, with honest error bars on the
input/output split and caching, somewhere around $30–60 for 66 evidenced findings.

- **Prior-run reconciliation is now its own phase, before the control review.** Re-checking the
  previous run's findings against current code cost roughly 20,000 orchestrator tokens in run 2 —
  under a dollar — and produced the four most valuable findings of the run, including a live P0 the
  delta had reported as fixed. The twenty-five review units spent 4.3M tokens and found none of the
  four. It was the best return in the run by orders of magnitude and it was not in the skill. It
  stays with the orchestrator rather than becoming a unit, because it needs the whole picture, and
  it runs early so what it recovers can direct the work that follows rather than arriving after it.
- **`since-last-audit` mode.** `full` re-audits everything; `diff` compares against a ref you supply,
  which on a clean tree is empty. Neither is "what changed since the last audit". The new mode
  resolves its base ref from the previous run's recorded SHA, and excludes the audit's own output
  from the changed set — that directory changes every run by construction.
- **`NotReassessed`, a fifth delta state.** In a partial audit a finding that disappears from a file
  the run never opened has not been fixed; it has not been assessed. Without this, incremental mode
  would have reintroduced the false-fixed failure closed in 2.4.0 one week later through a new door.
  A finding whose evidence spans audited and unaudited files stays NotReassessed: evidence is a
  conjunction, and a run that read half of it has read half a sentence. A partial run's `fixed`
  count is labelled as scoped and is not comparable with a full run's.
  **Two incremental runs in a row do not compound into full coverage** — a NotReassessed finding is
  absent from the run's own findings.json, so the following comparison cannot see it at all. Hence
  the standing recommendation of a periodic full run.
- **Tier boundary moved on measurement, not intuition.** Six of seven scouts carried material errors
  in run 2, and they were interpretive rather than transcription failures: an invented function name
  and a wrong absence claim on a guarded endpoint; a route table whose own column summed to 114
  against a stated 104; a registry conclusion drawn backwards. `INV-files` and `INV-secrets` were
  clean. Units that *judge what a function does* moved to sonnet; units that *list what is there*
  stayed. A scout's real cost is its correction burden, not its bill — each error consumed opus or
  sonnet budget to detect, and one would have reached the report as a false finding.
- **`SPEC-key-material`** collapses V9, V11, V12 and the secrets confirmation. Measured together they
  cost about $2.20 and produced four findings, none above P3, while each re-read the same key-loading
  code. Deliberately ungated so none of the three chapters vanishes with an unset feature flag.
- **Fixed:** the fingerprint check now rejects a line number in the path segment (found by the new
  test suite on its first run — `FP` accepted `a01|src/handlers.py:11|...` while its own message and
  `delta-and-waivers.md` both promised otherwise).

Cost per finding was near-identical between opus and sonnet, so the case for sonnet was never
economic — and opus captured more severity using fewer tokens. That inverts the usual assumption and
is why the rebalance moved units up rather than down.

---

## 2.5.0 — 2026-08-20

Repository, tests and CI. The skill had been a folder handed over as a zip; nothing tested it and
the reasoning behind its rules lived only in a chat log.

- **187 tests**, standard library only, covering all six scripts. Every test docstring names the
  failure it protects against.
- **CI** on Python 3.9 and 3.12, since the skill claims 3.9+ and nothing had proved it.
- **Packaged as a plugin marketplace** so consuming repositories declare a pointer rather than
  vendoring a copy.
- **Fixed: the fingerprint check did not enforce its own rule.** `FP` accepted
  `a01|src/handlers.py:11|get_user|missing-check` while its error message and
  `delta-and-waivers.md` both said "no line numbers". A fingerprint carrying one churns on every
  edit above the finding — the exact spurious Fixed/New wave the rule exists to prevent, plus a
  SARIF `ruleId` that makes GitHub close and reopen the alert each run. Found by the new suite.

---

## 2.4.0 — 2026-08-20

Run 2 feedback. The reviewer's summary: the anti-loss machinery works, the anti-false-reassurance
machinery does not, and every failure points toward **under-reporting** — which is worse than
over-reporting, because nobody goes looking.

- **The delta refuses to report `fixed` across skill versions.** Run 2 reported `fixed: 25` on a
  clean tree where nothing had changed; all 25 were fingerprint churn from the version bump.
  Published as-is it would have declared four live findings remediated, one of them the previous
  run's P0. `fixed` is now `null` with the reason inline, and the disappeared findings are listed
  as *unmatched*, not fixed. A caveat in a reference file does not qualify a number in the JSON.
- **A `fixed` count with no source-bearing commits warns loudly.** Findings do not fix themselves.
- **Phase 6 begins by re-checking every Fixed finding against code.** Doing this by hand in run 2
  recovered four live findings including the previous P0 — and **none of the 25 review units had
  found any of them**. It is the highest-yield check available and it was not in the process.
- **`prior-art.md` and `remediation_change_reason`.** Run 2 re-derived the previous run's P0 and
  substituted a remediation that silently does nothing for one that works, with the working one in
  the tracker throughout. Nothing noticed. The previous run's full records are now read before
  Phase 4, and a materially changed remediation on a matched finding is an error without a stated
  reason. Materiality is Dice overlap on content words at 0.60, measured against the real case:
  rewords score 0.74–1.00, instrument swaps 0.10–0.19.
- **The dedupe trailer no longer derives from the skill's name.** Renaming `security-review` to
  `security-audit` silently renamed the marker, so run 2 would have filed nine duplicate Linear
  issues alongside their twins. Caught only because a human opened an old issue. The marker is now
  the constant `audit-fingerprint`, the reader accepts both historical spellings, and the trailer
  carries finding id, run date and a mechanically-derived secondary key for when the
  model-authored slug drifts — as it did, between `third-party-registry-dependency-resolution` and
  `third-party-registry-resolution`.
- **Config values are asserted, not assumed.** Run 2 emitted nine payloads naming a Linear team
  that does not exist and reported success; the failure would have surfaced at `save_issue` time.
  A preflight block now lists every team, project and label to verify first.
- **Column-level enumeration on anon-readable tables**, and `anon-reachable-surface` owned by V08.
  A search for over-permissive policies cannot find a defect of the opposite shape: a *correct*
  row policy on a table carrying a column that should never be public. RLS admits or refuses whole
  rows and cannot express a field-level rule. Nobody owned the question "what can anon actually
  reach".
- **Platform metadata queries are permitted and expected.** Run 2 asserted "no CI exists" from a
  directory listing and a design document. The platform API answered differently, and platform
  facts such as whether checks are required to pass are invisible from the repo.
- **Local expression evaluation is not "live testing".** A unit left a question open that one
  local `node -e` settled, because the constraint was read as "run nothing".
- **P0 has mechanical preconditions** — constructible exploit path, no unresolved hypotheses.
- **Artefact ownership is a scheduling dependency.** Two units landed in the same wave; the citer
  found the owner's artefact absent and re-derived it.

---

## 2.3.0 — 2026-08-20

Token efficiency, after run 2 cost ~4M tokens on a 42k-line codebase.

- **The audit stopped auditing its own output.** The repository had come to track 48 files and
  1.9 MB of previous audit artifacts, read as source, growing every run.
- **Scanner-aware briefs with full manual fallback.** Where a scanner ran, units confirm its
  output and search for what it misses; where none did, they enumerate exactly as in run 1. The
  skill must work with no tools installed — run 1 had zero of seven and produced 25 valid findings.
- **The code atlas.** Run 1 had six units independently reading the same session-cookie file, five
  the same upload handler, four the same contact form. Hot files are now read once and cited.
  Entries carry full function spans and the file's total line count, never snippets: a tight span
  is what made run 1 report a control absent two lines from where it is called.

---

## 2.2.0 — 2026-08-20

- **The issue-sync phase never skips silently**, and writes `issue-drafts.md` when the integration
  is off. It had been skipped without a word; the operator assumed nothing was needed and then
  wrote the backlog entries out by hand.
- **`extra_labels`**, so a repository's own label convention is honoured.

## 2.1.1 / 2.1.0 — 2026-08-20

- Renamed `security-review` to `security-audit` throughout. A personal skill silently overrides a
  bundled command of the same name, so the previous name had been shadowing Claude Code's built-in
  `/security-review` with no warning and no way to choose.
- `VERSION` became `VERSION.txt`. Windows blocks extraction of extensionless files from downloaded
  archives, which broke the install.

## 2.0.0 — 2026-08-19

Run 1 feedback.

- **Evidence is verified against the repository.** Run 1 shipped eight evidence entries naming
  symbols that do not occur in the file cited, a 177-line "span" covering six unrelated functions,
  and a citation 370 lines from the code it described. The fingerprint is built from the symbol and
  the SARIF `ruleId` *is* the fingerprint, so an invented symbol breaks delta matching and alert
  continuity forever. All of it was mechanically checkable and nothing checked it.
- **Confidence split into evidence and claim.** Run 1 reported 22 High, 0 Low, and then withdrew
  two findings as wrong. Every confidence statement had been about whether the code was read
  correctly, never about whether the finding was true.
- **`scoring_basis`.** Two findings scored CVSS 0.0 because CVSS models neither a missing detective
  control nor disclosure accuracy — which published a P1 to GitHub code scanning in the lowest
  severity bucket there is.
- **`negative_claim_scope`.** Both withdrawn findings were absence claims over a scope never
  written down.
- **The candidate ledger.** Roughly 116 candidates became 25 findings in one un-instrumented pass.
  A candidate raised independently by two units — one of them the threat model — reached no output
  at all: not a finding, not a withdrawal, nothing.
- **Quote, never paraphrase, in the disagreement register.** Run 1 shipped a resolved disagreement
  in which a unit was described as claiming the opposite of what it wrote three times.
- **Bidirectional correction write-back.** Refuted facts stood in the inventory detail files while
  the consolidated view declared those files authoritative on conflict.
- **Documentation is not evidence.** Both withdrawn findings came from reasoning off a design
  document rather than source — and both from opus units, which build longer and more confident
  inference chains on a documented invariant.
- **`setup_toolchain.sh`.** Run 1 detected zero of seven security tools, so there was no dependency
  CVE data at all across 620 packages and secret searching was pattern-based rather than entropy-
  based. Provisioning is deliberately a separate operator-run step: a review that mutates the
  machine is not read-only, and installing packages mid-audit adds supply-chain exposure exactly
  where supply chain is being assessed.

## 1.0.0 — 2026-08-19

Initial skill. OWASP Top 10:2025, ASVS 5.0 Level 2, LLM Top 10:2026, MASVS 2.1.0, CVSS v4.0.
Six phases, dated output, run-over-run delta, expiring waivers, SARIF.
