# ASVS 5.0 Level 2 review procedure

For each applicable chapter, review the actual implementation and record one of:

- **Met** — implemented, with evidence.
- **Partial** — implemented inconsistently or incompletely, with evidence of the gap.
- **Not met** — absent, with evidence of where it should have been.
- **N/A** — not applicable, with a one-line reason.
- **Undetermined** — not establishable from source; state what would resolve it.

"Undetermined" is a legitimate and useful result. Do not convert it to "Met" because the code looks
reasonable, and do not convert it to "Not met" because you could not find the control.

## Four evidence rules

These govern every chapter. The first three exist because a real run got a specific answer wrong in
a specific way, and each failure was invisible in the output: the finding read as well-evidenced,
and the evidence was the problem. The fourth is the exception, and says so in its own section.

### Migration supersession — the last statement wins

**Before citing any migration, grep every later migration for a statement on the same object.**
`drop policy`, `revoke`, `alter ... disable`, `drop`, and any re-`grant` that narrows what an
earlier one opened. Migrations are append-only history, not current state: the file that creates a
grant is evidence that the grant once existed, not that it exists now.

Observed: a grant was read from the migration that created it and reported as an open path to data.
A migration dated 66 days later had already revoked it. The finding was researched carefully,
quoted accurately and wrong, because the search stopped at the first file that mentioned the object.

`01-inventory/INV-migrations.md` exists for exactly this. It carries a per-object ledger —
create, alter, enable, disable, grant, revoke, drop, in filename order, with the resulting final
state — so the check is a lookup rather than a fresh grep each time. Use it, and state the final
state you relied on. Where you grep instead, grep by object name across the whole migration
directory, not by statement type.

The inverse error costs just as much: a control that a later migration *added* makes a "Not met"
wrong. The rule is symmetric — read the object's whole history, then decide.

### Absent controls need a wider evidence range than present ones

When the finding is that a control is **absent** at a site, the evidence range must include the
enclosing function's full span, or explicitly note the nearest invocation of that control and how
far away it is.

A claim that something is present is proved by one line. A claim that something is absent is a
claim about a region, and it is only as strong as the region you looked at. A range drawn tightly
around the sink proves nothing about the four lines above it.

Observed: a finding reported a prompt fence as missing at two call sites. The fence is invoked two
lines above each of them. The evidence range had been drawn tightly around the sink — precise,
correctly quoted, and excluding the very code that refuted the finding.

The same rule turns sibling call sites into evidence rather than a coincidence. Where a shared sink
has six call sites and five of them are guarded, the sixth is a strong finding *because* the
comparison was made; cite all six. Where you cannot widen the range far enough to be sure — the
guard could be in a decorator, a middleware, a base class, a route registration — say
"Undetermined" and name what would settle it.

Where the run built a code atlas, this rule is why its entries are whole enclosing functions rather
than the matched lines, and why each one states the file's total length. They are still only that:
`references/code-atlas.md` sets out when an absence claim needs more than one entry can give, and
re-reading the source is always permitted.

### Documentation is not evidence

A finding cites implementation `path:line`. A design note, README, ADR, changelog or code comment
may be cited **only alongside the code that confirms it**, and never in place of it.

Documentation records what someone intended at the time they wrote it. The gap between that and the
code is a substantial fraction of what a security review is for, so treating the document as
evidence of the code discards the finding before looking for it.

Where a document states an invariant — "all admin routes go through the gate", "uploads are
always scanned" — and you rely on that invariant, **quote the invariant's own scoping sentence**.
Stated invariants are routinely narrower than their headline: the sentence two lines down says
"in the v2 API", or "for authenticated users", or "except for the internal callers". Quoting only
the headline turns a scoped claim into an unscoped one, and the report then asserts something the
project never said.

**The rule reaches past the repository.** A design note saying "there is no CI" is documentation
about the platform, and the platform answers for itself: `gh workflow list`, `gh pr checks`, the
branch-protection API. Settling it from an absent `.github/workflows` plus a sentence in a design
document can miss both a check that runs on every pull request and a default branch with no
protection rule, which makes even the checks that run advisory. Querying platform metadata is
read-only and is not live testing; `orchestration.md`, "Read-only is not repo-only", sets out which
queries are in scope and what to record when one cannot run.

### Scanner output is a lead; scanner silence is not evidence

A scanner's hits are candidate locations. The finding is written from the code at those locations,
never from the report — that half is the standing rule that tool output is input requiring code
confirmation. The other half has to be stated separately because it makes no noise: **a scanner
finding nothing is not evidence that there is nothing.** It reports what its rules matched. Silence
is a fact about the rule set.

This is the rule above it wearing different clothes. Documentation is an artefact *about* the code,
written by someone who intended something at the time. A scan report is an artefact *about* the
code, produced by a rule set that covers some of it. Citing either in place of the code is trusting
a description over the thing described, and in both cases the gap between the two is a substantial
part of what the review exists to find.

In practice:

- **Never record a control Met, or a class clean, because a scan produced nothing.** Where a scan is
  the only basis, the result is Undetermined; name the tool, and name what it does not cover.
- **A tool-derived negative claim inherits the tool's scope, not the tree's.** `finding-schema.md`
  requires `negative_claim_scope` to state the command and the paths searched, and for these claims
  that means the invocation actually used. `detect_tools.sh` runs `trufflehog filesystem`, which
  walks the working tree and not the git history, so no run of it supports "no credentials in
  history". The same applies to `trivy fs`, which reads the tree and not the image the build
  produces.
- **A hit the code refutes is a withdrawal with a reason**, and belongs in the candidate ledger like
  any other refuted candidate. Dropping it silently loses the fact that the tool was wrong here,
  which is worth knowing on the next run.

**Provenance, stated honestly.** The three rules above are each traced to a specific wrong answer.
This one is not: the first run detected zero of seven tools, so nothing it produced was ever tested
against a scanner's silence. What that run did get right is the shape — its coverage report recorded
that a pattern-matched secret search is weaker than a clean `gitleaks` run, rather than reporting the
tree as clean. The rule is written now because the first run that *does* have tooling is the one at
risk, and the failure it prevents — a review quietly reducing its standard to whatever the scanners
cover — would be invisible in exactly the way the other three were.

## Disproportionate attention

These six get more scrutiny than the others, because they are where static review most often fails
by omission rather than by error.

### Authorisation (V8) — enumerate, do not sample

Build an explicit table of every route, resolver, handler and job, and for each record: the
authentication requirement, the role/permission check, and — critically — whether an **object-level
ownership check** exists.

Missing object-level authorisation (IDOR / BOLA) is the most common critical finding in real
applications and the least likely to be caught by any tool, because the code looks correct: it
authenticates, it checks a role, and then it fetches by an ID supplied by the caller without asking
whether the caller owns that object. A role check is not an ownership check. Mark each route
individually; do not generalise from a sample.

Where authorisation is enforced in the data layer rather than at the route, this table has a second
half — see the next section. A rule that admits the right *records* can still hand back every
*field* on them, and no enumeration of rules will show it.

Include the table in `03-control-review.md`. It is one of the most reusable artifacts the review
produces.

### Record-level access control — what rides along on an admitted record

Wherever access is decided per *record*, a second question has to be asked separately, because the
access-control model cannot answer it about itself: **what fields ride along on a record it
admits?**

The general form first, because this is not a Postgres problem. A predicate that decides admission
per record — a row-level security policy, a document- or collection-level rule, an object ACL, a
`@PreAuthorize` on a repository method, a type-level rule in a GraphQL schema, a tenant filter
applied in a base class, a bucket policy over an object — says which *records* a caller may have.
It says nothing about which *attributes* of an admitted record it may have. Field-level control is
a separate mechanism — column `GRANT`/`REVOKE`, a view or projection, a serialiser allow-list, a
per-field resolver guard — it is usually absent, and its absence is silent: nothing errors, nothing
logs, and the record simply arrives whole.

So for every record type an untrusted or low-privilege caller can read, **enumerate the fields** and
state per field whether that caller should have it. Name the field-level mechanism where one exists;
where none does, record that absence explicitly as a finding-grade fact rather than leaving it
unsaid.

**"Which rules are too permissive?" and "what does an admitted record carry?" are different
questions, and only the first is a search.** The first has a shape a query can match — an
unconditional predicate, a wildcard principal, a missing filter — so it feels exhaustive when it
finishes. The second has no defective object to find, which is precisely why no enumeration of rules
will ever produce it.

Illustrated in Postgres/PostgREST. A review can enumerate every policy with an unconditional
`using (true)`, clear the public-by-design tables and file the rest, and feel complete. The defect it
cannot find has the opposite shape: a table whose row policy is *correct* —
`using (published = true)` — but which carries a column of internal data that is served to the
anonymous role alongside every published row. A function the anonymous role can execute, and whose
answers leak what it should not, is the same gap seen from the function side rather than the table
side.

Such a gap survives a careful review because of ownership, not effort. An authorisation chapter can
frame row-level security as defence-in-depth behind an RLS-bypassing service-role client — true,
and well argued — and never ask what the **anonymous** role can reach. If nobody owns that
question, nobody walks it. `plan_run.py` now names an owner: `anon-reachable-surface` is a first-class
artefact owned by V8 — every table, column, view, function and RPC the public credential reaches,
and what each exposes — and V14 classifies the fields on it. Any application with a public or
low-privilege credential that reaches data directly needs that artefact, whatever the technology
underneath.

### Injection (V1, V2, V5)

Trace tainted input from each entry point to each sink: raw SQL and ORM escape hatches, template
rendering, command execution, deserialisation, path construction, LDAP, XPath, NoSQL query
operators, and any `eval`-equivalent. Note where the framework's default protection has been bypassed
— `raw()`, `mark_safe`, `dangerouslySetInnerHTML`, string-concatenated queries, `shell=True`.

### Software supply chain (A03:2025)

Lockfile present and committed? Dependencies pinned or floating? CI actions pinned to a SHA or to a
mutable tag? Any `postinstall`/`prepare` scripts in dependencies? Names vulnerable to typosquatting
or dependency confusion — particularly internal package names resolvable from a public registry? Is
there build provenance or artifact signing? Are base container images pinned by digest?

This is new in the 2025 Top 10 and is routinely skipped by reviewers working from the 2021 list.

### Secrets

Hardcoded credentials, keys in CI configuration, `.env` files committed to VCS, secrets that reach
client-side bundles, secrets written to logs or error messages, and credentials in container images
or IaC. Check git history if `gitleaks` is available — a rotated secret still in history is a
finding, and a non-rotated one is a P0.

### Exceptional conditions (A10:2025) and logging (A09:2025)

Fail-open error paths — does a failed authorisation check throw and get swallowed by a broad
`except`/`catch` that then proceeds? Are exceptions around security decisions caught and ignored?
Do error handlers leak stack traces, SQL, internal hostnames or object state? Are there
partial-failure states that leave data inconsistent or a transaction half-applied?

This is not a unit of its own. Looked for on its own it produces candidates from the shape of a
`catch` block rather than from a trace, which is how a review generates volume without generating
findings. It is instead checked from where the answer is visible: the V1/V5 taint trace records
whether the guard at each sink it reaches can be swallowed or defaulted past, and V13 records every
configuration value, secret or feature flag whose absence resolves to a permissive default instead
of failing closed. Both cite `path:line` for the catch or the default itself.

For logging: are security-relevant events recorded at all (authentication success and failure,
authorisation denial, privilege change, data export)? Are logs tamper-evident? Is sensitive data
being written into them? A09 was renamed in 2025 to include *alerting* — logging that nothing reads
is not a control.

## Chapter applicability

| Chapter | Skip when |
|---|---|
| V3 Web Frontend Security | No browser-delivered UI |
| V4 API and Web Service | No API surface |
| V5 File Handling | No file upload, download or path construction from input |
| V9 Self-contained Tokens | No JWT/PASETO or similar |
| V10 OAuth and OIDC | No interactive flow — see below |
| V17 WebRTC | No real-time media |

Every other chapter applies to essentially every application. Record a reason if you skip one.

V10 needs an **interactive** flow: an authorization-code or implicit grant with a user-facing
redirect, consent screen or PKCE exchange. A service-account or `client_credentials` grant is not
one. It has no user, no redirect URI and no state parameter, so flow selection, PKCE, redirect URI
validation and state handling have nothing to attach to — the chapter is N/A and the token itself
is reviewed under V9. Skipping it on that basis is a one-line reason, not a gap.

V15 Secure Coding and Architecture has no unit of its own; see the A10 note above for where its two
checks are carried out.

## Tooling

`scripts/detect_tools.sh` probes for and runs whatever is already installed — semgrep, gitleaks,
trufflehog, osv-scanner, trivy, `npm audit`, `pip-audit`, `govulncheck`, `cargo audit`,
`bundler-audit`, checkov — and installs nothing, ever. Raw output lands in `<run_dir>/tool-output/`,
and `tools-detected.json` records what was present and what was absent. It excludes the audit's own
`security-audit/` directory from every scan by path, so no scanner reports the previous report; see
`orchestration.md`, "Read scope versus analysis scope".

Treat all of it as **input requiring code confirmation**. A dependency CVE is not a finding until
you have established that the vulnerable code path is reachable from this application — reachability
is the difference between a P0 and a P3, and no scanner here determines it for you except
`govulncheck`, and only for Go. Where a finding originated from tooling, record which tool and what
you independently confirmed.

### Confirm and enumerate

A chapter runs in **`confirm`** mode for a class of issue when a scanner covering that class produced
output, and in **`enumerate`** mode when none did. `orchestration.md` sets out how the mode is
decided and where it is recorded.

What matters at the chapter level is that **confirm is not a lighter standard**. The scanner's hits
are a starting set, not the set; the fourth evidence rule above says why its silence proves nothing;
and everything in the middle column below remains the unit's own work whether or not the tool ran.
With nothing installed every class is `enumerate`, which is what the first run did throughout — 25
valid findings, no tooling.

### What each tool does not cover

The middle column is what a confirm-mode unit still owns. The right-hand column is what the tool's
absence costs, in the wording `references/toolchain.md` takes from the first run's own coverage
table.

| Tool, as `detect_tools.sh` invokes it | The unit still owns | Absence costs |
|---|---|---|
| `semgrep --config=auto` | Object-level authorisation — no rule knows which object belongs to whom. Business logic. Flows through dynamic dispatch, DI containers and framework magic. Languages the auto ruleset has no rules for. Configuration semantics. A sink with no hit means no rule matched it. | No independent corroboration of the taint tracing. A missed sink would not be caught twice. |
| `gitleaks detect --source .` | Untracked and uncommitted files — this reads git patches, so a local `.env` that was never committed is not in the output. Secrets that appear only in a built artifact or a client bundle. Values with no rule and insufficient entropy. Whether anything found is still live. | The git-history search stays pattern-matched, not entropy-based; a high-entropy secret not matching a known prefix would be missed. |
| `trufflehog filesystem .` | **Git history** — the `filesystem` source walks the working tree only, so a rotated secret still present in an old commit is not in this output. Credential types with no verifier. | As gitleaks, and with no answer to the question that decides the band: is the credential still valid? |
| `osv-scanner -r .` | Reachability, always. Typosquats and dependency-confusion exposure, which are questions about a name's resolution rather than about a CVE. Install and prepare scripts. Malicious packages with no advisory. Unpinned CI actions. | No known-vulnerability data at all across the resolved package set. |
| `trivy fs --scanners vuln,misconfig,secret` | **The built image** — `fs` reads the tree, not the image the Dockerfile produces, so base-image CVEs are not in this output whether or not trivy ran. Runtime configuration not expressed in files. | Base images unassessed for known vulnerabilities. |
| `npm audit --json` | Reachability. Non-npm ecosystems. Anything the advisory database has not published. It resolves against the tree it finds, which is not the repository's lockfile when `node_modules` is stale or absent — and see the Windows PATH trap in `toolchain.md`. | As osv-scanner. Needs Node. |
| `pip-audit`, `cargo audit`, `bundler-audit` | Reachability and supply-chain posture, per ecosystem, on the same terms as osv-scanner. | As osv-scanner, for that ecosystem. |
| `govulncheck ./...` | Less than the others: this is the one scanner in the set that reports symbol-level reachability, and only for Go. It still says nothing about pinning, provenance or install scripts. | As osv-scanner, for Go. |
| `checkov -d .` | Application-level configuration. Anything outside IaC files. Deploy-time environment wiring. Platform settings held in a dashboard rather than in the repository. | Minimal on a surface of one Dockerfile and one `railway.json`, both read manually. Substantial on any repo with real Terraform, CloudFormation or Kubernetes manifests. |

Tools that were absent are recorded in `tools-detected.json` and must be listed in the coverage
report, so thin coverage is visible rather than silent. So must the mode each chapter ran in: a
clean chapter that had a second opinion and a clean chapter that had none are different facts about
the review, and only one of them is worth much.
