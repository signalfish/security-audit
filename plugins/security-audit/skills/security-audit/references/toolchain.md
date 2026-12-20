# Toolchain provisioning

`scripts/setup_toolchain.sh` installs the tools `scripts/detect_tools.sh` probes for. It is run by
an operator, once, **outside any audit**. Nothing in the review process invokes it, and nothing in
the review process may.

The first real run of this skill detected **zero of seven** tools. What that cost is recorded below
and is not hypothetical: it is quoted from that run's own coverage report.

## Why provisioning is separate, and must stay separate

Two independent reasons, either of which is sufficient.

**A review that mutates the machine cannot claim to be read-only.** The skill's operating
constraints state that the only files a run creates are inside `security-audit/<date>/`. That claim
is what lets a reader trust that the report describes the repository rather than a repository the
review disturbed. An audit that installs six binaries, a Python venv tree and a Node runtime has
changed the `$PATH`, the lockfile resolution, possibly the contents of the working tree, and has
done so in the middle of forming conclusions about that working tree. The constraint is not
bureaucratic tidiness; it is what makes the output falsifiable.

**Installing packages mid-audit adds supply-chain exposure at the exact moment supply chain is being
assessed.** A03:2025 Software Supply Chain Failures is one of the two categories most often
under-reviewed, and this skill gives it disproportionate attention. Fetching and executing several
hundred megabytes of third-party code — pipx resolving transitive dependencies, a release tarball,
an installer script — while writing the section that assesses exactly that risk is not a defensible
posture. If a provisioning step were compromised, the audit would be the last place it surfaced.

So the division is: `setup_toolchain.sh` mutates and never audits; `detect_tools.sh` audits and
never mutates. `detect_tools.sh` records what was absent and points at the setup script in its
stderr and in the `remediation` field of `tools-detected.json`. It does not run it.

**Missing tooling stops the run (since 2.7.0).** This reverses the earlier rule that missing
tooling was a coverage fact, not a blocker: on the operator's instruction after the 2026-10-15
run, every applicable scanner must be installed and must execute, unless the operator waives a
named tool for that run. The manual fallback below still describes what a unit does when a
waived or `ok-nothing-to-scan` tool leaves its ground uncovered.

## What each tool contributes, and what its absence costs

The right-hand column is the wording from the first run's coverage table, where all seven were
absent and coverage was therefore entirely manual.

| Tool | Contributes | What its absence cost |
|---|---|---|
| `semgrep` | SAST; pattern and dataflow rules across the tree | No independent corroboration of the taint tracing. A missed sink would not be caught twice. |
| `gitleaks` | Secret scanning including full git history | The git-history search was **pattern-matched, not entropy-based**. A high-entropy secret not matching a known prefix would have been missed. The clean result is weaker than a clean `gitleaks` run. |
| `trufflehog` | Secret scanning plus live-credential verification | As above, and with no answer to the question that decides the band: is the credential still valid? |
| `osv-scanner` | Dependency CVEs from the OSV database | **No known-vulnerability data at all** across 620 resolved packages. |
| `trivy` | Container image and dependency scanning, misconfiguration | Base images unassessed for known vulnerabilities. |
| `npm audit` | Dependency CVEs from the npm advisory database | As `osv-scanner`. Needs Node and an npm lockfile. |
| `checkov` | IaC misconfiguration scanning | Minimal on a surface of one Dockerfile and one `railway.json`, both read manually. Substantial on any repo with real Terraform, CloudFormation or Kubernetes manifests. |

The dependency line is the one that matters most. The supply-chain review can assess *posture* —
pinning, integrity, provenance, blast radius — from the manifests alone, and did. It cannot assert
CVE identifiers without data, and did not. A project with 620 resolved packages and no automated
scanning could hold a known vulnerable version and a manual review would not see it. That was
recorded as the most consequential coverage gap after the no-live-testing constraint.

Two tools reduce a specific and recurring failure mode rather than adding breadth. `semgrep` gives
the taint trace a second opinion, and the value of a second opinion is precisely that it disagrees
sometimes. `trufflehog`'s verification step converts "this looks like a credential" into "this
credential works", which is the difference between a P2 and a P0.

None of this changes the standing rule: **tool output is input requiring code confirmation.** A
dependency CVE is not a finding until the vulnerable path is shown reachable from this application.
Installing the tools raises the ceiling on coverage; it does not lower the evidence bar.

### Runtimes are optional and separately gated

`--with-runtimes` adds Node LTS with npm, and optionally bun and deno. They are not security tools
and most audits do not need them. They matter when the project's own checks are themselves in
scope. In the first run the environment had no Node, bun or deno, so `bun run lint`,
`tsc --noEmit`, `test:lib` and `check:edge` could not be run at all. That bore directly on F-007,
whose substance is that the project defines those checks and no CI invokes any of them: the review
could not establish that they currently pass either, and had to say so.

If a finding in the report turns on whether the project's own gates are green, install the runtimes.
Otherwise do not: they are the largest, least security-relevant part of the install.

The three runtime installers are also the ones that leave their own work unreachable — see the next
section, which is the reason `setup_toolchain.sh` symlinks them into `~/.local/bin` rather than
trusting what they write to a shell rc file.

## When a scanner applies, and what the probe records

`preflight.py` requires, and `detect_tools.sh` runs, each manifest scanner only where the file it
actually reads exists **at the repository root**. The two lists are kept in step by a test.

| Scanner | Applies when the root has | Run as |
|---|---|---|
| `npm audit` | `package-lock.json` or `npm-shrinkwrap.json` | `npm audit --json` |
| `pip-audit` | `requirements.txt` | `pip-audit -r <file> --no-deps --disable-pip --format json`, where `<file>` is a lock compiled from `requirements.txt` if one exists, else `requirements.txt` |
| `govulncheck` | `go.mod` | `govulncheck -json ./...` |
| `cargo audit` | `Cargo.lock` | `cargo audit --json` |
| `bundler-audit` | `Gemfile.lock` | `bundle-audit check` |

The rest (`semgrep`, `gitleaks`, `trufflehog`, `osv-scanner`, `trivy`, `checkov`) always apply.

- **`npm audit` reads the lockfile, never `package.json`.** Without one it writes an `ENOLOCK`
  error object and exits 1, which used to be recorded as `ok-nonzero-exit`: a clean scan that
  never happened. yarn, pnpm and bun lockfiles are read by `osv-scanner`. An `"error"` object in
  npm audit's output is recorded as `failed` whatever the exit status.
- **`pip-audit` with no `-r` audits its own environment** — the venv pipx installed it into — and
  says nothing about the project. It is pointed at `requirements.txt`, with `--no-deps` and
  `--disable-pip` so that pip never resolves, downloads or builds a package: building runs
  third-party code, in the middle of a read-only audit. That only works for a fully pinned file
  (`name==version` throughout). Where `requirements.txt` holds ranges, a root file whose
  `pip-compile` or `uv pip compile` header has `requirements.txt` as its only input file
  (commonly `requirements.lock`) is read instead: it is the exact list that gets installed,
  transitive dependencies included. Only the header is trusted, never the file name; a file
  given as the value of a constraint, output or override flag is not an input; and if several
  files qualify and none is `requirements.lock`, none is chosen. A pinned `requirements.txt` is
  always read itself, because a lock beside it may be stale. With no usable file, the result is
  `failed-unpinned`. `pyproject.toml` alone no
  longer makes `pip-audit` applicable: Python lockfiles (`poetry.lock`, `uv.lock`,
  `Pipfile.lock`, `pdm.lock`) are `osv-scanner`'s.
- **`cargo audit` reads `Cargo.lock`**, not `Cargo.toml`.
- **Only `osv-scanner -r` looks below the root.** Preflight warns, without stopping, when
  manifests exist in subdirectories (it names up to ten) and when a `package.json` has no lockfile
  at or above it, so dependency versions are unresolved. Both belong in
  `06-coverage-and-limitations.md`.

Each scanner is bounded at 900 seconds (`SECURITY_AUDIT_SCAN_TIMEOUT` overrides it) by
`timeout`, else `gtimeout` (Homebrew coreutils), else a `perl` `alarm` fallback, since macOS has
no `timeout` and every scanner used to exit 127 there. With none of the three the scanners run
unbounded and the probe prints a note saying so.

The statuses `tools-detected.json` records for each scanner that was run:

| Status | Meaning | Counted as |
|---|---|---|
| `ok` | Exited 0. | Ran |
| `ok-nonzero-exit` | Exited non-zero with output: the scanner found something. Not used for semgrep, which exits 0 with findings unless `--error` is given, so any other status from it is `failed`. | Ran |
| `ok-nothing-to-scan` | `osv-scanner` exited 128: no package sources found. True and clean, but no package was checked, and a `NOTE` line says so. | Ran |
| `failed` | Exited non-zero with no output; semgrep exited non-zero; or npm audit returned an error object. | Failed — exit 4 |
| `failed-network` | A refusal in stderr named a host the scan needed. | Failed — exit 4 |
| `failed-timeout` | Killed at the time limit (exit 124). | Failed — exit 4 |
| `failed-unpinned` | `pip-audit` refused its input: an unpinned `requirements.txt` with no single lock compiled from it, or that lock (named in `pip_audit_input`) holding an entry it will not take as pinned. `osv-scanner` covers the manifests; the operator may waive `pip-audit`. | Failed — exit 4 |

`detect_tools.sh` exits 0 when every applicable scanner ran, 2 when it could not start (no run
directory, or the repository root cannot be entered), 3 in a Windows shell, and 4 when any
applicable scanner was absent or failed.

## "Installed" and "reachable" are different claims

The audit runs every command through a **non-interactive shell** — `bash -c '…'`. A non-interactive
shell reads no rc file, and Ubuntu's `~/.bashrc` says so in its opening lines:

```sh
case $- in
    *i*) ;;
      *) return;;
esac
```

That `return` fires before anything an installer appended further down the file. A `PATH` line in
`~/.bashrc` is therefore invisible to the audit even when your own terminal finds the tool without
complaint. `bash -lc` is not a substitute check either: a login shell reads `~/.profile`, and the
audit does not run one.

This produced a quiet failure on a WSL2 Ubuntu aarch64 host on 2026-08-20. Every runtime was on
disk — `~/.nvm/versions/node/v24.19.0/bin`, `~/.bun/bin`, `~/.deno/bin` were all populated — and
`grep -n 'nvm\|\.bun\|\.deno' ~/.bashrc` returned nothing at all: none of the three installers had
written a `PATH` line, and nvm was explicitly told not to (`PROFILE=/dev/null`, because a
provisioning script has no business rewriting an operator's shell configuration). So `bash -c
'which npm bun deno'` found nothing. The six security tools worked, and only because Ubuntu's
stock `~/.profile` already puts `~/.local/bin` on the exported `PATH`.

Worse than the unreachability was the reporting. The script had probed `~/.nvm/versions/node/*/bin`
directly, found `node`, and printed `node installed 24.19.0` in its summary — four lines after
logging `WARNING: nvm install 24.19.0 failed`. An audit whose entire purpose is to say plainly what
it did and did not check had overstated its own coverage, and the operator had no reason to doubt
it. **Reporting a tool installed when it is unreachable is worse than reporting it missing**:
missing is actionable, and a false "installed" means the audit silently runs without the tool while
the coverage report claims otherwise.

### What the script does about it

**It links the binaries into the prefix.** After installing, `node`, `npm`, `npx`, `corepack`,
`bun`, `bunx` and `deno` are symlinked into `--prefix` (default `~/.local/bin`), which Ubuntu's
`~/.profile` exports and every child process inherits. The nvm path is resolved to the newest
installed version rather than assumed from the pinned constant, since nvm resolves aliases and an
older tree may still be present. Only tools a non-interactive shell cannot already resolve are
linked, so an nvm Node cannot quietly shadow a system one the operator meant to use, and an
existing non-symlink at the destination is left alone rather than overwritten.

`npm`, `npx` and `corepack` are themselves symlinks inside nvm's tree, pointing at
`../lib/node_modules/…` scripts whose shebang is `#!/usr/bin/env node`. The symlink chain resolves
fine, but the script at the end of it still needs `node` on `PATH` to run at all — which is why
`node` is linked too and why nothing is believed until it has actually been executed.

**It verifies before it reports.** A tool counts as installed only if `bash -c 'command -v <tool>'`
resolves it *and* its version probe exits zero. Nothing is inferred from a file existing at a known
path. The statuses that result:

| Status | Meaning |
|---|---|
| `present` / `installed` / `upgraded` | A non-interactive shell ran it and it answered. This is the only claim of coverage. |
| `installed-after-error` | It runs now, but a step in this same run logged a failure for it. Both facts are printed, with the logged message, because a later success explains an earlier warning rather than retracting it — and the version you got may not be the version that was asked for. |
| `installed-not-on-path` | On disk, but no non-interactive shell resolves it. Counted as missing, because that is what it is to the audit. The directory is named in the PATH block. |
| `probe-failed` | Reachable, but `--version` failed or timed out. Also counted as missing. A tool that hangs on `--version` will hang the audit. |
| `MISSING` | Not found anywhere. |
| `failed` | The install step failed and produced nothing runnable. |

**It states the PATH requirement explicitly.** If the prefix is not on `PATH` in a non-interactive
shell, the run ends with an `ACTION REQUIRED -- PATH` block giving the exact line and the file to
put it in:

```bash
export PATH="$HOME/.local/bin:$PATH"     # in ~/.profile, NOT ~/.bashrc
```

Then log out and back in — on WSL, `wsl --shutdown` from Windows and reopen the distro — and re-run
`--check`. `~/.profile` is the right file because a login shell reads it once and *exports* the
result, which every descendant process inherits, interactive or not. Note that Ubuntu's stock
`~/.profile` adds `~/.local/bin` only `if [ -d … ]`, evaluated at login: if that directory did not
exist when you last logged in, a fresh login is the entire fix.

## The WSL and Windows path trap

The expected setup is Claude Code running in WSL Ubuntu against a checkout on the Windows
filesystem. Two distinct problems follow, and only one of them is obvious.

### PATH shadowing through Windows interop

WSL enables interop by default, which appends the Windows `PATH` to the Linux one. A Windows Node
installation ships **extensionless `npm` and `npx` shell scripts** alongside `node.exe`, so
`command -v npm` inside WSL can resolve to `/mnt/c/Program Files/nodejs/npm`. That script then
executes `node.exe` — a Windows binary — against Linux paths.

It half-works, and half-working is worse than failing. Module resolution walks the Windows tree,
path separators differ, output is written with CRLF, and exit codes do not always propagate. A
`tsc --noEmit` that appears to pass may have checked something other than what you think, and an
`npm audit` may have resolved a different tree than the one in the repository. Nothing announces
this; you get plausible output.

There are two shapes of the problem and `setup_toolchain.sh --check` reports them separately:

- **Shadowing** — a Windows binary appears earlier on `PATH` than a Linux one that also exists.
- **Windows-only** — the tool resolves *exclusively* to a Windows binary because no Linux
  equivalent is installed. This is the common case, and the one the first run hit: Node was
  installed on Windows and absent from WSL, so any invocation would have crossed the boundary.

Fix it before auditing. The durable fix is to disable PATH interop, in `/etc/wsl.conf` (requires
root), followed by `wsl --shutdown` from Windows:

```ini
[interop]
appendWindowsPath = false
```

The per-shell alternative is to put the Linux locations first in `PATH`. It works and it has to be
re-asserted in every shell, including the ones Claude Code spawns, which is why it is the weaker
option.

`setup_toolchain.sh` reads `[automount] root` from `/etc/wsl.conf` rather than assuming `/mnt`, so a
relocated mount point does not silently defeat the check.

### The checkout itself living on `/mnt/c`

Reading the repository across the 9p bridge is supported and slow — a repo-wide scan can take an
order of magnitude longer than the same tree under `$HOME`. More importantly for a security review,
Windows paths carry no POSIX mode bits, so **any finding about file permissions read from `/mnt/c`
is not trustworthy**. If a chapter turns on file modes, clone into the Linux filesystem and review
that copy, noting in the coverage report which tree was read.

## `node_modules`, library contracts, and a decision that is yours

In the first run `node_modules` was absent from disk and installing was not permitted. Two findings
turned on a library's contract that could not therefore be read, and both were recorded as
**Undetermined** rather than assumed:

- `resend@6.12.4`'s declared `Webhooks.verify` return type (F-021). The call site invokes it
  without `await` and discards the result; whether that leaves the signature check operative at
  all depends on the library's contract. The finding is capped at Medium confidence for that
  reason alone.
- TanStack Start's production error serialisation (F-010), which decides the practical severity of
  raw driver error text reaching anonymous callers.

"Undetermined" is the correct result there and the skill treats it as a legitimate outcome. But two
Undetermined findings is a real cost, and it is avoidable.

**The trade-off, stated plainly.** Running the project's install (`bun install`, `npm ci`) before an
audit makes library internals readable, and dependency scanners markedly more accurate — `npm audit`
and `osv-scanner` both give better answers against a resolved tree than against a manifest. It also
means the audit is assessing a tree that the install just mutated, and that the install itself
executed whatever `postinstall` and `prepare` scripts the dependency graph contains. On a review
that is partly *about* those scripts, that is not a neutral act.

Neither answer is correct in general. What is not acceptable is doing it silently. If you install
dependencies before a run, record it in the coverage report: which command, at which commit, and
that the tree was mutated before it was read. If you do not, expect library-contract questions to
come back Undetermined and accept that as the price.

The one thing the audit itself must not do is make this decision on its own. It has no mandate to
install, and `detect_tools.sh` will not.

## Trust model for what gets installed

Worth understanding before running the script, because the guarantee is narrower than "checksummed".

Every version is pinned in a single block at the top of `setup_toolchain.sh`. Every GitHub-release
download is verified against the checksums file the project publishes alongside that release, at the
same pinned tag. That detects corruption in transit and a tampered CDN object. It **does not** detect
a compromised upstream release, because the artifact and its checksums file share an origin: an
attacker who can replace one can replace the other.

A digest recorded out-of-band is the only real pin. The `PIN_SHA256_*` variables exist for that and
ship **empty on purpose** — a fabricated digest is worse than none, because it looks like
verification. After a successful run the script prints the SHA-256 of everything it downloaded;
confirm those against the project's release page or a second machine on a different network, paste
them into the block, and subsequent runs are genuinely pinned.

Two exceptions are called out rather than papered over:

- **`bun` and `deno`** publish no supported install path other than their own installer scripts, and
  no checksum for those scripts. The script downloads each installer to disk first, reports its size
  and digest, and passes the pinned runtime version to it — so what executes is inspectable and the
  runtime version is fixed. The installer's own contents cannot be verified against anything. That
  gap is why both are optional and behind `--with-runtimes`.
- **`nvm`** likewise publishes no checksum for `install.sh`. It is fetched from a pinned tag rather
  than a branch, so the content is at least immutable.

Nothing is ever piped from a URL straight into a shell.

`sudo` is never invoked silently. The script works out in advance whether root is needed — in
practice only to bootstrap `pipx` on a machine with neither `pipx` nor `pip` — names the exact
commands, and fails before touching anything if root is unavailable, rather than stalling on a
password prompt halfway through. Everything else installs into `$HOME`.

### Three environment traps the script handles

**Ubuntu 22.04's `python3-pipx` is pipx 1.0.0**, which can exit 0 after creating a venv without
linking the application onto `PATH`. Observed with `checkov`: `pipx install` reported success and
`checkov` did not exist. The script detects a pipx older than 1.2, replaces it user-locally from
PyPI, and verifies after every install that the tool actually runs rather than trusting the exit
code.

**`nvm install` fails when a `PREFIX` variable is set.** nvm's `nvm_die_on_prefix()` refuses to
continue if `PREFIX`, `npm_config_prefix` or `NPM_CONFIG_PREFIX` is set to anything outside
`$NVM_DIR`, because npm reads `$PREFIX` and would install globals somewhere nvm does not manage. It
tests `${PREFIX-}` as a *shell* parameter, not an environment variable, and `nvm.sh` is sourced
into the calling shell — so `setup_toolchain.sh`'s own `--prefix` variable (default
`~/.local/bin`) tripped it. The check runs inside `nvm use`, which `nvm install` reaches only after
the tarball is unpacked, so the failure arrives with Node fully installed on disk: exactly the
"`nvm install 24.19.0 failed`" seen beside a populated `~/.nvm/versions/node/v24.19.0/bin`. The
script now runs nvm in a subshell with those three variables unset, and with `-u` and `pipefail`
off (nvm is not written for either), and shows the installer's own output when it does fail rather
than discarding it.

**`semgrep --version` contacts `semgrep.dev` on startup** for a version check and metrics. Behind a
proxy that blackholes it — most corporate networks, and every air-gapped audit host — the command
hangs. With `--disable-version-check` and `SEMGREP_SEND_METRICS=off` it returns in about a second.
Every version probe in the script is bounded by a timeout and reports `unknown (probe timed out)`
distinctly from `unknown`, because a tool that hangs on `--version` will hang the audit too, and the
operator should learn that now rather than 900 seconds into a scan. A probe that times out or exits
non-zero yields `probe-failed`, not `installed`, for the same reason.

## Pre-flight checklist

Run before every audit, not just after provisioning. It changes nothing and always exits 0.

```bash
bash SKILL_DIR/scripts/setup_toolchain.sh --check
```

1. **Read the Windows PATH interop section first.** If it reports shadowing or Windows-only
   resolution, stop and fix that before anything else. Results produced through a shadowed
   toolchain are not merely wrong, they are convincingly wrong.
2. **Act on the `ACTION REQUIRED -- PATH` block if it appears.** It means a tool is on disk that
   the audit cannot run. Fix it in `~/.profile` and log out and back in; `~/.bashrc` will not do,
   for the reason given above. Then re-run `--check`.
3. **Note every tool reported MISSING**, and what the output says its absence costs. Missing tooling
   is not a reason to abandon the run. `installed-not-on-path` and `probe-failed` count as missing
   for this purpose — the tool exists, and the audit still cannot use it.
4. **Decide the `node_modules` question deliberately**, using the trade-off above, and write the
   decision down before starting rather than justifying it afterwards.
5. **Record the result.** Whatever is absent at audit time must appear in
   `06-coverage-and-limitations.md`, whether or not it was ever installable, alongside what it cost.
   `detect_tools.sh` writes `tools-detected.json` for exactly this purpose. Thin coverage has to be
   visible; the failure mode this guards against is a confident report that never mentions it looked
   at half of what it could have.

To provision or to widen coverage afterwards:

```bash
bash SKILL_DIR/scripts/setup_toolchain.sh --dry-run          # print the plan, change nothing
bash SKILL_DIR/scripts/setup_toolchain.sh                    # the seven security tools
bash SKILL_DIR/scripts/setup_toolchain.sh --with-runtimes    # add Node LTS, bun, deno
bash SKILL_DIR/scripts/setup_toolchain.sh --upgrade          # reinstall at the pinned versions
```

The script is idempotent: anything already present is skipped and reported, and only `--upgrade`
reinstalls. A security tool that is on disk but unreachable is skipped too — reinstalling it would
change nothing, since the binary is fine and the `PATH` is not. Re-running is safe and cheap, which
is the point, and it is also how an unreachable runtime gets linked into the prefix: run it again
after fixing `PATH` and the summary tells you what the audit can now actually use.
