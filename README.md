# security-audit

A Claude Code plugin that runs a deep, standards-mapped security audit of an application codebase
and produces artifacts later runs compare against.

Assessed against OWASP Top 10:2025, ASVS 5.0 Level 2, and — where applicable — the OWASP LLM
Top 10:2026, the Agentic Top 10 and MASVS 2.1.0, with a post-quantum cryptography check against NIST
FIPS 203/204/205 and NIST IR 8547 (NSA CNSA 2.0 optional). Output is evidence-backed findings verified
against the source tree, CVSS v4.0 banding, a risk-prioritised action plan, SARIF for GitHub code
scanning, and a run-over-run delta.

This is **not** Claude Code's built-in `/security-review`, which checks the current diff for
vulnerabilities and leaves nothing behind. Use that before a push. Use this when you want a
defensible assessment of a whole codebase.

## Install

Add the marketplace once, then enable the plugin:

```
/plugin marketplace add signalfish/security-audit
/plugin install security-audit@mattpalmer-security
```

To make it available to everyone working in a given repository, commit this to that repo's
`.claude/settings.json`:

```json
{
  "extraKnownMarketplaces": {
    "mattpalmer-security": {
      "source": { "source": "github", "repo": "signalfish/security-audit" }
    }
  },
  "enabledPlugins": { "security-audit@mattpalmer-security": true }
}
```

That is a pointer, not a copy. Updating this repository updates every consumer, which is the whole
reason the plugin lives here rather than being vendored into each codebase.

Pin a version by adding `"sha": "<40-char commit>"` to the source object.

A copy of the skill in `~/.claude/skills/security-audit/` does **not** update when this repository
does. Remove it once the plugin is installed, or the old copy keeps running.

### Where it can run

The audit's first step, `scripts/preflight.py`, refuses to start anywhere else, and says why.

| Place | Works? | What it needs |
|---|---|---|
| Claude Code in a WSL, Linux or macOS terminal | Yes | The plugin, and the scanners provisioned with `setup_toolchain.sh` (below). |
| Claude Code cloud sessions — the web, and threads in a Claude project | Yes | See "Cloud sessions" below. |
| The Windows Claude app, Git Bash, Cygwin, PowerShell | **No** | Windows shells cannot run the Linux scanners. Start Claude Code inside WSL instead. |

### Cloud sessions

A cloud session does not install plugins named in a repository's `.claude/settings.json`, and does
not see `~/.claude/` on your machine. Three one-off settings make it work:

1. **The skill.** Make this repository available to the session (in a Claude project, add it to
   the project's repositories), and have the session follow
   `plugins/security-audit/skills/security-audit/SKILL.md` from its clone. The three agent
   definitions are not registered that way, so every unit runs at the session model: correct,
   but slower and more expensive.
2. **The scanners.** Create a cloud environment and paste
   `plugins/security-audit/skills/security-audit/assets/cloud-environment-setup.sh` into its
   Setup script box. It installs the same pinned versions as `setup_toolchain.sh`, verified
   against each project's published checksums, and finishes inside the setup-script cache limit.
3. **The network.** In the same environment, allow `semgrep.dev` and `api.osv.dev` under Allowed
   domains, keeping the default package-manager list. Without them semgrep fetches no rules and
   osv-scanner checks no packages — and both report that as a clean scan. Preflight checks
   both hosts and stops with this instruction if either is blocked.

### Before the first run

Provision the scanners once, on the machine that will run audits:

```bash
bash plugins/security-audit/skills/security-audit/scripts/setup_toolchain.sh --check
bash plugins/security-audit/skills/security-audit/scripts/setup_toolchain.sh --with-runtimes
```

The audit itself never installs anything. A review that mutates the machine is not read-only, and
installing packages mid-audit adds supply-chain exposure exactly where supply chain is being
assessed. Without the scanners the audit still runs and is exactly as thorough — it enumerates by
hand instead of confirming tool output — but there is no dependency CVE data and secret searching
falls back to pattern matching.

## Use

Ask for a security audit in any repository. If you do not name a mode, it runs `full` and
says so.

| Mode | Scope |
|---|---|
| `full` | Every phase across the whole codebase |
| `since-last-audit` | Files changed since the previous audit's commit, reusing its inventory and threat model |
| `diff` | Restricted to files changed since a git ref, reusing the prior inventory and threat model |

Output lands in `security-audit/<YYYY-MM-DD>/` in the repository under audit.

### What you will see during a run

First, a short readiness check: where the audit is running, which commit, and whether every
scanner works. If something is wrong it stops there and tells you what to fix, before any time
or money is spent. Next, one line naming the technology it found (for example "Python API with
a React frontend and an LLM integration"), which decides which parts of the standard are
checked. Before the expensive review starts you get a rough estimate of time and tokens. During
the run you get a one-line status at each phase and after each batch of reviewers ("phase 6 of
12, wave 2 of 5, 14 of 23 units done"). At the end, a short report: what it covered, the
findings by priority, the first fixes to make, and where the results are. If any part of the
review did not complete, the report says which part and why; it never presents a partial run as
complete. The full timeline is in `progress.md` in the run's folder.

## What is in the box

```
plugins/security-audit/
  skills/security-audit/     the audit itself: SKILL.md, references/, scripts/, assets/
  agents/                    three tiered subagents the audit dispatches
tests/                       187 tests, standard library only
.github/workflows/ci.yml     runs them on 3.9 and 3.12
CHANGELOG.md                 why each rule exists
```

Work is dispatched across three model tiers — mechanical enumeration, checklist chapter review, and
the reasoning-heavy units (authorisation modelling, taint tracing, threat modelling). Units are
gated by what the inventory actually found, dispatched in waves under a concurrency cap, and an
interrupted run resumes.

## Design principles

**Evidence or it is not a finding.** Every finding cites `path:line`, and the validator opens the
file and reads the lines back. A symbol that does not occur in the file is an error, because the
fingerprint is built from it.

**Nothing may vanish.** Every candidate finding from every unit reaches one of four dispositions.
Silent loss is the default without a ledger, and it happened.

**Under-reporting is the failure that matters.** A review that over-reports wastes time; one that
under-reports gets believed. The delta refuses to claim a finding is fixed when it cannot tell, and
self-verification begins by re-checking every Fixed classification against code.

**A previous run is prior art.** Where a finding persists, its remediation is inherited unless the
new run states why it disagrees. A run that quietly substitutes a weaker fix is not caught by any
amount of care.

**Documentation is not evidence.** A design note records intent. The gap between intent and code is
much of what a security review is for.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Report security problems privately, as described in
[SECURITY.md](SECURITY.md).

`bash tests/run_tests.sh` before pushing. Every test names the failure it protects against; add
that line when you add a test. If you relax a rule, read `CHANGELOG.md` first — each one is there
because something specific went wrong, and the entry says what.

## Licence

MIT, except for one third-party file.

`plugins/security-audit/skills/security-audit/cache/asvs-5.0.0.json` is the OWASP Application
Security Verification Standard 5.0.0 requirement catalogue, © OWASP Foundation, redistributed
unmodified as published in the [OWASP/ASVS](https://github.com/OWASP/ASVS) repository. It is
licensed under [CC BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/), not MIT, and any
copy or adaptation of it must keep that licence and attribution.
