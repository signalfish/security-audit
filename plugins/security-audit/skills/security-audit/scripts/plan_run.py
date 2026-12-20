#!/usr/bin/env python3
"""Compute the subagent dispatch plan for a security review run.

Expands the work-unit table against the feature flags observed in Phase 1, drops
units that do not apply, orders what remains by dependency and by artefact
ownership, and packs each dependency level into waves no larger than the
concurrency cap. Writes plan.json and shared-context.md into the run directory,
seeds resolved-questions.md and environment-limits.md if init_review.py did not
write them, and prints the plan wave by wave.

The plan is computed here rather than improvised by the model so that two runs
over the same repository dispatch the same units in the same order, and so that
an interrupted run can be resumed with --resume instead of restarted.

Three things that were improvised in the first real run are computed here now,
because improvising them lost work: the shared-context block every unit must
receive regardless of phase, the artefact-ownership map that stops six units
re-deriving the same cookie, and the packing of units into waves by expected
size rather than by fixed slots.

Three more are computed here because the first run paid for all of them in
tokens: the read-exclusion list, which keeps units out of the audit's own prior
output and out of generated and vendored trees; the per-unit tooling mode, which
turns a unit whose ground an installed scanner already covers from an enumeration
into a confirmation; and the code atlas the inventory units now emit, which the
chapter units read instead of opening the same hot file six times.

None of the three may change what the review concludes when the machine has no
security tooling on it. That is not a hypothetical: the first run had zero of
seven tools installed and produced 25 valid findings. Every scanner-aware brief
falls back to the full manual enumeration it replaced, and the fallback is the
default -- absent tooling costs depth and money, never correctness.

The second real run added one more, and it is an ordering property rather than a
content one: artefact ownership creates scheduling dependencies, and nothing was
modelling them. V14 and V07 were packed into the same wave; V14 was told to cite
V07's session-cookie account, found no file where the map pointed, and derived it
again -- the exact duplication ownership exists to remove. An owning unit is now a
soft dependency of every unit named as a citer of its artefact, so the owner's file
exists by the time the citer runs. Where two artefacts would order the same pair
both ways round, the cycle is broken deterministically and the plan names the unit
that re-derives.

INCREMENTAL MODE (`--mode since-last-audit`)
--------------------------------------------
Unit selection is driven by the files that changed since the PREVIOUS RUN'S recorded
SHA -- init_review.py resolves it and writes the changed set to changed-files.txt --
rather than by a branch comparison (`diff`) or by re-auditing everything (`full`).
The inventory and the threat model are reused from the previous run exactly as in
diff mode, and the reuse is stated rather than assumed.

A unit that is not dispatched has not established anything. That is the whole
difficulty of the mode, and it is why most of the code below is about recording what
was NOT done rather than what was.

THE not_reassessed CONTRACT, FOR compare_runs.py
------------------------------------------------
plan.json carries a top-level `not_reassessed` object. It exists so that the delta
can classify a finding as *not-reassessed* rather than *fixed*: a finding whose
ground no unit examined this run has not been shown to be gone, and reporting it as
fixed is the same false-reassurance failure that made the delta refuse a fixed count
across skill versions. Its shape, which is stable for consumers:

    "not_reassessed": {
      "mode":         "since-last-audit",       # the mode that produced this plan
      "rule":         "<one sentence a consumer can print verbatim>",
      "limitation":   "<the reachability limitation of incremental mode>",
      "units": [                                # unexamined ground; EMPTY on a full run
        {"id":            "V17-webrtc",
         "tier":          "sonnet",
         "phase":         "control-review",
         "output_file":   "03-control-review/V17-webrtc.md",
         "reason":        "<human sentence, e.g. requires --has-webrtc>",
         "reason_code":   "feature-absent" | "unchanged-ground" | "not-in-mode",
         "asvs_chapters": ["V17"],              # comparable to finding.asvs.chapter
         "categories":    [],                   # prefix of finding.category
         "standards":     [],                   # prefix of an extra_categories entry
         "chapter":       "V17"}                # the three above as one display string
      ],
      "not_applicable": [ ... same row shape ... ],
      "not_applicable_note": "<why those are not a coverage gap>",
      "asvs_chapters": ["V17"],   # AGGREGATE: covered by NO dispatched unit
      "categories":    [],        # AGGREGATE, same rule
      "standards":     []         # AGGREGATE, same rule
    }

Use the three AGGREGATES to classify a finding; they are the per-unit lists with
everything a dispatched unit covers subtracted out. A skipped unit's own chapter is
not evidence that nobody looked -- V01 and LLM-review overlap on injection, and
classifying an injection finding as unexamined because LLM-review was skipped would
be a false alarm in the direction of noise. The per-unit list is the audit trail for
06-coverage-and-limitations.md, which has to name what was skipped and why.

`units` IS EMPTY ON A FULL RUN, always, and a consumer may read a non-empty `units`
as evidence that the run was partial. A full run walks everything that applies to the
repository; the only units it skips are the ones a feature flag says do not apply,
and "this repository has no WebRTC" is a different claim from "nobody looked at the
WebRTC". Those go to `not_applicable`, which the coverage report should still print
-- a flag nobody set looks exactly like a chapter that does not apply, and if the
previous run carried a finding in one of those chapters it will now disappear looking
fixed.

Usage:
    python3 plan_run.py <run_dir> --stack python --stack react --has-api --has-jwt
    python3 plan_run.py <run_dir> --mode diff --concurrency 4
    python3 plan_run.py <run_dir> --mode since-last-audit
    python3 plan_run.py <run_dir> --resume
    python3 plan_run.py <run_dir> --exclude 'fixtures/**' --exclude legacy/
    python3 plan_run.py <run_dir> --no-default-excludes --repo-root /path/to/repo
    python3 plan_run.py <run_dir> --profile /elsewhere/stack-profile.json

STACK PROFILE (`--profile`, default <run_dir>/stack-profile.json when it exists)
-------------------------------------------------------------------------------
detect_stack.py writes a profile of the stack and the nine feature flags, each with
the file and line that raised it. The planner UNIONS the profile with the CLI: a
profile can add a flag or a stack, and can never remove one the orchestrator set.
An unset flag drops a chapter as not applicable, and before the profile nothing
distinguished "does not apply" from "nobody passed the flag". plan.json records
`profile_file`, `feature_sources` (each SET flag -> "cli", "profile" or "both"),
`stack_sources` (the same for stacks) and `profile_evidence` (the profile's evidence
for each flag it raised). A flag recorded as "cli" while a profile was loaded is one
the detector did not see, and the CLI summary lists those. An unreadable or malformed
profile warns and the plan is built from the CLI flags alone.

Exit codes:
    0  plan written (or, with --resume, nothing left to do)
    2  bad arguments -- run_dir missing, concurrency below 1, or a since-last-audit
       run whose changed set was never computed
    3  the work-unit table is internally inconsistent (a bug in this file)
    5  tools-detected.json was written in a different place (another shell, machine
       or home directory) or by a skill older than 2.7.0; re-run detect_tools.sh here
    70  internal error -- a defect in this script, not a finding about the
        repository; stop the run and report the message verbatim
    130 interrupted; re-run with --resume to continue
"""
from __future__ import annotations

import argparse
import fnmatch
import json
import os
import platform
import re
import socket
import subprocess
import sys
import traceback
from datetime import datetime, timezone
from pathlib import Path

# 1.2 adds read_scope, tooling and atlas to plan.json and to the shared-context
# block, and a tooling_mode field to every unit. 1.3 adds soft_dependencies (the
# artefact-ownership ordering and any cycle broken to get it), environment_limits,
# orchestrator_steps, and a citers list on every artefact. 1.4 adds the
# since-last-audit mode: the `incremental` block, the `not_reassessed` block
# documented in the module docstring, and `covers` / `change_classes` on every unit.
# 1.5 adds the stack profile: `profile_file`, `feature_sources`, `stack_sources` and
# `profile_evidence`, and `nothing_to_scan` in the tooling block.
SCHEMA_VERSION = "1.5"

SCRIPT_NAME = "plan_run.py"
PROFILE_FILE = "stack-profile.json"

SKILL_DIR = Path(__file__).resolve().parent.parent

# has_oauth and has_oauth_interactive are deliberately separate. In the first
# real run a single has_oauth flag fired on a service-account JWT grant -- a
# client_credentials exchange with no user, no redirect and no consent -- and
# dispatched a full V10 chapter that spent its whole budget establishing that
# none of V10 applies. The broad flag still means something (a delegated
# authorisation surface exists, which V09 and V06 care about), so it is kept;
# V10 is gated on the narrower signal instead. See UNITS and FLAG_HELP.
FEATURE_FLAGS = ("has_llm", "has_mobile", "has_api", "has_frontend",
                 "has_oauth", "has_oauth_interactive", "has_jwt", "has_webrtc",
                 "has_files")

FLAG_HELP = {
    "has_oauth": ("Set when any OAuth or OIDC token exchange exists at all, "
                  "including a service-account or client_credentials grant"),
    "has_oauth_interactive": (
        "Set only for an interactive flow: an authorization-code or implicit "
        "grant with a user-facing redirect, consent screen or PKCE exchange. "
        "A machine-to-machine grant is not one. Gates V10"),
}

TIERS = ("haiku", "sonnet", "opus")
PHASES = ("inventory", "control-review", "specialist")

# Tier -> subagent definition in the plugin's agents/ directory. If the definitions are not
# installed in ~/.claude/agents/, the orchestrator runs each unit itself at the
# session model: slower and more expensive, functionally the same.
AGENT_BY_TIER = {
    "haiku": "security-scout",
    "sonnet": "security-chapter-reviewer",
    "opus": "security-deep-analyst",
}

FULL, DIFF, INCREMENTAL = "full", "diff", "since-last-audit"
MODES = (FULL, DIFF, INCREMENTAL)

# `ALL_MODES` was `BOTH` while there were two. FULL_ONLY is the inventory and the
# threat model: both incremental modes reuse the previous run's copies rather than
# rebuilding them, and select_units drops the dependencies on them.
ALL_MODES = MODES
FULL_ONLY = (FULL,)

INV_DIR = "01-inventory"
CONTROL_DIR = "03-control-review"

# ---------------------------------------------------------------------------
# Change classes -- how a changed file selects a unit in since-last-audit mode
#
# A unit is dispatched when ANY class in its `change_classes` is present in the
# changed set, and skipped only when none is. The bias is deliberately towards
# dispatching: skipping a unit is not a cheaper review of its ground, it is NO
# review of its ground, and the only thing that makes that acceptable is the
# not_reassessed record saying so out loud.
#
# `source` is the fallback class and is defined by exclusion -- anything that is not
# prose, media, a dependency manifest, a migration or CI/IaC configuration. The four
# named classes exist so that a change to one of them does not drag in every chapter
# unit: a lockfile bump is a supply-chain question and not an authentication one, and
# a migration is an authorisation and data-protection question. A path can carry more
# than one class, and every class it carries counts.
SOURCE, DEPENDENCY, CI_CONFIG, MIGRATION = ("source", "dependency", "ci-config",
                                            "migration")
CHANGE_CLASSES = (SOURCE, DEPENDENCY, CI_CONFIG, MIGRATION)

CHANGE_CLASS_PATTERNS: tuple[tuple[str, tuple[str, ...]], ...] = (
    (DEPENDENCY, ("package.json", "package-lock.json", "yarn.lock", "pnpm-lock.yaml",
                  "bun.lock", "deno.lock", "deno.json", "requirements*.txt",
                  "pyproject.toml", "Pipfile", "Pipfile.lock", "poetry.lock",
                  "setup.py", "setup.cfg", "go.mod", "go.sum", "Cargo.toml",
                  "Cargo.lock", "Gemfile", "Gemfile.lock", "composer.json",
                  "composer.lock", "*.csproj", "*.gradle", "pom.xml")),
    (MIGRATION, ("*.sql", "**/migrations/**", "**/migrate/**")),
    (CI_CONFIG, (".github/**", ".gitlab-ci.yml", "azure-pipelines.yml",
                 ".circleci/**", "Jenkinsfile", "Dockerfile", "Dockerfile.*",
                 "*.dockerfile", "docker-compose*.y*ml", "*.tf", "*.tfvars",
                 "**/k8s/**", "**/helm/**", "*.env", ".env*", "*.env.example",
                 "railway.json", "vercel.json", "netlify.toml", "fly.toml",
                 "nginx.conf", "**/supabase/config.toml",
                 # A control that stopped running is a change to the build, and
                 # .gitignore is how a secret becomes committed.
                 ".gitignore", ".dockerignore", ".editorconfig",
                 ".eslintrc", ".eslintrc.*", "eslint.config.*", ".npmignore")),
)

# Registry and resolution configuration decides where a package comes from, which is
# the supply chain itself rather than a formatting preference.
CHANGE_CLASS_PATTERNS = CHANGE_CLASS_PATTERNS[:1] + (
    (DEPENDENCY, (".npmrc", ".yarnrc", ".yarnrc.yml", "bunfig.toml", "pip.conf",
                  ".pypirc", ".cargo/config.toml", ".netrc")),
) + CHANGE_CLASS_PATTERNS[1:]

# Not source, whatever else they are. A README rewrite must not dispatch V06.
PROSE_SUFFIXES = (".md", ".rst", ".txt", ".adoc")
NON_SOURCE_SUFFIXES = PROSE_SUFFIXES + (".lock",)

# Tooling, editor and VCS configuration. These carry NO class: they cannot change
# what the application does at runtime, so no chapter has anything to review in them.
#
# They are listed explicitly rather than left to the source default, because the
# default is source and the default is right -- an unrecognised .ts must dispatch the
# reasoning chapters. Falling through is what a genuinely new kind of source file
# should do. The cost of not listing these was measured: a run whose entire changed
# set was one migration, one CI workflow, .gitattributes, CLAUDE.md and
# .claude/settings.json dispatched six opus units, four of them -- injection, business
# logic, authentication, session management -- pulled in solely because a settings
# file and a .gitattributes fell through to source. Roughly $2-4 of opus to review a
# line-ending policy.
#
# The test for this list is "could a change here alter what the running application
# does, or what reaches the repository". Anything where the answer is yes belongs in
# a real class instead, and three that look like they belong here do not:
#   .npmrc / .yarnrc / bunfig.toml  -> dependency. Registry and resolution config is
#                                      the supply chain, not a preference.
#   .gitignore                      -> ci-config. Removing a line is how a secret
#                                      becomes committed.
#   .eslintrc* / .editorconfig      -> ci-config. A disabled lint rule is a control
#                                      that stopped running.
NON_DISPATCHING_PATTERNS = (
    ".gitattributes", ".gitmodules", ".mailmap", ".git-blame-ignore-revs",
    "LICENSE", "LICENSE.*", "NOTICE", "COPYING", "CODEOWNERS", ".github/CODEOWNERS",
    ".vscode/**", ".idea/**", "*.iml", ".claude/**", ".cursor/**", ".aider*",
    ".prettierrc", ".prettierrc.*", ".prettierignore", ".stylelintrc*",
    "*.code-workspace", ".DS_Store", "Thumbs.db",
)

# Same list as init_review.py's, for the same reason, applied a second time on the
# way in. init_review.py strips the audit's own output from the changed set it
# writes; this strips it again from whatever it reads, because a hand-assembled or
# hand-edited changed-files.txt must not be able to dispatch a unit off last run's
# markdown. The cost of the duplication is two lines; the cost of trusting the file
# is an incremental run that dispatches everything and calls itself incremental.
AUDIT_OUTPUT_PREFIXES = ("security-audit/", "security-review/")

CHANGED_FILES_FILE = "changed-files.txt"

# ---------------------------------------------------------------------------
# Coverage vocabulary
#
# Each unit declares what ground its findings would sit in, so that a unit which does
# not run can be reported as ground nobody examined. Three shapes, distinguished by
# their own syntax and validated in validate_table:
#
#   "V8"        an ASVS 5.0 chapter        -> compared with finding.asvs.chapter
#   "A03:2025"  an OWASP Top 10:2025 code  -> prefix of finding.category
#   "LLM:2026"  another standard           -> prefix of an extra_categories entry
#
# The inventory units and the threat model declare NOTHING, and that is a claim
# rather than an omission: a scout cannot produce a finding, so no finding can sit in
# its territory. Their absence from an incremental run is reuse of the previous run's
# facts, which the plan states separately.
ASVS_CHAPTER = re.compile(r"^V\d+$")
OWASP_CATEGORY = re.compile(r"^A\d{2}:\d{4}$")
OTHER_STANDARD = re.compile(r"^[A-Za-z][A-Za-z0-9 ]*:[\w.]+$")

# The inventory units write a code atlas here: one entry per entry point, sink and
# security-relevant configuration site, carrying the enclosing function's full source
# span so a chapter unit can read the code without opening the file. In the first run
# six units independently derived the same session cookie, five the same upload
# handler and four the same contact form, each paying the file's full read cost. The
# atlas is the one copy they share. Its file format and the consumer rules are
# specified in the reference docs; this file owns the directory, the per-entry field
# list in ATLAS_REQUIREMENT, and which units produce and consume it.
ATLAS_DIR = f"{INV_DIR}/atlas"
ATLAS_PRODUCERS = ("INV-routes", "INV-sinks", "INV-config")

# Files every unit reads before it starts, written or seeded by this script.
SHARED_CONTEXT_FILE = "shared-context.md"
RESOLVED_QUESTIONS_FILE = "resolved-questions.md"
LEDGER_FILE = "candidate-ledger.md"
MIGRATION_LEDGER = f"{INV_DIR}/INV-migrations.md"

# Written by init_review.py before the planner runs: which dependency and build trees
# a manifest implies but the disk does not have. It is in every unit's
# depends_on_files because it is the only place a unit can label the condition the
# same way twice. In run 2 three units hit an absent node_modules/ and wrote three
# different caveats about it, none of which reached the coverage report, so a reader
# could not tell a control that is missing from one that could not be seen. Seeded
# here as a stub if init_review.py did not write it, because a dependency path that
# is sometimes absent gets handled sometimes.
ENVIRONMENT_LIMITS_FILE = "environment-limits.md"

# Written by detect_tools.sh before the planner runs, if it was run at all.
TOOLS_DETECTED_FILE = "tools-detected.json"
TOOL_OUTPUT_DIR = "tool-output"

# detect_tools.sh records a non-zero exit as ok when the artifact is non-empty,
# because a scanner that found something exits non-zero. "failed" means no artifact,
# which is indistinguishable from absent for a unit that would have to read one.
TOOL_PRESENT_STATUSES = ("ok", "ok-nonzero-exit")

# A scanner that ran and found nothing in its remit -- osv-scanner with no lockfile.
# Neither present (there is no output a unit could confirm against) nor failed
# (nothing went wrong, and reporting it as "ran and produced no artifact" sent
# operators looking for a fault that did not exist).
TOOL_NOTHING_TO_SCAN_STATUS = "ok-nothing-to-scan"

# Every tool detect_tools.sh probes for. Variant tool names are validated against
# this so a typo cannot silently leave a unit in enumerate mode forever.
KNOWN_TOOLS = ("semgrep", "gitleaks", "trufflehog", "osv-scanner", "trivy",
               "npm audit", "pip-audit", "govulncheck", "cargo audit",
               "bundler-audit", "checkov")

COMMENT = re.compile(r"(?:^|\s)#.*$")

# ---------------------------------------------------------------------------
# Read scope
#
# THIS IS A READ SCOPE AND NOT AN ANALYSIS SCOPE, and the distinction is the whole
# reason the reason strings exist. A lockfile is excluded from being READ because it
# is tens of thousands of machine-written lines that answer one question, not because
# the dependency set stopped mattering: SPEC-supply-chain still assesses it, through
# osv-scanner or trivy where those are installed and through targeted greps plus the
# manifest where they are not. A unit that concluded "no lockfile present" because
# this list told it not to open one would be a serious regression, so every pattern
# carries its reason into plan.json, into the shared context and into the CLI output.
#
# The audit's own output directory leads the list because it is the largest single
# waste measured: after one run, security-audit/ held 48 files and 1.9MB of the
# previous run's markdown -- roughly 475k tokens of prose ABOUT the codebase rather
# than the codebase -- and it grows by another run's worth every time. The previous
# run reaches this one through the delta, which the orchestrator computes from
# findings.json; no unit needs to read last run's chapters to review this one's code.
LOCKFILE_REASON = (
    "lockfile -- IN ANALYSIS SCOPE, excluded from line-by-line READING only. "
    "SPEC-supply-chain still assesses it: via osv-scanner or trivy when present, and "
    "when absent by targeted greps against it plus reading the manifest. Never "
    "conclude that a lockfile is absent or unpinned from this exclusion")

GENERATED_REASON = ("generated from a source that IS in scope -- review the generator "
                    "and its input, not thousands of lines of its output")

VENDORED_REASON = ("installed or vendored third-party tree, not this repository's "
                   "code. IN ANALYSIS SCOPE as a dependency set, assessed from the "
                   "manifest and lockfile facts rather than by reading the tree")

BUILD_OUTPUT_REASON = ("build output -- a transformed copy of source that is already "
                       "in scope. A finding here belongs at the source that produced it")

# Deliberately NOT excluded: .svg. It is XML, it renders in a browser context, and
# stored XSS through an uploaded or committed SVG is a live class this review looks
# for. Everything below is opaque to a reader and costs its full size in tokens.
BINARY_MEDIA_EXTS = ("png", "jpg", "jpeg", "gif", "webp", "avif", "ico", "bmp",
                     "mp4", "webm", "mov", "mp3", "wav", "ogg",
                     "woff", "woff2", "ttf", "otf", "eot", "pdf", "zip", "gz")

MEDIA_REASON = ("binary or media asset -- no readable source. Its serving path, "
                "content type and access control ARE in scope and are reviewed at "
                "the handler, not at the bytes")

DEFAULT_READ_EXCLUSIONS: list[tuple[str, str]] = [
    ("security-audit/",
     "this audit's own output from PREVIOUS runs -- 48 files and 1.9MB after a single "
     "run, growing every run, describing the codebase rather than being it. The "
     "previous run reaches this one through the delta the orchestrator computes; no "
     "unit reads last run's chapters. THIS run's own directory is exempt: the shared "
     "context, resolved-questions.md, the atlas and every path in your "
     "depends_on_files live there and you read all of them"),
    ("security-review/",
     "the pre-v2.1 name for the directory above, still on disk in any repository "
     "that ran this skill before the rename. Same content, same reason: last run's "
     "prose about the codebase, not the codebase. init_review.py warns when it finds "
     "one -- until it is renamed, an exclusion naming only the new directory leaves "
     "the old one open"),
    ("**/*.gen.ts", GENERATED_REASON),
    ("**/*.generated.*", GENERATED_REASON),
    ("bun.lock", LOCKFILE_REASON),
    ("deno.lock", LOCKFILE_REASON),
    ("package-lock.json", LOCKFILE_REASON),
    ("yarn.lock", LOCKFILE_REASON),
    ("pnpm-lock.yaml", LOCKFILE_REASON),
    ("Cargo.lock", LOCKFILE_REASON),
    ("poetry.lock", LOCKFILE_REASON),
    ("Gemfile.lock", LOCKFILE_REASON),
    ("node_modules/", VENDORED_REASON),
    ("vendor/", VENDORED_REASON),
    ("dist/", BUILD_OUTPUT_REASON),
    ("build/", BUILD_OUTPUT_REASON),
    (".next/", BUILD_OUTPUT_REASON),
    ("coverage/", "test-coverage report, generated per run and asserting nothing "
                  "about security"),
    ("public/**/*.{%s}" % ",".join(BINARY_MEDIA_EXTS), MEDIA_REASON),
    ("static/**/*.{%s}" % ",".join(BINARY_MEDIA_EXTS), MEDIA_REASON),
]

# Stated in the shared context above the pattern table, and repeated in the CLI
# summary, because it is the one sentence that stops this optimisation becoming a
# false negative.
READ_SCOPE_RULE = (
    "This list says what NOT TO OPEN. It does not narrow what is under review. "
    "Everything below is still in ANALYSIS scope and is still assessed -- through "
    "tool output, through targeted greps, through the manifest or summary file that "
    "stands for it, and through the handler that serves it. Never report a thing as "
    "absent, unpinned or unconfigured on the strength of not having read it: if an "
    "answer genuinely requires opening an excluded file, open it, and say in your "
    "output which file and why.")

# ---------------------------------------------------------------------------
# Code atlas
#
# The field list here and the format spec in the reference docs are one design in two
# halves and have to agree. Full spans are the load-bearing part: a run-1 finding
# reported a control absent at a site whose guard sat two lines outside the range the
# inventory had quoted, because the inventory recorded a snippet. A consumer cannot
# distinguish a missing control from a truncated quote.
ATLAS_REQUIREMENT = (
    " ATLAS: write a code atlas under `{atlas}` alongside your report, with one entry "
    "for every item you record above. Each entry carries, and carries all five: the "
    "file path; the FULL enclosing function span as start and end line; that file's "
    "total line count; the verbatim source of that entire span; and a one-line note "
    "saying what the entry is. Full spans, never snippets and never an elided middle "
    "-- a truncated span is indistinguishable from an absent control to the unit that "
    "reads it, and that mistake cost the first run a withdrawn finding. The atlas is "
    "what the chapter units read instead of reopening these files, so an entry you "
    "leave out is a file six units will open again.")

ATLAS_CONSUMER_RULE = (
    " ATLAS FIRST: `{atlas}` holds the full enclosing function span, verbatim, for "
    "every entry point, sink and security-relevant configuration site the inventory "
    "found. Consult it before opening any file it covers. Open a raw file only for "
    "what the atlas does not cover, and when you do, say which file you opened and "
    "what the atlas was missing -- that list is how the next run's atlas gets wider. "
    "Cite evidence by the `path:line` range the atlas records, never by the atlas "
    "file itself.")


def _unit(uid: str, phase: str, tier: str, output_file: str, brief: str,
          weight: int, depends_on: tuple = (), applies_when: tuple = (),
          modes: tuple = ALL_MODES, covers: tuple = (),
          change_classes: tuple = (SOURCE,)) -> dict:
    return {
        "id": uid,
        "phase": phase,
        "tier": tier,
        "agent": AGENT_BY_TIER[tier],
        "output_file": output_file,
        "depends_on": list(depends_on),
        "applies_when": list(applies_when),
        "modes": list(modes),
        # What ground this unit's findings sit in, for the not_reassessed record.
        # See the coverage vocabulary above.
        "covers": list(covers),
        # Which classes of changed file dispatch this unit in since-last-audit mode.
        # The default is `source` alone: a unit that says nothing else about itself
        # is a code-reading unit, and a lockfile bump is not its business.
        "change_classes": list(change_classes),
        "weight": weight,
        "brief": brief,
    }


# `weight` is a duration proxy and nothing else, calibrated in KB from the size
# of the unit's output file in the first full run and rounded. It does not rank
# units by importance, and a heavy unit is not a better unit -- the heaviest unit
# in that run produced no surviving finding and was retired. Waves are packed by
# weight because wall-clock per wave is set by the slowest unit in it, so three
# 70KB units in one wave and three 20KB units in the next costs strictly more
# than mixing them. Units that have never run carry an estimate from the nearest
# comparable chapter.
#
# Two adjustments move a weight off the raw run-1 output size, because both
# change how long a unit takes rather than how much it writes:
#
#   - The three atlas producers are heavier than they were (INV-routes 33->48,
#     INV-sinks 28->42, INV-config 38->50): they now emit full verbatim function
#     spans as well as their report. Every unit that DEPENDS on a producer is
#     lighter by roughly a sixth, because reading one atlas entry replaces
#     opening the file it came from, and in run 1 the same hot files were opened
#     up to six times. Units with no producer among their dependencies --
#     INV-files, INV-deps, INV-secrets, INV-migrations -- keep their measured
#     weight unchanged.
#   - A unit whose ground an installed scanner already covers switches to a
#     confirm brief and to the lower `confirm_weight` in TOOL_VARIANTS below.
#     That one is per-run: it is applied only where the scanner is present, and
#     the weight in this table is always the enumerate-mode weight.
#   - A unit that gained a named enumeration step after run 2 is heavier than run
#     1 measured it: INV-config 50->54 for the platform-metadata queries, V08
#     82->88 and V14 43->48 for the per-column walk of the anon-reachable surface.
#     An enumeration whose length is set by the number of columns in the database
#     is not free, and pretending otherwise mis-packs the wave that carries it.
#   - The 2026-08-20 tier rebalance moved three more, and each moved because the
#     unit's WORK changed rather than because its tier did: INV-routes 48->52 and
#     INV-sinks 42->46 (46->28 in confirm mode, from 26) for the arithmetic and
#     absence-claim checks their briefs gained, and SPEC-key-material at 72 for the
#     four units it replaced. Those four measured 38+37+43+31 = 149 as separate
#     dispatches, most of which was the same setup paid four times -- the same env
#     wiring, the same TLS configuration, the same crypto call sites. 72 is that
#     overlap removed and NOT a claim that four chapters got faster. INV-deps (12)
#     and INV-config (54) moved tier with no weight change: their briefs are
#     unchanged, so the work is the same length, and weight is duration and not
#     price.
#
# Declaration order is the tie-break inside a dependency level, so inventory
# runs first, then the threat model, then the chapter walk, then the specialist
# reviews. Order within a level is otherwise arbitrary by definition.
#
# ---------------------------------------------------------------------------
# THE TIER MAP IS BACKED BY MEASUREMENT AS OF 2026-08-20. READ THIS BEFORE MOVING
# ANY UNIT DOWN A TIER.
#
# One real run produced exact per-unit token counts. Before it, the tier map was an
# argument about the SHAPE of each unit's work -- correct in outline, and untested.
#
#   opus     8 units   1.72M tokens   42 findings promoted   7 of the run's 9 P1s
#   sonnet  10 units   1.98M tokens   19 findings promoted   2 P1s
#   haiku    7 units   0.60M tokens    0 findings, by design
#
# Two things follow, and only one of them was expected.
#
# 1. COST PER FINDING WAS NEAR-IDENTICAL BETWEEN OPUS AND SONNET, so the case for
#    sonnet is not economic. Opus captured more severity on fewer tokens. That is
#    evidence AGAINST moving anything from opus to sonnet to save money -- the saving
#    is not there to be had -- and it is suggestive, but NOT sufficient, as an
#    argument for promoting sonnet chapters upward: the two tiers were not given the
#    same units, so the comparison confounds the tier with the subject matter. No
#    unit is promoted on this data. What it does settle is the direction of doubt:
#    when a unit is borderline, it goes up.
#
# 2. HAIKU'S REAL COST IS ITS CORRECTION BURDEN, NOT ITS BILL. Six of seven inventory
#    units contained material errors, and they were interpretive rather than
#    transcription failures -- which is the whole basis on which the tier was chosen:
#
#      INV-sinks       invented a function name and a variable that do not exist, and
#                      asserted "no URL validation" on a guarded endpoint.
#      INV-routes      got the server-function count wrong, published a table whose
#                      own column summed to 114 against a stated 104, and made a
#                      wrong absence claim ("no unauthenticated write endpoints")
#                      where one exists.
#      INV-deps        drew the registry conclusion backwards.
#      INV-migrations  asserted a comparison was constant-time where the SQL is plain
#                      equality.
#
#    INV-files and INV-secrets were clean. The pattern is sharp: a unit asked to
#    JUDGE WHAT A FUNCTION DOES fails at haiku; a unit doing pure enumeration does
#    not. Every one of those errors is an interpretation, and three of the four are
#    absence claims -- the single most expensive kind of error this process can make,
#    because an absence claim propagates into a finding and a finding is what gets
#    published. INV-sinks' would have become a false finding.
#
# The moves this evidence bought, all of them costing single-digit dollars:
#
#   INV-sinks   haiku -> sonnet   errors propagate into V01's taint traces
#   INV-routes  haiku -> sonnet   errors propagate into V08, V02, V06, V07, V16
#   INV-deps    haiku -> sonnet   named in the error list; "which registry resolves
#                                 this name" is a judgement about what a lockfile URL
#                                 MEANS, not a transcription, and its consumer is the
#                                 opus supply-chain unit that produced two of the
#                                 run's highest-value findings. Weight 12: the
#                                 cheapest unit in the table, so the move is close to
#                                 free and removes a wrong input to the best chapter.
#   INV-config  haiku -> sonnet   not named in the list above, and moved on the same
#                                 test rather than on a measured error. Its brief is
#                                 the most interpretive in the inventory: it has to
#                                 tell "a workflow directory can be absent while
#                                 checks still run" from "checks can run while nothing
#                                 requires them to pass", and decide when to record
#                                 Undetermined instead of inferring from the file
#                                 tree. Run 2's "no CI exists" was exactly that
#                                 judgement made wrongly. It is the most expensive
#                                 move here at weight 54, and it is still under $2.
#
# What stays at haiku, and why the test is not "did it ever make a mistake":
#
#   INV-files       pure counting.
#   INV-secrets     pure location listing; it was clean.
#   INV-migrations  pure transcription of statements in filename order. Its one error
#                   was a judgement its own brief forbids ("Facts only, no
#                   judgements") -- it volunteered "constant-time" about plain SQL
#                   equality. A unit that breaks its brief is fixed by tightening the
#                   brief, which is done below, not by paying four times as much for
#                   the same transcription.
#
# Anyone moving a unit DOWN a tier later: the evidence above is what you are arguing
# against, and the thing to weigh is not the token bill. It is how many corrections
# the unit's consumers had to make, and how many of its errors were absence claims.
# ---------------------------------------------------------------------------
UNITS: list[dict] = [
    # -- Phase 1 inventory: mechanical enumeration, no judgements ------------
    _unit("INV-files", "inventory", "haiku", f"{INV_DIR}/INV-files.md",
          "Inventory languages, file and line counts, generated and vendored "
          "trees, and the build layout. Every count is exact and obtained by "
          "parsing or by a tool that counts; never estimate and never write a "
          "leading '~'.",
          weight=22, modes=FULL_ONLY),
    _unit("INV-routes", "inventory", "sonnet", f"{INV_DIR}/INV-routes.md",
          "List every route, resolver, handler, webhook, queue consumer, scheduled "
          "job and CLI entry point with path:line. For each, answer one question: "
          "does an authentication or authorisation call appear ANYWHERE in the "
          "handler body before its first I/O? Record the call and its line, or "
          "'none before <line of first I/O>'. Read the whole body -- the first "
          "statement is not evidence of anything. Two arithmetic rules, both from "
          "run 2: any total you state must equal the number of rows you listed -- a "
          "table whose own column summed to 114 under a stated total of 104 tells a "
          "reader only that one of the two is wrong -- and a claim of the form 'there "
          "are no unauthenticated write endpoints' is an ABSENCE CLAIM over the whole "
          "table, so make it only after every row carries a gate, and name the rows "
          "that establish it. Run 2 made that claim with one such endpoint present.",
          weight=52, modes=FULL_ONLY),
    _unit("INV-sinks", "inventory", "sonnet", f"{INV_DIR}/INV-sinks.md",
          "Grep for dangerous sinks -- raw SQL, command execution, deserialisation, "
          "template render, path construction, eval, outbound HTTP -- and record "
          "each location. For each sink record the enclosing function and its full "
          "line span, so a later unit can see what surrounds the call. Every symbol "
          "you name must occur in the file you cite, at the line you cite: run 2 "
          "recorded a function name and a variable that do not exist anywhere in the "
          "repository. Record what guards each sink where a guard is visible, and do "
          "NOT record that one is absent -- 'no URL validation' was written of a "
          "guarded endpoint in run 2, and an absence claim from this unit becomes a "
          "false finding in the chapter that trusts it.",
          weight=46, modes=FULL_ONLY),
    _unit("INV-deps", "inventory", "sonnet", f"{INV_DIR}/INV-deps.md",
          "Collect dependency manifest and lockfile facts: pinning, lockfile "
          "presence, install and prepare scripts. Report the resolution host for "
          "every lockfile entry and the count of distinct non-default registries. "
          "Obtain the package count by parsing the lockfile structure -- never by "
          "counting a substring -- and if it will not parse write 'count "
          "undetermined' with the reason. State the resolution host in the direction "
          "the lockfile states it -- run 2 drew this conclusion backwards, and every "
          "later judgement about dependency confusion was made against a reversed "
          "fact.",
          weight=12, modes=FULL_ONLY),
    _unit("INV-config", "inventory", "sonnet", f"{INV_DIR}/INV-config.md",
          "Extract CI, container and IaC configuration facts: triggers, action "
          "pinning, base images, exposed ports, environment wiring. PLATFORM STATE "
          "IS CHECKED AGAINST THE PLATFORM: every claim about CI, required checks, "
          "branch protection or deployment configuration is verified through the "
          "platform's own read-only API and never inferred from repository "
          "contents. Run, and record the exact command beside its output: `gh "
          "workflow list --all`, `gh run list --limit 20`, `gh pr checks <n>` on a "
          "recent PR, `gh api repos/{owner}/{repo}/branches/<default>/protection`, "
          "and the equivalent read-only metadata call for the deploy platform. "
          "These query a control plane and send nothing to any deployed "
          "environment, so they are inside the operating constraints and are "
          "expected of this unit. A workflow directory can be absent while checks "
          "still run on every PR, and checks can run while nothing requires them to "
          "pass -- those are two different facts and neither is visible in the "
          "repository. Where a query cannot run -- no `gh` on PATH, not "
          "authenticated, no permission on that endpoint -- record the claim as "
          "Undetermined, name the command that would settle it, and do NOT "
          "substitute an inference from the file tree. Run 2 asserted 'no CI "
          "exists' from `ls .github/workflows` plus a sentence in a design "
          "document; the platform had a check running on every PR, and a default "
          "branch with no protection rule at all, so even the checks that ran were "
          "advisory.",
          weight=54, modes=FULL_ONLY),
    _unit("INV-secrets", "inventory", "haiku", f"{INV_DIR}/INV-secrets.md",
          "Collect candidate secret locations only -- credential-shaped literals, "
          ".env in VCS, keys in CI and IaC. Types and locations, never values.",
          weight=15, modes=FULL_ONLY),
    _unit("INV-migrations", "inventory", "haiku", MIGRATION_LEDGER,
          "Read every database migration in filename order and build a per-object "
          "ledger. One row per object -- table, column, view, function, trigger, "
          "policy, role, grant, extension -- and per row every statement that "
          "touched it in order: create, alter, enable, disable, drop, grant, "
          "revoke, each with migration filename and line. End each row with the "
          "resulting final state. List separately every statement later superseded "
          "by a drop, revoke or disable. Facts only, no judgements: quote what the "
          "statement says and never characterise what it achieves. Run 2 wrote that a "
          "comparison was constant-time where the SQL is plain `=`, which is a "
          "security judgement this unit is not asked for and the chapter units then "
          "have to un-make.",
          weight=20, modes=FULL_ONLY),

    # -- Phase 2 threat model ------------------------------------------------
    _unit("TM-threat-model", "specialist", "opus", "02-threat-model.md",
          "Four sections only: the trust-boundary list; attacker goals ranked by "
          "expected value to the attacker; the register of assumptions that cannot "
          "be verified from source; and corrections to Phase 1 inventory facts you "
          "found to be wrong. Do NOT produce a STRIDE-per-boundary matrix and do "
          "NOT deep-dive any single control or boundary -- the chapter units cover "
          "those in more depth and did so in the first run.",
          weight=26, depends_on=("INV-routes", "INV-config", "INV-files"),
          modes=FULL_ONLY),

    # -- Phase 3 control review, ASVS 5.0 Level 2 ----------------------------
    _unit("V01-injection-taint", "control-review", "opus",
          f"{CONTROL_DIR}/V01-injection-taint.md",
          "V1/V5 injection: trace taint from every entry point to every sink and "
          "record each bypassed framework protection. Also own the fail-open half "
          "of V15: for every sink you reach, record whether the security decision "
          "guarding it sits inside a try whose catch continues, or resolves to a "
          "permissive default on error, citing the catch or default at path:line. "
          "Sibling call sites are evidence -- where one call site of a shared sink "
          "lacks a guard the others have, say so explicitly and cite all of them.",
          weight=66, depends_on=("INV-routes", "INV-sinks"),
          covers=("V1", "V15")),
    _unit("V02-validation-business-logic", "control-review", "opus",
          f"{CONTROL_DIR}/V02-validation-business-logic.md",
          "V2 Validation and Business Logic: schema coverage, mass assignment, and "
          "business invariants that input can violate.",
          weight=60, depends_on=("INV-routes",), covers=("V2",)),
    _unit("V03-web-frontend", "control-review", "sonnet",
          f"{CONTROL_DIR}/V03-web-frontend.md",
          "V3 Web Frontend Security: CSP, cookie attributes, DOM sinks, framework "
          "escaping, subresource integrity.",
          weight=35, depends_on=("INV-files", "INV-sinks"),
          applies_when=("has_frontend",), covers=("V3",)),
    _unit("V04-api", "control-review", "sonnet", f"{CONTROL_DIR}/V04-api.md",
          "V4 API and Web Service: method and content-type handling, CORS, schema "
          "validation, rate limiting, error shapes. Include header and cookie "
          "parsing: what the service does with a malformed, oversized or "
          "non-ASCII value it is handed.",
          weight=38, depends_on=("INV-routes", "INV-migrations"),
          applies_when=("has_api",), covers=("V4",),
          change_classes=(SOURCE, MIGRATION)),
    _unit("V05-file-handling", "control-review", "sonnet",
          f"{CONTROL_DIR}/V05-file-handling.md",
          "V5 File Handling: upload type and size enforcement, storage location, "
          "path construction, download authorisation.",
          weight=27, depends_on=("INV-routes", "INV-sinks"),
          applies_when=("has_files",), covers=("V5",)),
    _unit("V06-authentication", "control-review", "opus",
          f"{CONTROL_DIR}/V06-authentication.md",
          "V6 Authentication: credential storage, factors, reset and recovery "
          "flows, lockout, enumeration behaviour.",
          weight=59, depends_on=("INV-routes",), covers=("V6",)),
    _unit("V07-session-management", "control-review", "opus",
          f"{CONTROL_DIR}/V07-session-management.md",
          "V7 Session Management: issuance, rotation on privilege change, "
          "invalidation, fixation, concurrent sessions.",
          weight=47, depends_on=("INV-routes",), covers=("V7",)),
    _unit("V08-authorization", "control-review", "opus",
          f"{CONTROL_DIR}/V08-authorization.md",
          "V8 Authorization: full route/handler table with an object-level "
          "ownership column marked per entry, never sampled. Where authorisation "
          "is enforced in the database, the migration ledger decides the current "
          "state -- a grant or policy is only live if no later migration revoked, "
          "dropped or disabled it. You own the `anon-reachable-surface` artefact, "
          "and it is enumerated BY COLUMN, not by policy: for every table carrying "
          "a read policy that admits the public/anon credential, including a "
          "correctly conditioned one such as `using (published = true)`, list every "
          "column on that table and state per column whether it should be publicly "
          "readable. Do the same for every view, function and RPC that credential "
          "may execute, naming what each returns and what an attacker learns by "
          "calling it with values it does not own. State explicitly whether "
          "column-level GRANT/REVOKE exists on each admitted table, and where it "
          "does not, record that absence as a fact rather than leaving it unsaid. "
          "Asking only which policies are too permissive misses the defect of the "
          "opposite shape: a correctly gated row carrying a column of internal "
          "data that should never be public. No policy search can find that, "
          "because there is no defective policy to find.",
          weight=88, depends_on=("INV-routes", "INV-migrations"), covers=("V8",),
          change_classes=(SOURCE, MIGRATION)),
    # -- The collapse: V9 + V11 + V12 + candidate-secret confirmation ---------
    #
    # Measured over one real run, those four sonnet units cost about $2.20 between
    # them and produced four findings, none above P3 -- the lowest yield per dollar
    # in the table. Their weights were 38, 37, 43 and 31: 149 for four P3s.
    #
    # They are collapsed rather than dropped, and the grouping is not "the cheap
    # ones". These four are the same subject read four times: KEY MATERIAL AND THE
    # CHANNELS THAT CARRY IT. Where a secret comes from (SPEC-secrets), what
    # algorithm consumes it (V11), what a self-contained token does with it (V9), and
    # what protects it in transit (V12) are one question about one artefact, and the
    # artefact map already said so -- `secret-loading` was owned by SPEC-secrets and
    # cited by V11, and `outbound-http` was cited by V12. Four separate units each
    # paid the setup cost of finding the same env wiring, the same TLS configuration
    # and the same crypto call sites; one unit pays it once. 149 -> 72 is that
    # overlap removed, not four reviews done in half the time.
    #
    # What was NOT collapsed, and why the rule matters more than the saving:
    #   - Nothing that produced a P1 or better. Every finding in these four was P3.
    #   - NOT SPEC-supply-chain. It is opus, it produced two of the run's
    #     highest-value findings, and its enumeration is the one thing in that
    #     chapter that does not decompose.
    #   - NOT V10, which is the same size and looks like the same kind of candidate.
    #     It is already gated on has_oauth_interactive and is three lines when the
    #     flag is wrong; folding it in would put OAuth flow analysis inside a unit
    #     that would then carry five chapters.
    #
    # THE FEATURE FLAG IS THE TRAP IN A COLLAPSE. V9 was gated on --has-jwt and the
    # other three were ungated, so a naive merge silently inherits the gate and loses
    # V11, V12 and the secrets pass on every repository with no JWT. This unit is
    # therefore UNGATED and carries the V9 half unconditionally, with the V10 lesson
    # applied inside the brief: if no self-contained token exists, say so in three
    # lines and spend nothing establishing it.
    _unit("SPEC-key-material", "control-review", "sonnet",
          f"{CONTROL_DIR}/SPEC-key-material.md",
          "KEY MATERIAL AND THE CHANNELS THAT CARRY IT -- one unit, four chapters "
          "and a post-quantum pass, in this order, each under its own heading and each ending in its own "
          "Met / Partial / Not met / N/A / Undetermined lines. (1) SECRET LOADING: "
          "confirm each candidate secret location in code, record its type and how it "
          "is read, and never record a value; you own the `secret-loading` artefact, "
          "so state for each secret what the code does when it is absent or empty. "
          "(2) V11 CRYPTOGRAPHY: algorithm and mode choices, key generation and "
          "storage, randomness sources, deprecated primitives -- against the key "
          "material you just enumerated, not against a search for the word 'crypto'. "
          "(3) V9 SELF-CONTAINED TOKENS: algorithm and key handling, claim and "
          "audience validation, expiry, revocation. If nothing in this repository "
          "issues or accepts a self-contained token, write three lines saying so, "
          "cite where you looked, and move on -- the plan's has_jwt flag is a hint "
          "about which to expect and never an answer. (4) V12 SECURE COMMUNICATION: "
          "TLS versions and configuration, certificate validation, and protection of "
          "internal hops. (5) POST-QUANTUM READINESS: follow "
          "references/post-quantum.md, starting from <run_dir>/crypto-inventory.json "
          "(crypto_inventory.py) as leads, never as findings. Classify every "
          "quantum-vulnerable use (RSA, ECDSA, EdDSA, ECDH, X25519, DH) by purpose -- "
          "key establishment or signature -- and by what it protects and for how long; "
          "flag classical-only key exchange, pre-standard Kyber or Dilithium, "
          "long-lived signing keys, missing crypto agility and a missing inventory or "
          "migration plan; establish what library defaults and the TLS terminator "
          "negotiate rather than assuming; write the result under a heading "
          "'Post-quantum inventory'. Nothing here is P0: no path can be constructed "
          "today. These four were four separate units until the run of "
          "2026-08-20 measured them at four P3 findings between them; they are one "
          "unit because they are one subject, and the merge is not licence to cover "
          "any of them more thinly. A chapter you skip is a chapter nobody walked.",
          weight=72, depends_on=("INV-routes", "INV-files", "INV-config",
                                 "INV-secrets"),
          covers=("V9", "V11", "V12", "A04:2025"),
          change_classes=(SOURCE, CI_CONFIG, DEPENDENCY)),
    _unit("V10-oauth-oidc", "control-review", "sonnet",
          f"{CONTROL_DIR}/V10-oauth-oidc.md",
          "V10 OAuth and OIDC: flow selection, PKCE, redirect URI validation, state "
          "handling, token storage. If the only grant present is machine-to-machine, "
          "say so in three lines and stop -- the chapter does not apply.",
          weight=17, depends_on=("INV-routes", "INV-config"),
          applies_when=("has_oauth", "has_oauth_interactive"), covers=("V10",),
          change_classes=(SOURCE, CI_CONFIG)),
    _unit("V13-configuration", "control-review", "sonnet",
          f"{CONTROL_DIR}/V13-configuration.md",
          "V13 Configuration: debug flags, default credentials, secret wiring, "
          "framework defaults hardened per environment. Also own the "
          "degrade-quietly half of V15: every place a missing or malformed "
          "configuration value, secret or feature flag is caught and replaced with "
          "a default rather than failing closed, cited at path:line. Where "
          "configuration is applied by migration, the migration ledger decides "
          "which setting is currently in force.",
          weight=32, depends_on=("INV-config", "INV-deps", "INV-migrations"),
          covers=("V13", "V15"),
          change_classes=(SOURCE, CI_CONFIG, DEPENDENCY, MIGRATION)),
    _unit("V14-data-protection", "control-review", "sonnet",
          f"{CONTROL_DIR}/V14-data-protection.md",
          "V14 Data Protection: classification handling, encryption at rest, "
          "caching and retention, third-party egress. Column-level exposure is "
          "settled from the migration ledger, not from the current schema file. "
          "WHAT RIDES ALONG ON AN ADMITTED RECORD: take V08's anon-reachable-surface "
          "account of which tables, views and functions the public/anon credential "
          "reaches, and classify the surface field by field -- for every column on "
          "an admitted row, publicly readable by design, or exposed merely because "
          "it sits on a row the policy correctly admits. A row-level control admits "
          "or refuses whole records; every field on an admitted record travels with "
          "it, and no policy is defective when that goes wrong. Name any field-level "
          "mechanism that narrows it (column GRANT/REVOKE, a view, a serialiser "
          "allow-list) and record explicitly where none exists. Framing row-level "
          "security as defence-in-depth behind a service-role client is how an "
          "internal column on a correctly published row goes unasked: ask what the "
          "anon role can read.",
          weight=48, depends_on=("INV-files", "INV-config", "INV-migrations"),
          covers=("V14",), change_classes=(SOURCE, CI_CONFIG, MIGRATION)),
    _unit("V16-logging-errors", "control-review", "sonnet",
          f"{CONTROL_DIR}/V16-logging-errors.md",
          "V16 Security Logging and Error Handling: event coverage, alerting, "
          "tamper evidence, sensitive data and stack traces in output.",
          weight=51, depends_on=("INV-routes", "INV-files"), covers=("V16",)),
    _unit("V17-webrtc", "control-review", "sonnet", f"{CONTROL_DIR}/V17-webrtc.md",
          "V17 WebRTC: signalling authentication, DTLS/SRTP enforcement, TURN "
          "credential handling, media authorisation.",
          weight=29, depends_on=("INV-routes", "INV-config"),
          applies_when=("has_webrtc",), covers=("V17",),
          change_classes=(SOURCE, CI_CONFIG)),

    # -- Specialist reviews --------------------------------------------------
    _unit("SPEC-supply-chain", "specialist", "opus",
          f"{CONTROL_DIR}/SPEC-supply-chain.md",
          "A03:2025 supply chain: lockfile and pinning discipline, CI action "
          "pinning, install scripts, dependency confusion, provenance, digests. "
          "Enumerate every direct dependency by name with its resolution host; do "
          "not sample and do not summarise the tail.",
          weight=40, depends_on=("INV-deps", "INV-config"), covers=("A03:2025",),
          # A source edit does not change the dependency set. This unit is dispatched
          # by a manifest, a lockfile or a CI change, which is what its ground IS --
          # and it is deliberately NOT part of the collapse above: opus, and two of
          # the highest-value findings in the measured run.
          change_classes=(DEPENDENCY, CI_CONFIG)),
    _unit("LLM-review", "specialist", "opus", f"{CONTROL_DIR}/LLM-review.md",
          "LLM Top 10:2026 and Agentic Top 10: prompt-injection paths, tool blast "
          "radius, output handling, hidden context, memory and RAG poisoning.",
          weight=86, depends_on=("INV-routes", "INV-sinks", "INV-files"),
          applies_when=("has_llm",), covers=("LLM:2026", "Agentic:2026")),
    _unit("MAS-review", "specialist", "sonnet", f"{CONTROL_DIR}/MAS-review.md",
          "MASVS 2.1.0 for the mobile client: storage, crypto, auth, network, "
          "platform, code, resilience, privacy.",
          weight=38, depends_on=("INV-files", "INV-config"),
          applies_when=("has_mobile",), covers=("MASVS:2.1.0",)),
]

# The units the collapse above replaced, and the unit that now covers their ground.
# Named here rather than only in a comment for the same reason V15_FOLDED_INTO is:
# the shared context and the coverage report have to say where a chapter went, or its
# absence from the output reads as a chapter nobody walked. validate_table checks
# that the ids on the left are gone from the table and the one on the right is in it.
COLLAPSED_INTO = {
    "V09-tokens": "SPEC-key-material",
    "V11-cryptography": "SPEC-key-material",
    "V12-secure-communication": "SPEC-key-material",
    "SPEC-secrets": "SPEC-key-material",
}

# Phase 2 precedes Phase 3, and the dependency has to be written down for the
# planner to honour it. Two of the threat model's four retained sections --
# the corrections to Phase 1 facts, and the ranked attacker goals -- are inputs
# to the chapter walk, and they are worth nothing if they arrive after it. In
# the first run declaration order happened to place the threat model alongside
# the first chapter units, so its three inventory corrections reached almost
# nobody; packing by weight would have placed it last, which is worse. Stating
# it as a dependency makes the ordering a property of the plan rather than an
# accident of how the table is sorted. In diff mode the threat model is not
# dispatched and select_units drops the dependency.
for _u in UNITS:
    if _u["phase"] in ("control-review", "specialist") and _u["id"] != "TM-threat-model":
        _u["depends_on"].append("TM-threat-model")
del _u

# V15 Secure Coding and Architecture has no unit of its own. As a standalone
# opus unit it produced 99KB, no unique surviving finding, and the only finding
# the run had to withdraw: asked to look everywhere for fail-open behaviour, it
# had no anchor and generated candidates from shapes rather than from traces.
# The two checks that mattered are now attached to units that already hold the
# relevant context -- fail-open guards to V01, which is standing at the sink
# anyway, and quiet configuration defaults to V13. The chapter is still walked;
# it is cited in those two files.
V15_FOLDED_INTO = ("V01-injection-taint", "V13-configuration")

# Per-unit brief variants, keyed on which scanners this run actually has. `tools` is
# an any-of: one present scanner is enough to move the unit from enumerate to confirm.
# `confirm_brief` REPLACES the unit's brief where the whole shape of the work changes;
# `confirm_note` is APPENDED where only part of it does. Exactly one of the two, and
# `confirm_weight` must be below the enumerate weight -- validate_table enforces both.
#
# TWO FAILURE MODES ARE BEING GUARDED AGAINST HERE, IN OPPOSITE DIRECTIONS.
#
# The first is a confirm-mode unit inheriting the scanner's silence as completeness. A
# scanner's coverage is a subset of the chapter's, always: semgrep's ruleset does not
# see SQL assembled across three statements, an entropy scanner does not see a
# low-entropy credential or one compiled into the client bundle, and osv-scanner has
# no opinion on whether a reported CVE is reachable. Every confirm brief therefore
# names what its tool misses and requires the unit to go looking for it. Confirm mode
# narrows what a unit READS. It never narrows what it may CONCLUDE.
#
# The second is a unit that ran with no tool at all implying that it had one. The
# first real run had zero of seven scanners installed and produced 25 valid findings,
# so enumerate mode is the floor of this design and not a degraded path -- but a
# supply-chain chapter that is quiet because nothing scanned must not read like one
# that is quiet because nothing is wrong. That is what `absent_note` is for, and it is
# why the absent case is the default rather than the exception.
TOOL_VARIANTS: dict[str, dict] = {
    "INV-sinks": {
        "tools": ("semgrep",),
        # 26 -> 28 with the enumerate weight's move from 42 to 46: confirming a
        # scanner's hits now includes reading enough of each enclosing function to
        # refuse the ones the rule fired on wrongly, which is the reason the unit
        # moved to sonnet.
        "confirm_weight": 28,
        "confirm_brief":
            "Parse the semgrep findings at {artifacts} and confirm every hit in the "
            "source before recording it: open the file, read the enclosing function, "
            "and record the sink only where the code shows one. A semgrep hit is a "
            "location, not a sink, and a rule that fired on a safe call is noise you "
            "must drop rather than pass on. Then search independently for the sink "
            "classes its ruleset does not cover, and list which you searched for by "
            "hand: SQL assembled across several statements or through a query "
            "builder, command execution reached through a wrapper or helper, "
            "deserialisation of caller-supplied data, template render with a "
            "non-literal template, path construction from request input, eval and its "
            "relatives, and every outbound HTTP call. For each sink, confirmed or "
            "found, record the enclosing function and its full line span.",
        "absent_note":
            " No semgrep output exists for this run, so this census is entirely "
            "manual and its completeness is yours to assert: say so in your output.",
    },
    # APPENDS, and must never go back to replacing. While this variant belonged to
    # the standalone SPEC-secrets unit it was a confirm_brief -- the whole brief was
    # swapped out, which was right for a unit that did nothing but confirm secrets.
    # SPEC-key-material carries three more chapters, and replacing its brief would
    # delete V9, V11 and V12 from the run on any machine that happens to have
    # gitleaks installed: a scanner's presence would silently narrow the review.
    # That is the exact failure the tooling design exists to prevent, arriving
    # through the collapse rather than through the scanner.
    "SPEC-key-material": {
        "tools": ("gitleaks", "trufflehog"),
        "confirm_weight": 62,
        "confirm_note":
            " SECRET LOADING, PART 1 OF YOUR BRIEF, IS A CONFIRMATION: the entropy "
            "scanner's hits are at {artifacts}. Confirm each in the code -- open the "
            "location, record the credential's type and how it is read -- and assess "
            "ROTATION STATUS, because a hit on a key already rotated is a hygiene "
            "finding about history, not a live exposure, and the two must not be "
            "reported as one thing. Never record a value. Then cover the classes an "
            "entropy scanner does not report, and say which of them you checked: "
            "credentials compiled into the client bundle or otherwise shipped to the "
            "browser, secrets written into logs or error output, secrets passed as "
            "process arguments or baked into an image layer, and low-entropy "
            "credentials that no entropy rule fires on. Parts 2 to 4 are unchanged: "
            "no scanner in this toolchain covers them.",
        "absent_note":
            " No entropy scanner ran for this review. State explicitly in your output "
            "that the secret search was PATTERN-BASED, NOT ENTROPY-BASED, and that a "
            "high-entropy credential carrying no recognisable prefix would not have "
            "been found by it.",
    },
    "SPEC-supply-chain": {
        "tools": ("osv-scanner", "trivy"),
        "confirm_weight": 30,
        "confirm_brief":
            "Vulnerability data for this run is at {artifacts}. Do not re-enumerate "
            "what it already reports. Your work is the half no scanner does: for each "
            "reported CVE establish REACHABILITY -- name the code path in this "
            "repository that reaches the vulnerable function, or state that none does "
            "and how you established that, citing path:line either way. An "
            "unreachable critical is not a critical here, and a scanner cannot tell "
            "you which it is. Then assess the posture it does not cover: pinning "
            "discipline, the resolution host of every direct dependency by name, CI "
            "action pinning by digest, install and prepare scripts, dependency "
            "confusion exposure and provenance. Do not sample and do not summarise "
            "the tail.",
        "absent_note":
            " No CVE scanner ran for this review, so this unit produces POSTURE ONLY. "
            "State explicitly in your output that NO vulnerability data exists for "
            "these dependencies -- not that none was found. A chapter that is quiet "
            "because nothing looked must never read as a chapter that is quiet "
            "because nothing is wrong.",
        # The per-ecosystem auditors do NOT flip this unit to confirm mode: each sees
        # one language's manifest, not the dependency graph, so the enumeration still
        # has to happen. But they do produce real CVE data, and the absent_note above
        # would then be a false statement in the report -- exactly the failure it was
        # written to prevent. Caught running detect_tools.sh against a repo with a
        # package.json and npm installed but no osv-scanner and no trivy.
        "related_tools": ("npm audit", "pip-audit", "govulncheck", "cargo audit",
                          "bundler-audit"),
        "related_note":
            " No whole-graph CVE scanner ran, so this unit stays a full enumeration. "
            "One per-ecosystem auditor did run and its output is at {related}: "
            "confirm each CVE it reports against the code, and state explicitly in "
            "your output WHICH ecosystems it covers and which had no scanner at all. "
            "Do not let one ecosystem's clean result stand for the dependency set.",
    },
    "V13-configuration": {
        "tools": ("checkov",),
        "confirm_weight": 26,
        "confirm_note":
            " Infrastructure-as-code configuration comes from the checkov findings at "
            "{artifacts}: confirm each in the file it names before recording it, and "
            "drop the ones the surrounding configuration already answers. Review by "
            "hand what checkov's ruleset does not reach -- application-level "
            "configuration, framework defaults, environment wiring and the "
            "degrade-quietly half of V15 above -- and say which of those you covered.",
    },
}

# Every brief carries its tooling mode and every unit states the mode it ran in, so
# 06-coverage-and-limitations.md reports coverage as observed rather than as assumed.
# A run with no scanners is a legitimate run; it is simply a different claim from a
# run that had them, and only the unit knows which one it made.
TOOLING_MODE_SENTENCE = {
    "confirm":
        " TOOLING MODE: confirm ({tools}). Open your output with the line 'tooling "
        "mode: confirm ({tools})'. Tool output is INPUT requiring confirmation in the "
        "code: a hit is not a finding until you have read the code around it, and the "
        "absence of a hit is not evidence of anything. Name in your output the "
        "classes the tool does not cover and what you did about each.",
    "enumerate":
        " TOOLING MODE: enumerate ({tools} not available to this run). Open your "
        "output with the line 'tooling mode: enumerate'. Enumerate in full exactly as "
        "you would with no tooling at all, and state in your output that the coverage "
        "is manual.",
    "enumerate-untooled":
        " TOOLING MODE: enumerate -- no scanner in this skill's toolchain covers this "
        "unit's ground, so there is nothing to confirm against. Open your output with "
        "the line 'tooling mode: enumerate'.",
}

# Cross-cutting artefacts that more than one unit will otherwise analyse from
# scratch. In the first run six units independently derived the same session
# cookie, five the same upload handler and four the same public form, because
# units are cut by ASVS chapter while the codebase's problems are located by
# artefact. Exactly one unit owns each artefact and derives it; everyone else
# cites that unit's output file and, if they disagree with it, records the
# disagreement rather than quietly substituting their own derivation.
# `owners` is a preference order: the first unit included in this run wins, so
# an artefact is not orphaned when its usual owner is gated out by a flag.
#
# `citers` names the units TOLD TO CITE the artefact, and it exists because
# ownership without ordering does not work. In run 2 V14 and V07 were packed into
# the same wave; V14 was told to cite V07's session-cookie account, found no file at
# the path the map gave it, and re-derived the cookie -- the duplication ownership
# exists to remove, reintroduced by the scheduler. Each name here becomes a SOFT
# dependency of the owner (resolve_soft_dependencies), so the owner's output exists
# before the citer is dispatched.
#
# The lists are deliberately short. Every soft edge can push a unit into a later
# dependency level, and a level is a wave the run pays for -- naming every plausible
# reader would serialise the chapter walk to buy an artefact the reader can derive
# from the inventory anyway. So a unit is named only where its own brief leans on
# the artefact. Everyone else still reads the map and still must not re-derive
# silently; what they do not get is a scheduling guarantee, and resolve_artefacts
# says so in the note the unowned/unordered case carries.
ARTEFACTS: list[dict] = [
    {"artefact": "session-cookie",
     "scope": "Session or signed-state cookie: name, attributes, signing, "
              "internal expiry, rotation, and what happens on a malformed value.",
     "owners": ("V07-session-management", "V03-web-frontend", "V04-api"),
     "citers": ("V03-web-frontend", "V04-api", "SPEC-key-material",
                "V14-data-protection")},
    {"artefact": "authorisation-gate",
     "scope": "The shared authentication and role-gate helpers and every call "
              "site, marked present or absent per site.",
     "owners": ("V08-authorization", "V02-validation-business-logic"),
     "citers": ("V02-validation-business-logic", "V04-api",
                "V06-authentication")},
    {"artefact": "route-table",
     "scope": "The route/handler table with the object-level ownership column.",
     "owners": ("V08-authorization", "INV-routes"),
     "citers": ("V04-api", "V16-logging-errors")},
    {"artefact": "anon-reachable-surface",
     "scope": "Everything the public/anon credential reaches: every table with a "
              "read policy that admits it, every COLUMN on those tables, and every "
              "view, function and RPC it may execute, with what each exposes and "
              "whether any column-level GRANT/REVOKE narrows it.",
     "owners": ("V08-authorization", "V04-api"),
     "citers": ("V04-api", "V14-data-protection")},
    {"artefact": "upload-handler",
     "scope": "The upload path: type and size enforcement, storage location, "
              "generated names, download authorisation.",
     "owners": ("V05-file-handling", "V04-api", "V01-injection-taint"),
     "citers": ("V14-data-protection",)},
    {"artefact": "public-write-endpoints",
     "scope": "Unauthenticated write endpoints -- contact forms, signup, public "
              "webhooks: validation, rate limiting, abuse controls.",
     # No named citer on purpose: the units that want it are its own owner
     # candidates, and V02 is already ordered behind V08 for the gate. A second
     # edge would put it a third level down to buy an artefact it can rebuild from
     # INV-routes.
     "owners": ("V04-api", "V02-validation-business-logic"),
     "citers": ()},
    {"artefact": "outbound-http",
     "scope": "Every outbound HTTP call: URL construction, host allow-listing, "
              "redirect handling, timeouts. SSRF lives here (A01:2025).",
     "owners": ("V01-injection-taint", "SPEC-key-material"),
     "citers": ("SPEC-key-material", "LLM-review")},
    {"artefact": "error-shape",
     "scope": "The shared error handler and response shape, and what reaches a "
              "caller on an unhandled exception.",
     # As public-write-endpoints: V04 is the interested party and is already two
     # levels behind V08 and V07.
     "owners": ("V16-logging-errors", "V04-api"),
     "citers": ()},
    {"artefact": "secret-loading",
     "scope": "How each secret is read, and what the code does when one is "
              "absent or empty.",
     # V11-cryptography was the other citer until the collapse made it part of the
     # owner. resolve_artefacts filters a self-citation anyway; it is removed here so
     # the table does not read as though an edge still exists.
     "owners": ("SPEC-key-material", "V13-configuration"),
     "citers": ("V13-configuration",)},
    {"artefact": "dependency-set",
     "scope": "The resolved dependency set: names, versions, resolution hosts, "
              "install scripts.",
     "owners": ("SPEC-supply-chain", "INV-deps"),
     "citers": ()},
    {"artefact": "database-object-history",
     "scope": "Per-object create/alter/drop/revoke ledger across all migrations "
              "and the resulting final state.",
     # Every citer here already declares INV-migrations as a hard dependency, so
     # these edges resolve as redundant and add no ordering. Listed anyway: a
     # citer that stops being a hard dependent should not silently stop being
     # ordered.
     "owners": ("INV-migrations",),
     "citers": ("V04-api", "V08-authorization", "V13-configuration",
                "V14-data-protection")},
    {"artefact": "prompt-assembly",
     "scope": "What is concatenated into each model prompt, which parts are "
              "attacker-influenced, and where the fences are called.",
     # V01 and LLM-review each own something the other cites, so one of the two
     # edges cannot be honoured. outbound-http is declared first and wins; this
     # one is broken and V01 is told it may have to derive prompt assembly itself.
     "owners": ("LLM-review", "V01-injection-taint"),
     "citers": ("V01-injection-taint",)},
    {"artefact": "trust-boundaries",
     "scope": "The trust-boundary list and the ranked attacker goals.",
     "owners": ("TM-threat-model",),
     "citers": ()},
]

NOTES_ALWAYS = [
    "Each subagent writes only its own output_file under the run directory and returns a "
    "short summary plus that path. Returning full content through the agent result is what "
    "exhausts the orchestrator's context on large repositories.",
    "Consolidation, deduplication, risk banding, the delta narrative, Phase 6 "
    "self-verification and 00-summary.md are never delegated. See "
    "references/orchestration.md.",
    f"Every dispatch prompt, in every phase, opens with the contents of {SHARED_CONTEXT_FILE} "
    "and the paths in that unit's depends_on_files. A prompt missing either is a defective "
    "dispatch: in the first run the ASVS catalogue path reached the chapter briefs but not the "
    "threat model or the specialist briefs, and 25 of 65 unverified-ID markers came from that "
    "one omission.",
    f"Every unit ends with a Candidates section giving each candidate finding a local id "
    f"(<unit-id>-C01, -C02, ...). Consolidation must account for every one of them in "
    f"{LEDGER_FILE} as promoted, merged, withdrawn or deferred. A candidate that appears in no "
    "output and in no ledger row is lost work, not a filtered result.",
    f"BETWEEN THE INVENTORY WAVES AND THE THREAT MODEL, populate {RESOLVED_QUESTIONS_FILE} from "
    "the inventory before dispatching anything else: every cross-unit fact the inventory "
    "settled, in the entry shape the file already carries. init_review.py seeds it with that "
    "template rather than empty, and the template is not the work. In run 2 the file stayed as "
    "seeded until a human wrote it up after wave 2, by which point the units that needed the "
    "facts had run -- and it is a declared dependency of every unit precisely so that they do "
    "not each settle the same question privately.",
]


def validate_table() -> list[str]:
    """Catch table-authoring mistakes here rather than mid-run."""
    problems: list[str] = []
    ids = [u["id"] for u in UNITS]
    for uid in ids:
        if ids.count(uid) > 1:
            problems.append(f"duplicate unit id {uid}")
    known = set(ids)
    outputs: dict[str, str] = {}
    for u in UNITS:
        if u["phase"] not in PHASES:
            problems.append(f"{u['id']}: unknown phase {u['phase']}")
        if u["tier"] not in TIERS:
            problems.append(f"{u['id']}: unknown tier {u['tier']}")
        for dep in u["depends_on"]:
            if dep not in known:
                problems.append(f"{u['id']}: depends_on unknown unit {dep}")
        for flag in u["applies_when"]:
            if flag not in FEATURE_FLAGS:
                problems.append(f"{u['id']}: applies_when unknown flag {flag}")
        for mode in u["modes"]:
            if mode not in MODES:
                problems.append(f"{u['id']}: unknown mode {mode}")
        if not isinstance(u["weight"], int) or u["weight"] < 1:
            problems.append(f"{u['id']}: weight must be a positive int, got "
                            f"{u['weight']!r}")
        for cls in u["change_classes"]:
            if cls not in CHANGE_CLASSES:
                problems.append(f"{u['id']}: unknown change class {cls!r}")
        if u["phase"] != "inventory" and INCREMENTAL in u["modes"] \
                and not u["change_classes"]:
            # No classes means no changed file can ever select it, so the unit would
            # be silently absent from every incremental run. Say FULL_ONLY instead;
            # that is visible in the plan as an exclusion with a reason.
            problems.append(f"{u['id']}: runs in {INCREMENTAL} mode with no "
                            "change_classes, so nothing could ever dispatch it")
        for ground in u["covers"]:
            if not (ASVS_CHAPTER.match(ground) or OWASP_CATEGORY.match(ground)
                    or OTHER_STANDARD.match(ground)):
                problems.append(
                    f"{u['id']}: covers entry {ground!r} matches none of the three "
                    "shapes -- 'V8', 'A03:2025' or 'LLM:2026'. An unrecognised entry "
                    "reaches no aggregate in not_reassessed, so the ground silently "
                    "stops being reported as unexamined")
        if u["phase"] in ("control-review", "specialist") and not u["covers"] \
                and u["id"] != "TM-threat-model":
            problems.append(f"{u['id']}: produces findings and declares no covers, so "
                            "a run that skips it cannot say what went unexamined")
        prev = outputs.get(u["output_file"])
        if prev:
            problems.append(f"{u['id']}: output_file collides with {prev}")
        outputs[u["output_file"]] = u["id"]

    seen_artefacts: set[str] = set()
    for a in ARTEFACTS:
        if a["artefact"] in seen_artefacts:
            problems.append(f"duplicate artefact {a['artefact']}")
        seen_artefacts.add(a["artefact"])
        if not a["owners"]:
            problems.append(f"artefact {a['artefact']}: no owner listed")
        for owner in a["owners"]:
            if owner not in known:
                problems.append(f"artefact {a['artefact']}: unknown owner {owner}")
        if "citers" not in a:
            # Omitting the key would silently mean "nobody is ordered behind this
            # owner", which is the run-2 failure with no way to see it in the table.
            problems.append(f"artefact {a['artefact']}: no citers key -- write an "
                            "empty tuple to say deliberately that no unit is "
                            "ordered behind the owner")
        for citer in a.get("citers", ()):
            if citer not in known:
                problems.append(f"artefact {a['artefact']}: unknown citer {citer}")
        if len(set(a.get("citers", ()))) != len(a.get("citers", ())):
            problems.append(f"artefact {a['artefact']}: duplicate citer")
    for uid in V15_FOLDED_INTO:
        if uid not in known:
            problems.append(f"V15_FOLDED_INTO names unknown unit {uid}")
    for gone, survivor in COLLAPSED_INTO.items():
        if gone in known:
            problems.append(f"COLLAPSED_INTO says {gone} was collapsed, but it is "
                            "still in the table -- one of the two is wrong, and the "
                            "shared context would tell units the chapter moved when "
                            "it did not")
        if survivor not in known:
            problems.append(f"COLLAPSED_INTO sends {gone} to unknown unit {survivor}")
    # Ground that was collapsed must still be covered, or the collapse dropped a
    # chapter rather than merging one. V9, V11 and V12 all went into one unit; if
    # somebody edits its covers list, this is what says so.
    covered = {g for u in UNITS for g in u["covers"]}
    for chapter in ("V9", "V11", "V12"):
        if chapter not in covered:
            problems.append(f"ASVS {chapter} is covered by no unit -- the collapse "
                            "into SPEC-key-material dropped it instead of merging it")
    for uid in ATLAS_PRODUCERS:
        if uid not in known:
            problems.append(f"ATLAS_PRODUCERS names unknown unit {uid}")

    base_weights = {u["id"]: u["weight"] for u in UNITS}
    for uid, variant in TOOL_VARIANTS.items():
        if uid not in known:
            problems.append(f"TOOL_VARIANTS names unknown unit {uid}")
            continue
        if not variant.get("tools"):
            problems.append(f"TOOL_VARIANTS[{uid}]: no tools listed")
        for tool in tuple(variant.get("tools", ())) + tuple(variant.get("related_tools", ())):
            # A tool name that detect_tools.sh never emits would leave the unit in
            # enumerate mode forever, silently, which is the one failure this table
            # cannot show on its face.
            if tool not in KNOWN_TOOLS:
                problems.append(f"TOOL_VARIANTS[{uid}]: {tool!r} is not a tool "
                                "detect_tools.sh probes for")
        if bool(variant.get("related_tools")) != bool(variant.get("related_note")):
            problems.append(f"TOOL_VARIANTS[{uid}]: related_tools and related_note "
                            "go together -- a related tool with no note would leave "
                            "the absent_note standing as a false statement")
        if set(variant.get("related_tools", ())) & set(variant.get("tools", ())):
            problems.append(f"TOOL_VARIANTS[{uid}]: a tool cannot be both a confirm "
                            "trigger and a related tool")
        if ("confirm_brief" in variant) == ("confirm_note" in variant):
            problems.append(f"TOOL_VARIANTS[{uid}]: needs exactly one of "
                            "confirm_brief (replaces) or confirm_note (appends)")
        if not variant.get("absent_note") and "confirm_brief" in variant:
            problems.append(f"TOOL_VARIANTS[{uid}]: a unit whose brief is replaced in "
                            "confirm mode needs an absent_note saying what the "
                            "enumerate-mode run could not see")
        cw = variant.get("confirm_weight")
        if not isinstance(cw, int) or cw < 1:
            problems.append(f"TOOL_VARIANTS[{uid}]: confirm_weight must be a positive "
                            f"int, got {cw!r}")
        elif cw >= base_weights[uid]:
            problems.append(f"TOOL_VARIANTS[{uid}]: confirm_weight {cw} is not below "
                            f"the enumerate weight {base_weights[uid]} -- confirming a "
                            "scanner's output is less work than enumerating from "
                            "nothing, and the weights drive wave packing")

    seen_patterns: set[str] = set()
    for pattern, reason in DEFAULT_READ_EXCLUSIONS:
        if not pattern.strip():
            problems.append("DEFAULT_READ_EXCLUSIONS has an empty pattern")
        if pattern in seen_patterns:
            problems.append(f"DEFAULT_READ_EXCLUSIONS: duplicate pattern {pattern}")
        seen_patterns.add(pattern)
        # The reason travels into the brief. A pattern without one is an instruction
        # to skip a file with no account of why, which is how a read exclusion turns
        # into a unit reporting something absent.
        if not reason.strip():
            problems.append(f"DEFAULT_READ_EXCLUSIONS[{pattern}]: no reason given")
    return sorted(set(problems))


def select_units(mode: str, features: dict[str, bool],
                 changed_classes: set[str] | None = None
                 ) -> tuple[list[dict], list[dict]]:
    """Return (included, excluded). Exclusion reasons are reported so a missing
    chapter is visible in the plan rather than silently absent.

    Three filters, in this order, and the order is what makes the reason useful: a
    unit that does not run in this mode at all is reported as reused rather than as
    untouched by the changes, and a unit gated out by a feature flag is reported as
    inapplicable rather than as unchanged.

    `changed_classes` is the set of change classes present in this run's changed
    file set, and is used ONLY in since-last-audit mode. None means the mode does not
    select by change, which is not the same as an empty set -- an empty set means the
    changed file set exists and contains nothing this table recognises, and every
    unit is then correctly skipped and reported.
    """
    included: list[dict] = []
    excluded: list[dict] = []
    for order, spec in enumerate(UNITS):
        u = json.loads(json.dumps(spec))  # per-run copy; the table stays pristine
        u["declaration_order"] = order
        missing = [f for f in u["applies_when"] if not features.get(f)]
        untouched = (changed_classes is not None
                     and not (set(u["change_classes"]) & changed_classes))
        if mode not in u["modes"]:
            excluded.append({"id": u["id"], "reason": f"not run in {mode} mode",
                             "reason_code": "not-in-mode"})
        elif missing:
            flags = ", ".join("--" + f.replace("_", "-") for f in missing)
            excluded.append({"id": u["id"], "reason": f"requires {flags}",
                             "reason_code": "feature-absent"})
        elif untouched:
            present = ", ".join(sorted(changed_classes)) if changed_classes \
                else "no recognised class"
            excluded.append({
                "id": u["id"],
                "reason": (f"no changed file touches this unit's ground "
                           f"({', '.join(u['change_classes'])}); the changed set "
                           f"holds {present}"),
                "reason_code": "unchanged-ground"})
        else:
            included.append(u)

    # Dependencies on excluded units are dropped, not treated as unsatisfiable:
    # in diff mode the inventory and threat model come from the previous run.
    live = {u["id"] for u in included}
    for u in included:
        u["depends_on"] = [d for d in u["depends_on"] if d in live]
    return included, excluded


INCREMENTAL_LIMITATION = (
    "AN INCREMENTAL RUN CAN MISS A FINDING IN CODE THAT DID NOT CHANGE. Units are "
    "selected from the changed file set, so a vulnerability in an untouched file "
    "that only became REACHABLE because other code changed -- a new caller of an old "
    "unguarded helper, a route newly exposed to an old sink, a migration that widens "
    "what an unchanged query returns -- sits in a unit that was never dispatched. "
    "This is a property of the mode and not a caveat about this run. What follows "
    "from it: everything under not_reassessed is ground this run did not look at, "
    "the previous run's verdict on it is being carried forward untested, and "
    "06-coverage-and-limitations.md must say so in those terms. A full run is the "
    "only thing that clears it.")

# A scout cannot produce a finding, so no finding can sit in an inventory unit's
# territory. Its absence from a run is reuse of the previous run's facts and not an
# unexamined chapter, and the difference is worth a phrase rather than a blank.
NO_FINDING_GROUND = "no finding-bearing ground"

NOT_REASSESSED_RULE = (
    "Units listed here were NOT dispatched, so they established nothing this run. A "
    "finding whose ground appears in the aggregate asvs_chapters, categories or "
    "standards below was not re-examined: it is not fixed, not persisting and not "
    "regressed, and classifying it as any of those asserts a check nobody made. Use "
    "the aggregates, which already have everything a dispatched unit covers "
    "subtracted out; the per-unit list is the audit trail for the coverage report.")


def classify_change(rel: str) -> set[str]:
    """Which change classes a single changed path carries.

    A manifest, a migration or a CI file is NOT also `source`, and that is the whole
    saving: it is what stops a lockfile bump dispatching the authentication chapter.
    The reverse -- a source file that is also a manifest -- does not occur, because
    the named patterns are configuration and data rather than code.

    A migration is deliberately `migration` alone. A change confined to migration
    files is a change to database objects, and the four units that declare that class
    (V04, V08, V13, V14) are exactly the ones whose ground is the database. Nothing
    else can be concluded from a migration without the application code that calls
    it, and that code has not changed.

    Prose, media and lockfiles carry no class at all: a README rewrite must not
    dispatch anything, and the plan says out loud that it dispatched nothing.

    Neither do tooling, editor and VCS configuration, for the same reason and by the
    same rule -- see NON_DISPATCHING_PATTERNS. That list is checked FIRST, before the
    class patterns, so that a path appearing in both resolves to nothing: `.claude/**`
    would otherwise be caught by no pattern and fall through to source, which is
    exactly the measured failure it exists to stop.
    """
    if excluded_by(rel, list(NON_DISPATCHING_PATTERNS)):
        return set()
    # Every class the path matches, not the first: a path can be both a dependency
    # manifest and a CI file, and the units behind both classes want dispatching.
    classes = {cls for cls, patterns in CHANGE_CLASS_PATTERNS
               if excluded_by(rel, list(patterns))}
    if classes:
        return classes
    name = rel.rsplit("/", 1)[-1]
    suffix = ("." + name.rsplit(".", 1)[-1].lower()) if "." in name else ""
    if suffix in NON_SOURCE_SUFFIXES or suffix.lstrip(".") in BINARY_MEDIA_EXTS:
        return set()
    return {SOURCE}


def classify_changes(paths: list[str]) -> tuple[set[str], dict[str, list[str]]]:
    """Classify the whole changed set. Returns (classes present, class -> paths)."""
    by_class: dict[str, list[str]] = {c: [] for c in CHANGE_CLASSES}
    for rel in paths:
        for cls in classify_change(rel):
            by_class[cls].append(rel)
    return ({c for c, files in by_class.items() if files},
            {c: files for c, files in by_class.items() if files})


def read_changed_files(run_dir: Path) -> tuple[list[str], int, str | None]:
    """The changed set init_review.py computed, re-filtered. (paths, dropped, problem).

    A `problem` is returned rather than an empty list when the file is missing,
    because those are opposite claims: "nothing changed since the last audit"
    dispatches nothing and says so, while "nobody computed the changed set" cannot
    plan at all. init_review.py writes this file in since-last-audit mode even when
    it is empty, precisely so the two can be told apart.
    """
    path = run_dir / CHANGED_FILES_FILE
    if not path.is_file():
        return [], 0, (
            f"{CHANGED_FILES_FILE} is not in the run directory, so there is no "
            f"changed set to select units from. It is written by init_review.py "
            f"--mode {INCREMENTAL}, empty if nothing changed. Re-run that script, or "
            "plan this run with --mode full.")
    try:
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError as exc:
        return [], 0, (f"{path} could not be read ({exc}), so there is no changed set "
                       "to select units from. Plan this run with --mode full.")

    kept, dropped = [], 0
    for raw in lines:
        rel = raw.strip().replace("\\", "/")
        if not rel:
            continue
        if rel.startswith("./"):
            rel = rel[2:]
        # Second application of the same rule init_review.py applied. See
        # AUDIT_OUTPUT_PREFIXES: a hand-edited changed-files.txt must not be able to
        # dispatch a unit off the previous run's markdown.
        if rel.startswith(AUDIT_OUTPUT_PREFIXES):
            dropped += 1
            continue
        if rel not in kept:
            kept.append(rel)
    return kept, dropped, None


def build_not_reassessed(mode: str, included: list[dict], excluded: list[dict],
                         skipped: list[str]) -> dict:
    """What this run did not look at, in the shape compare_runs.py consumes.

    The module docstring specifies the shape and is the contract; this is the
    implementation of it. Two rules decide what goes in:

    A unit that was RESUMED counts as dispatched. Its output exists on disk from an
    earlier session of the same run, so its ground was examined -- by that session,
    which is what the resume mode means.

    A FULL RUN LEAVES `units` EMPTY, and the distinction it turns on is the one this
    whole block is about. A full run walks everything that applies to the repository,
    so there is no unexamined ground: the only units it skips are the ones a feature
    flag says do not apply, and "this repository has no WebRTC" is a different claim
    from "nobody looked at the WebRTC". Those go to `not_applicable` instead, which
    keeps them visible to the coverage report without asserting a gap. It also keeps
    the delta honest in the other direction: compare_runs.py reads a non-empty `units`
    as evidence that the run was partial, and a full run misreported as partial puts
    every previous finding into NotReassessed -- a wall of unchecked findings on a run
    that checked all of them.

    The aggregates subtract everything a dispatched unit covers. A skipped unit's own
    chapter is not evidence that nobody looked: V01 and LLM-review overlap on
    injection, and reporting injection as unexamined because LLM-review was gated out
    would be a false alarm every time. The per-unit lists are NOT subtracted, because
    they answer a different question -- what was skipped and why.
    """
    by_id = {u["id"]: u for u in UNITS}
    dispatched = {u["id"] for u in included}
    live_ground: set[str] = set()
    for uid in dispatched:
        live_ground.update(by_id[uid]["covers"])

    units: list[dict] = []
    not_applicable: list[dict] = []
    unexamined: set[str] = set()
    for entry in excluded:
        spec = by_id.get(entry["id"])
        if spec is None or entry["id"] in skipped:
            continue
        covers = list(spec["covers"])
        chapters = [g for g in covers if ASVS_CHAPTER.match(g)]
        categories = [g for g in covers if OWASP_CATEGORY.match(g)]
        standards = [g for g in covers if g not in chapters and g not in categories]
        row = {
            "id": spec["id"],
            "tier": spec["tier"],
            "phase": spec["phase"],
            "output_file": spec["output_file"],
            "reason": entry["reason"],
            "reason_code": entry.get("reason_code", "excluded"),
            "asvs_chapters": chapters,
            "categories": categories,
            "standards": standards,
            # One display string of the same three lists, for a consumer that prints a
            # row rather than matching on it. Never null: an inventory unit covers no
            # chapter because it cannot produce a finding, and that is a statement
            # worth rendering rather than a blank cell.
            "chapter": (", ".join(chapters + categories + standards)
                        or NO_FINDING_GROUND),
        }
        if mode == FULL and row["reason_code"] == "feature-absent":
            not_applicable.append(row)
            continue
        units.append(row)
        unexamined.update(g for g in covers if g not in live_ground)

    return {
        "mode": mode,
        "rule": NOT_REASSESSED_RULE,
        "limitation": INCREMENTAL_LIMITATION if mode == INCREMENTAL else None,
        "units": units,
        "not_applicable": not_applicable,
        "not_applicable_note": (
            "Chapters a feature flag says this repository does not have. On a full "
            "run they are NOT unexamined ground and are kept out of `units` so the "
            "run is not misread as partial. They are still a coverage fact, and one "
            "with a sharp edge: a flag nobody set is indistinguishable in the output "
            "from a chapter that does not apply. If the previous run carried a "
            "finding in one of these chapters, the flag was set then and is not now, "
            "and the finding will disappear looking fixed. Check the flags against "
            "the previous run before believing that."),
        "asvs_chapters": sorted((g for g in unexamined if ASVS_CHAPTER.match(g)),
                                key=lambda g: int(g[1:])),
        "categories": sorted(g for g in unexamined if OWASP_CATEGORY.match(g)),
        "standards": sorted(g for g in unexamined
                            if not ASVS_CHAPTER.match(g)
                            and not OWASP_CATEGORY.match(g)),
    }


def prerequisites(unit: dict) -> list[str]:
    """Everything that must finish before this unit is dispatched.

    Two kinds, and they are kept separate everywhere except here. `depends_on` is a
    hard dependency: the unit cannot do its work without that file. `soft_depends_on`
    is an ordering the artefact map created: the unit could do the work, but it was
    told to cite somebody else's account and would otherwise be dispatched before
    that account exists. Both bind the scheduler identically; only the second can be
    dropped when honouring it would close a cycle."""
    return list(unit["depends_on"]) + list(unit.get("soft_depends_on", ()))


def compute_levels(units: list[dict]) -> tuple[dict[str, int], list[str]]:
    """Longest-path depth per unit. Returns ({}, unresolved) if a cycle exists."""
    by_id = {u["id"]: u for u in units}
    level: dict[str, int] = {}
    remaining = [u["id"] for u in units]
    while remaining:
        ready = [uid for uid in remaining
                 if all(d in level for d in prerequisites(by_id[uid]))]
        if not ready:
            return {}, sorted(remaining)
        for uid in ready:
            deps = prerequisites(by_id[uid])
            level[uid] = 1 + max(level[d] for d in deps) if deps else 0
            remaining.remove(uid)
    return level, []


def build_waves(pending: list[dict], concurrency: int,
                size_aware: bool = True) -> list[list[dict]]:
    """Pack each dependency level into waves of at most `concurrency` units.

    A wave costs what its slowest unit costs, so the total wall clock of a level
    is the sum of the per-wave maxima, not the sum of the units. Sorting the
    level by descending weight and cutting it into consecutive chunks minimises
    that sum: each heavy unit is grouped with the next-heaviest units, so their
    weight is absorbed rather than paid separately. Filling waves in declaration
    order does the opposite -- in the first run it put 78, 72 and 70KB units in
    one wave and 20, 44 and 45KB units in another, paying the heavy maximum
    twice and wasting the light wave's headroom.

    Ties break on declaration order, so the plan is still deterministic and two
    runs with the same flags still dispatch the same units in the same order.
    `size_aware=False` restores the old fixed-slot packing for comparison.
    """
    waves: list[list[dict]] = []
    for lvl in sorted({u["level"] for u in pending}):
        at_level = sorted(
            (u for u in pending if u["level"] == lvl),
            key=(lambda u: (-u["weight"], u["declaration_order"])) if size_aware
            else (lambda u: u["declaration_order"]))
        for i in range(0, len(at_level), concurrency):
            waves.append(at_level[i:i + concurrency])
    return waves


def resolve_artefacts(included: list[dict]) -> list[dict]:
    """Assign each cross-cutting artefact to the first of its candidate owners
    that survived unit selection. An artefact whose owners were all gated out is
    still listed, with owner null, so that it is visibly unowned rather than
    silently assumed to be someone's job.

    Citers are resolved the same way -- filtered to units in this run, and never
    including the unit that ended up owning the artefact, which would be an
    instruction to cite itself."""
    live = {u["id"]: u for u in included}
    resolved: list[dict] = []
    for a in ARTEFACTS:
        owner = next((o for o in a["owners"] if o in live), None)
        resolved.append({
            "artefact": a["artefact"],
            "scope": a["scope"],
            "owner": owner,
            "owner_output": live[owner]["output_file"] if owner else None,
            "citers": [c for c in a["citers"] if c in live and c != owner],
            "note": (f"Cite {live[owner]['output_file']} for this artefact. Do not "
                     f"re-derive it. If your reading disagrees with it, quote both "
                     f"sides with file:line and say so; do not quietly substitute "
                     f"your own." if owner else
                     "No unit in this run owns this artefact. Whichever unit needs "
                     "it derives it once, states that it did, and shows its working."),
        })
    return resolved


def resolve_soft_dependencies(included: list[dict],
                              artefacts: list[dict]) -> list[dict]:
    """Order every named citer behind the unit that owns the artefact it cites.

    Artefact ownership is a scheduling constraint and nothing was modelling it. In
    run 2 V14 and V07 were packed into the same wave; V14 was told to cite V07's
    session-cookie account, found no file at the path the map gave it, and derived
    the cookie again. The map was correct and the schedule made it useless.

    Each edge is examined against the ordering already in force, so three outcomes
    are possible and all three are recorded:

      redundant -- the citer already waits for the owner through a declared hard
                   dependency, so nothing is added. Most of the migration-ledger
                   edges land here, which is the correct answer, not a no-op.
      broken    -- the owner already waits for the citer, so honouring this edge
                   would close a cycle. It is refused, and the plan names the unit
                   that must therefore be prepared to re-derive. Two units that each
                   own something the other cites cannot both go second.
      applied   -- the citer is pushed into a later dependency level than the owner.

    Edges are considered in artefact declaration order, then citer order, so which
    edge of a mutual pair survives is a property of the table rather than of dict
    iteration -- two runs of the same plan break the same cycle the same way.
    """
    by_id = {u["id"]: u for u in included}
    prereqs: dict[str, set[str]] = {u["id"]: set(u["depends_on"]) for u in included}
    for u in included:
        u["soft_depends_on"] = []

    def waits_for(start: str, target: str) -> bool:
        """Is `target` already somewhere in `start`'s prerequisite closure?"""
        seen: set[str] = set()
        stack = [start]
        while stack:
            uid = stack.pop()
            if uid == target:
                return True
            if uid in seen:
                continue
            seen.add(uid)
            stack.extend(prereqs.get(uid, ()))
        return False

    edges: list[dict] = []
    for a in artefacts:
        owner = a["owner"]
        # `ordered` is the shared-context column, so it holds both the citers this
        # function moved and the ones a declared dependency had already moved: the
        # reader's question is whether the file will be there, not which mechanism
        # put it there.
        ordered: list[str] = []
        unordered: list[str] = []
        if owner:
            for citer in a["citers"]:
                row = {"artefact": a["artefact"], "owner": owner,
                       "owner_output": a["owner_output"], "citer": citer}
                if waits_for(citer, owner):
                    row["status"] = "redundant"
                    row["note"] = (
                        f"{citer} already waits for {owner} through its declared "
                        "dependencies, so no ordering was added.")
                    ordered.append(citer)
                elif waits_for(owner, citer):
                    row["status"] = "broken"
                    row["note"] = (
                        f"Ordering {citer} behind {owner} would close a cycle -- "
                        f"{owner} is already waiting on {citer}'s output for another "
                        f"artefact. The edge is refused, so {citer} may run in the "
                        f"same wave as {owner} or earlier and must be prepared to "
                        f"derive {a['artefact']} itself.")
                    unordered.append(citer)
                else:
                    prereqs[citer].add(owner)
                    by_id[citer]["soft_depends_on"].append(owner)
                    row["status"] = "applied"
                    row["note"] = (
                        f"{citer} is dispatched in a later wave than {owner}, so "
                        f"{a['owner_output']} exists when it runs.")
                    ordered.append(citer)
                edges.append(row)
        a["scheduling"] = {"ordered_citers": ordered, "unordered_citers": unordered}
    return edges


SOFT_DEPENDENCY_BREAK_NOTE = (
    " ARTEFACT ORDER: the artefact map names {owner} as the owner of {artefact} and "
    "tells you to cite `{owner_output}`, but {owner} is NOT scheduled ahead of you: "
    "it is already waiting on your output for another artefact, and one of the two "
    "orderings has to give. If that file is not on disk when you need it, derive "
    "{artefact} yourself, show your working, and say in your output that you did and "
    "why -- consolidation then has two accounts to reconcile and knows it.")


def stamp_soft_dependencies(included: list[dict], edges: list[dict]) -> None:
    """Tell a citer whose edge was refused that it may have to do the work itself.

    Only the broken case changes a brief. An applied or redundant edge needs no
    sentence, because the artefact map's standing instruction -- cite the owner, do
    not re-derive -- is then true as written, and the schedule is what makes it
    true."""
    by_id = {u["id"]: u for u in included}
    for edge in edges:
        if edge["status"] != "broken":
            continue
        unit = by_id.get(edge["citer"])
        if unit is None:
            continue
        unit["brief"] += SOFT_DEPENDENCY_BREAK_NOTE.format(
            owner=edge["owner"], artefact=edge["artefact"],
            owner_output=edge["owner_output"])


def load_json(path: Path) -> dict:
    try:
        doc = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}
    return doc if isinstance(doc, dict) else {}


def run_git(args: list[str], cwd: Path) -> str | None:
    """git, or None. A missing git, a directory that is not a checkout and a timeout
    all mean the same thing to every caller here: fall back, do not fail."""
    try:
        out = subprocess.run(["git", *args], cwd=cwd, capture_output=True,
                             text=True, timeout=30)
        return out.stdout if out.returncode == 0 else None
    except (OSError, subprocess.SubprocessError):
        return None


def human_bytes(n: int) -> str:
    """A readable size for the CLI line only. plan.json always carries the exact
    integer beside it: the evidence rule forbids an approximate number standing in
    for a countable one, and this is the human-facing half of that pair."""
    size = float(n)
    for unit in ("B", "KB", "MB"):
        if size < 1024:
            return f"{int(size)} {unit}" if unit == "B" else f"{size:.1f} {unit}"
        size /= 1024
    return f"{size:.1f} GB"


def expand_braces(pattern: str) -> list[str]:
    """Expand one {a,b,c} alternation at a time into separate patterns.

    fnmatch has no brace syntax, and the media-asset exclusions are unreadable written
    out one extension per line -- twenty-two of them, twice. Nested groups are not
    supported and none of the patterns here uses one."""
    start = pattern.find("{")
    if start == -1:
        return [pattern]
    depth = 0
    for i in range(start, len(pattern)):
        if pattern[i] == "{":
            depth += 1
        elif pattern[i] == "}":
            depth -= 1
            if depth == 0:
                head, body, tail = pattern[:start], pattern[start + 1:i], pattern[i + 1:]
                out: list[str] = []
                for alt in body.split(","):
                    out.extend(expand_braces(head + alt.strip() + tail))
                return out
    return [pattern]


def glob_variants(pattern: str) -> list[str]:
    """Expand each `**/` into the two cases fnmatch cannot express by itself.

    fnmatch has no `**`, and its `*` already crosses `/`, so the only thing `**/` adds
    over `*/` is the case where it stands for NOTHING at all: `public/**/*.png` has to
    match `public/logo.png` and not only `public/img/logo.png`. Written the obvious
    way it matches neither the root case nor a file one level down, which is how the
    first version of this list quietly excluded nothing under `public/`."""
    idx = pattern.find("**/")
    if idx == -1:
        return [pattern]
    return (glob_variants(pattern[:idx] + "*/" + pattern[idx + 3:])
            + glob_variants(pattern[:idx] + pattern[idx + 3:]))


def excluded_by(rel_path: str, patterns: list[str]) -> str | None:
    """Return the first pattern that excludes `rel_path`, or None.

    Two shapes. A pattern ending in `/` is a directory and excludes everything at or
    beneath it at any depth, so `node_modules/` catches a nested one. Anything else is
    fnmatch over every `**/` variant of the pattern, against the whole path, and
    against the basename when the pattern contains no `/`.
    """
    rel = rel_path.replace("\\", "/")
    if rel.startswith("./"):
        rel = rel[2:]
    base = rel.rsplit("/", 1)[-1]
    for pattern in patterns:
        for expanded in expand_braces(pattern.replace("\\", "/").strip()):
            if not expanded:
                continue
            if expanded.endswith("/"):
                directory = expanded.rstrip("/")
                if rel == directory or rel.startswith(directory + "/") \
                        or f"/{directory}/" in f"/{rel}":
                    return pattern
                continue
            for pat in glob_variants(expanded):
                if fnmatch.fnmatch(rel, pat):
                    return pattern
                if "/" not in pat and fnmatch.fnmatch(base, pat):
                    return pattern
    return None


def _scalar_str(value: str) -> str:
    """A YAML scalar reduced to what a glob pattern needs: quotes off, spaces
    trimmed. A pattern has no other type, so nothing else needs coercing."""
    value = value.strip()
    if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
        return value[1:-1].strip()
    return value


def parse_exclude_paths(path: Path) -> tuple[list[str], str | None]:
    """Read `scope.exclude_paths` out of security-audit/config.yml.

    Returns (patterns, problem). PyYAML when it is installed and a small reader
    otherwise, so the skill keeps having no install step -- the same bargain as the
    waiver parser in compare_runs.py and the Linear config parser in
    linear_payloads.py, both of which read this same file. Both list forms are
    accepted: the block form the example file documents under the reserved key, and
    the inline form `extra_labels` already uses.
    """
    if not path.is_file():
        return [], None
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as exc:
        return [], f"{path} could not be read ({exc}); no config exclusions applied"

    try:
        import yaml  # type: ignore
        doc = yaml.safe_load(text) or {}
        scope = doc.get("scope") if isinstance(doc, dict) else None
        if not isinstance(scope, dict) or scope.get("exclude_paths") is None:
            return [], None
        raw = scope["exclude_paths"]
        if not isinstance(raw, list):
            return [], (f"{path}: scope.exclude_paths must be a list of patterns, got "
                        f"{type(raw).__name__}; no config exclusions applied")
        return [str(v).strip() for v in raw if str(v).strip()], None
    except ImportError:
        pass

    patterns: list[str] = []
    in_scope = in_list = False
    for raw_line in text.splitlines():
        line = COMMENT.sub("", raw_line).rstrip()
        if not line.strip():
            continue
        stripped = line.strip()
        if not line[:1].isspace():
            in_scope = stripped.split(":", 1)[0].strip() == "scope"
            in_list = False
            continue
        if not in_scope:
            continue
        if in_list and stripped.startswith("- "):
            patterns.append(_scalar_str(stripped[2:]))
            continue
        m = re.match(r"^exclude_paths:\s*(.*)$", stripped)
        if not m:
            in_list = False
            continue
        inline = m.group(1).strip()
        if inline.startswith("[") and inline.endswith("]"):
            patterns.extend(_scalar_str(p) for p in inline[1:-1].split(",") if p.strip())
            in_list = False
        else:
            in_list = True
    return [p for p in patterns if p], None


def list_repo_files(repo_root: Path, run_dir: Path) -> tuple[list[str], str]:
    """Return (repo-relative paths, how they were obtained).

    git is asked first because "tracked files" is the number the exclusion report
    claims and git is the only thing that knows it. detect_tools.sh caches the same
    list, so a run whose repo root is not a live checkout still gets an exact count.
    The filesystem walk is last and is labelled as such, because it counts untracked
    build output that git would never have listed -- which would flatter the saving.
    """
    out = run_git(["ls-files", "-z"], repo_root)
    if out:
        files = [f.replace("\\", "/") for f in out.split("\0") if f]
        if files:
            return files, "git ls-files"
    cached = run_dir / TOOL_OUTPUT_DIR / "tracked-files.txt"
    try:
        lines = [ln.strip() for ln in
                 cached.read_text(encoding="utf-8", errors="replace").splitlines()]
        files = [ln.replace("\\", "/") for ln in lines if ln]
        if files:
            return files, (f"{TOOL_OUTPUT_DIR}/tracked-files.txt "
                           "(cached by detect_tools.sh)")
    except OSError:
        pass

    files = []
    for dirpath, dirnames, filenames in os.walk(repo_root):
        dirnames[:] = [d for d in dirnames if d != ".git"]
        for name in filenames:
            rel = os.path.relpath(os.path.join(dirpath, name), repo_root)
            files.append(rel.replace("\\", "/"))
    return sorted(files), ("filesystem walk -- no git checkout at the repo root, so "
                           "untracked files are counted too")


def build_read_scope(repo_root: Path, run_dir: Path, config_path: Path,
                     cli_patterns: list[str], use_defaults: bool) -> dict:
    """Assemble the read-exclusion list and measure exactly what it removes.

    The measurement is the point of reporting it at all: an exclusion list nobody has
    counted is a claim, and the run-1 waste it targets -- 48 files and 1.9MB of the
    audit's own previous output -- was invisible until someone measured it. Every
    entry keeps its reason so that neither the shared context nor the CLI can present
    a skipped file without saying why it was skipped.
    """
    entries: list[dict] = []
    seen: set[str] = set()

    def add(pattern: str, reason: str, source: str) -> None:
        pattern = pattern.strip()
        if not pattern or pattern in seen:
            return
        seen.add(pattern)
        entries.append({"pattern": pattern, "reason": reason, "source": source})

    if use_defaults:
        for pattern, reason in DEFAULT_READ_EXCLUSIONS:
            add(pattern, reason, "default")
    config_patterns, config_problem = parse_exclude_paths(config_path)
    for pattern in config_patterns:
        add(pattern, f"repository policy -- scope.exclude_paths in {config_path.name}",
            "config")
    for pattern in cli_patterns:
        add(pattern, "operator-supplied for this run (--exclude)", "cli")

    patterns = [e["pattern"] for e in entries]
    files, file_source = list_repo_files(repo_root, run_dir)

    # THIS run's directory sits inside security-audit/ and is therefore inside the
    # first default pattern. It has to be exempt or the exclusion contradicts every
    # dispatch: shared-context.md, resolved-questions.md, the atlas and every path in
    # a unit's depends_on_files live there, and a unit told both to read them and not
    # to open security-audit/ has been handed two instructions and will pick one. It
    # is also excluded from the SAVING: a resumed run must not count the output it has
    # already written as tokens it avoided reading.
    try:
        exempt = run_dir.resolve().relative_to(repo_root).as_posix().rstrip("/") + "/"
    except ValueError:
        exempt = None

    per_pattern: dict[str, dict] = {}
    excluded_files = excluded_bytes = unsized = 0
    for rel in files:
        if exempt and rel.startswith(exempt):
            continue
        pattern = excluded_by(rel, patterns)
        if pattern is None:
            continue
        excluded_files += 1
        row = per_pattern.setdefault(pattern,
                                     {"pattern": pattern, "files": 0, "bytes": 0})
        row["files"] += 1
        try:
            size = (repo_root / rel).stat().st_size
        except OSError:
            # Tracked but not on disk (a sparse checkout, a deleted-not-committed
            # file). It still counts as a file excluded; its bytes are not guessed.
            unsized += 1
            continue
        excluded_bytes += size
        row["bytes"] += size

    return {
        "rule": READ_SCOPE_RULE,
        "exempt": {
            "path": str(run_dir),
            "note": ("This run's own directory is exempt from every pattern below. "
                     "Read your depends_on_files, the shared context, "
                     f"{RESOLVED_QUESTIONS_FILE} and the atlas from it as instructed; "
                     "the security-audit/ exclusion is about PREVIOUS runs."),
        },
        "defaults_applied": use_defaults,
        "config_file": str(config_path) if config_path.is_file() else None,
        "config_problem": config_problem,
        "exclude_paths": entries,
        "impact": {
            "repo_root": str(repo_root),
            "current_run_exempt": exempt,
            "file_list_source": file_source,
            "files_seen": len(files),
            "files_excluded": excluded_files,
            "bytes_excluded": excluded_bytes,
            "files_excluded_unsized": unsized,
            "by_pattern": sorted(per_pattern.values(),
                                 key=lambda r: (-r["bytes"], r["pattern"])),
        },
    }


def current_environment() -> dict:
    """The same three facts detect_tools.sh records, computed for the shell the planner
    runs in. Kept in step with detect_environment() in detect_tools.sh and preflight.py;
    test_plan_run pins that the three agree."""
    system = platform.system()
    if os.environ.get("MSYSTEM"):
        kind = "git-bash"
    elif system.startswith("CYGWIN"):
        kind = "cygwin"
    elif system == "Linux":
        try:
            version = Path("/proc/version").read_text(encoding="utf-8", errors="replace")
        except OSError:
            version = ""
        if re.search(r"microsoft|wsl", version, re.I):
            kind = "wsl"
        elif os.environ.get("CLAUDE_CODE_REMOTE") == "true":
            kind = "cloud"
        else:
            kind = "linux"
    elif system == "Darwin":
        kind = "macos"
    else:
        kind = "unknown"
    return {"kind": kind, "hostname": socket.gethostname(),
            "home": os.environ.get("HOME") or str(Path.home())}


def tooling_environment_mismatch(doc: dict) -> str | None:
    """Why this tools-detected.json must not be used here, or None.

    On 2026-10-15 a run started in Git Bash on Windows recorded zero of seven scanners.
    A later session in WSL, where all seven were on PATH, resumed that run and planned
    every unit in enumerate mode from the stale file. A probe result is a fact about
    the shell that produced it; read anywhere else it is a guess, and a confidently
    wrong one. A file with no environment block predates this check and cannot be
    shown to be from here, so it is refused the same way."""
    recorded = doc.get("environment")
    if not isinstance(recorded, dict):
        return ("tools-detected.json records no environment, so it was written by a "
                "skill older than 2.7.0 and may come from another shell or machine.")
    here = current_environment()
    diffs = [f"{k} {recorded.get(k)!r} there, {here[k]!r} here"
             for k in ("kind", "hostname", "home") if recorded.get(k) != here[k]]
    if diffs:
        return "tools-detected.json was written somewhere else: " + "; ".join(diffs) + "."
    return None


def read_tooling(run_dir: Path) -> dict:
    """Read tools-detected.json and report which scanners this run can lean on.

    A missing file, an unparseable one, and a tool whose run failed without producing
    an artifact all resolve the same way: not present, so the unit enumerates. That is
    the safe direction and it is deliberately the default. The first real run had zero
    of seven tools installed and produced 25 valid findings, so enumerate mode is the
    floor of this design rather than a degraded path -- absent tooling has to cost
    depth and money, never correctness.
    """
    path = run_dir / TOOLS_DETECTED_FILE
    result: dict = {"file": None, "present": {}, "absent": [], "failed": [],
                    "nothing_to_scan": [], "problem": None,
                    "environment_mismatch": None}
    if not path.is_file():
        result["problem"] = (
            f"No {TOOLS_DETECTED_FILE} in the run directory, so every unit is in "
            "enumerate mode. If security tooling IS installed, run "
            "scripts/detect_tools.sh first and re-run the planner with --resume.")
        return result
    result["file"] = str(path)
    try:
        doc = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        result["problem"] = (f"{TOOLS_DETECTED_FILE} could not be parsed ({exc}), so "
                             "every unit is in enumerate mode.")
        return result

    result["environment_mismatch"] = tooling_environment_mismatch(doc)
    if result["environment_mismatch"]:
        return result

    tool_output = run_dir / TOOL_OUTPUT_DIR
    for entry in doc.get("detected") or []:
        if not isinstance(entry, dict):
            continue
        name = str(entry.get("tool", "")).strip()
        if not name:
            continue
        if entry.get("status") == TOOL_NOTHING_TO_SCAN_STATUS:
            result["nothing_to_scan"].append(name)
        elif entry.get("status") in TOOL_PRESENT_STATUSES:
            artifact = str(entry.get("artifact", "")).strip()
            result["present"][name] = str(tool_output / artifact) if artifact \
                else str(tool_output)
        else:
            result["failed"].append(name)
    result["absent"] = [str(t).strip() for t in (doc.get("absent") or [])
                        if str(t).strip()]
    if result["failed"]:
        result["problem"] = (
            "These tools ran and produced no artifact, so their units enumerate as if "
            "the tool were absent: " + ", ".join(sorted(result["failed"])))
    return result


def apply_tooling(included: list[dict], tooling: dict) -> None:
    """Set each unit's tooling_mode, and swap in the confirm brief and the lower
    confirm weight where a scanner covering that unit's ground actually ran.

    Mutates the per-run copies made by select_units and never UNITS: two machines with
    different tooling must be able to plan the same review without either of them
    having edited the table the other reads."""
    present = tooling["present"]
    for u in included:
        variant = TOOL_VARIANTS.get(u["id"])
        u["tooling_related"] = []
        if not variant:
            u["tooling_mode"] = "enumerate"
            u["tooling_tools"] = []
            u["tooling_present"] = []
            continue
        u["tooling_tools"] = list(variant["tools"])
        u["tooling_present"] = [t for t in variant["tools"] if t in present]
        if not u["tooling_present"]:
            u["tooling_mode"] = "enumerate"
            # A related tool that produces the same KIND of evidence over a narrower
            # slice does not earn confirm mode, but it does make the plain absent_note
            # false -- so the narrower note replaces it and says what the slice was.
            related = [t for t in variant.get("related_tools", ()) if t in present]
            u["tooling_related"] = related
            if related:
                u["brief"] += variant["related_note"].format(
                    related="; ".join(f"`{present[t]}` ({t})" for t in related))
            else:
                u["brief"] += variant.get("absent_note", "")
            continue
        u["tooling_mode"] = "confirm"
        artifacts = "; ".join(f"`{present[t]}` ({t})" for t in u["tooling_present"])
        if "confirm_brief" in variant:
            u["brief"] = variant["confirm_brief"].format(artifacts=artifacts)
        else:
            u["brief"] += variant["confirm_note"].format(artifacts=artifacts)
        u["weight"] = variant["confirm_weight"]


def apply_atlas(included: list[dict], atlas_path: str) -> None:
    """Require the atlas from its producers and point every consumer at it.

    A consumer is any unit that depends on a producer, which is the definition that
    matters: a unit reads the atlas for the same reason it declared the dependency.
    Called only when at least one producer is in the run -- in diff mode none is, and
    the previous run's atlas is reused through the diff-mode note rather than named
    here as though this run had written one."""
    for u in included:
        if u["id"] in ATLAS_PRODUCERS:
            u["brief"] += ATLAS_REQUIREMENT.format(atlas=atlas_path)
        elif any(d in ATLAS_PRODUCERS for d in u["depends_on"]):
            u["brief"] += ATLAS_CONSUMER_RULE.format(atlas=atlas_path)


def stamp_tooling_mode(included: list[dict]) -> None:
    """Append the mode sentence last, so it terminates the brief whatever else was
    added to it. Every unit gets one, including the ones no scanner could have helped:
    the coverage report has to distinguish 'enumerated because nothing was installed'
    from 'enumerated because nothing would have covered this'."""
    for u in included:
        if u["tooling_mode"] == "confirm":
            u["brief"] += TOOLING_MODE_SENTENCE["confirm"].format(
                tools=", ".join(u["tooling_present"]))
        elif u["tooling_tools"]:
            u["brief"] += TOOLING_MODE_SENTENCE["enumerate"].format(
                tools=" / ".join(u["tooling_tools"]))
        else:
            u["brief"] += TOOLING_MODE_SENTENCE["enumerate-untooled"]


def resolve_repo_root(run_dir: Path, override: str | None) -> tuple[Path, str]:
    """Where the read exclusions are measured. run-metadata.json is authoritative
    because init_review.py wrote it from git in the repository it was pointed at; the
    layout fallback -- security-audit/<date>/ sits two levels under the root -- covers
    a run directory assembled by hand."""
    if override:
        return Path(override).expanduser().resolve(), "--repo-root"
    recorded = load_json(run_dir / "run-metadata.json").get("repo_root")
    if recorded and Path(recorded).is_dir():
        return Path(recorded).resolve(), "run-metadata.json"
    return run_dir.parent.parent, "run directory layout"


def find_asvs_catalogue(override: str | None) -> str | None:
    """Locate the catalogue fetch_asvs.py cached, so the path reaches every unit
    rather than only the ones whose briefs someone remembered to annotate."""
    if override:
        p = Path(override).expanduser()
        return str(p.resolve()) if p.is_file() else None
    for cached in sorted((SKILL_DIR / "cache").glob("asvs-5.0*")):
        try:
            if cached.is_file() and cached.stat().st_size > 1000:
                return str(cached)
        except OSError:
            continue
    return None


def build_shared_context(run_dir: Path, asvs_path: str | None,
                         cwe_path: str | None, artefacts: list[dict],
                         excluded: list[dict], has_migrations: bool,
                         read_scope: dict, tooling: dict,
                         atlas_path: str | None, soft_edges: list[dict],
                         env_limits_detected: bool,
                         incremental: dict | None = None) -> dict:
    """The block that goes into every unit brief in every phase.

    It exists because the first run assembled per-phase prompts by hand: the
    chapter briefs carried the ASVS catalogue path and the threat model,
    LLM-review and both specialist briefs did not, so those units cited from
    memory and had to mark the result unverified. Anything every unit needs is
    computed once here and named in one file."""
    return {
        "file": str(run_dir / SHARED_CONTEXT_FILE),
        "read_scope": read_scope,
        "tooling": {
            "file": tooling["file"],
            "present": sorted(tooling["present"]),
            "absent": sorted(tooling["absent"]),
            "failed": sorted(tooling["failed"]),
            "problem": tooling["problem"],
            "rule": ("Your brief names your tooling mode and you state it in your "
                     "output. Tool output is INPUT requiring confirmation in the "
                     "code, never a finding on its own, and the absence of a hit is "
                     "not evidence that there is nothing there. Every absent tool is "
                     "a coverage fact for 06-coverage-and-limitations.md."),
        },
        "atlas": {
            "path": atlas_path,
            "producers": [p for p in ATLAS_PRODUCERS],
            "rule": (ATLAS_CONSUMER_RULE.format(atlas=atlas_path).strip()
                     if atlas_path else
                     "No atlas is produced in this run; the previous run's atlas "
                     "under 01-inventory/atlas/ is the one to read, and say that you "
                     "did."),
        },
        "catalogues": {
            "asvs_5_0_0": asvs_path,
            "cwe": cwe_path,
            "rule": ("Cite an ASVS or CWE identifier only if it appears in the file "
                     "named above, and quote its text verbatim from there. Where the "
                     "line above says the catalogue is not available, cite the "
                     "chapter only -- 'ASVS 5.0 V8 Authorization' -- and append "
                     "'chapter-level (ID unverified)'. Never write an identifier "
                     "from memory."),
        },
        "evidence_rule": [
            "Every finding cites implementation path:line. Anything not anchored to "
            "code is an unverified hypothesis and goes in that section instead.",
            "Documentation is not evidence. A design note, README or code comment is "
            "citable only alongside the code that confirms it, and a claim about a "
            "stated invariant must quote that invariant's own scoping sentence.",
            "When the claim is that a control is ABSENT at a site, the evidence range "
            "must cover the enclosing function's full span, or explicitly name the "
            "nearest invocation of that control and its distance in lines.",
            "Every number is exact and obtained by parsing. No '~', no "
            "'approximately', and never a substring count standing in for a "
            "structural count. If you cannot count it exactly, write 'undetermined' "
            "and say what would settle it.",
        ],
        # The operating constraint in SKILL.md Step 2 is unchanged. This says what it
        # has been read to mean twice now and does not mean, because both misreadings
        # cost the second run a sharper answer than it delivered.
        "local_evidence": {
            "rule": ("NO LIVE TESTING MEANS NO TRAFFIC TO A DEPLOYED ENVIRONMENT. It "
                     "does not mean run nothing. Still forbidden, unchanged: any "
                     "request to a deployed application, any authentication attempt "
                     "against a running service, any exploitation, and any write "
                     "outside the run directory."),
            "permitted": [
                "Evaluating a language primitive, parsing a file, or running any "
                "local expression or CLI that touches no network. Encouraged "
                "wherever it settles a question the source leaves open. Whether a "
                "URL guard rejects the decimal and octal spellings of an IPv4 address "
                "is the difference between one missing guard and a bypass of every "
                "guarded call site, and one local expression evaluating "
                "`new URL(...).hostname` on those spellings settles it. No network, "
                "no deployed environment, nothing mutated, and the finding gets "
                "sharper.",
                "Read-only PLATFORM METADATA queries against a control plane: `gh "
                "workflow list`, `gh run list`, `gh pr checks`, the branch-protection "
                "API, the deploy platform's read-only configuration API. Read-only is "
                "not repo-only, and a claim about CI, required checks, branch "
                "protection or deployment configuration is verified there rather than "
                "inferred from repository contents. Run 2 asserted 'no CI exists' from "
                "an absent workflow directory plus a design document; the platform had "
                "a check running on every PR, and a default branch with no protection "
                "rule, so even the checks that ran were advisory.",
                "Reading the repository's own git metadata -- log, blame, show, "
                "ls-files -- which is local and answers when a control arrived.",
            ],
            "unavailable": (
                "Where the command cannot run -- not installed, not authenticated, no "
                "permission -- record the claim as Undetermined and name the command "
                "that would settle it. Do NOT fall back to an inference from the file "
                "tree and present it as fact. Record the command you ran beside its "
                "output either way, so a reader can tell an observation from an "
                "inference."),
        },
        "migration_ledger": {
            "path": str(run_dir / MIGRATION_LEDGER) if has_migrations else None,
            "rule": ("Before citing any migration, check the ledger for a later "
                     "statement on the same object. A grant revoked by a later "
                     "migration is not an open grant."),
        },
        "corrected_facts": {
            "path": str(run_dir / RESOLVED_QUESTIONS_FILE),
            "rule": ("Read it before starting; do not re-litigate anything it "
                     "settles. It is seeded with an entry template and populated "
                     "from the inventory before the threat model runs, so a heading "
                     "with no entries under it means nothing was settled, not that "
                     "nobody looked. If you refute an upstream fact, quote both sides "
                     "with file:line and name the upstream file and line to correct "
                     "in a line beginning 'CORRECTION:'."),
        },
        "environment_limits": {
            "path": str(run_dir / ENVIRONMENT_LIMITS_FILE),
            "detected": env_limits_detected,
            "rule": ("Read it before starting. It names the dependency and build "
                     "trees this machine does not have, each with an id. Where one of "
                     "them bounds an answer you would otherwise have given, QUOTE THE "
                     "ID VERBATIM -- in your output and in the finding's "
                     "negative_claim_scope -- so that one condition is described once "
                     "rather than three times in three different sentences, which is "
                     "what run 2 did with an absent node_modules/. A limit bounds what "
                     "could be READ and never licenses an absence claim: an "
                     "uninstalled dependency has an unknown contract, not a missing "
                     "one."
                     + ("" if env_limits_detected else
                        " No detection result exists for this run, so treat the "
                        "environment as unknown rather than clean.")),
        },
        "artefact_ownership": artefacts,
        "artefact_scheduling": soft_edges,
        "excluded_scope": [
            {"id": e["id"], "reason": e["reason"]} for e in excluded
        ] + [{"id": "V15-secure-coding-architecture",
              "reason": "retired as a standalone unit; fail-open checks are owned by "
                        + " and ".join(V15_FOLDED_INTO)}] + [
            # A chapter that moved is not a chapter that went away, and a reader who
            # cannot find V11 in the output has no way to tell the two apart.
            {"id": gone,
             "reason": f"collapsed into {survivor}, which covers its ground -- four "
                       "units producing four P3 findings between them were one "
                       "subject read four times. Cite that file, not a missing one"}
            for gone, survivor in sorted(COLLAPSED_INTO.items())
        ] + ([{"id": f"incremental run ({incremental['base_sha'] or 'no base SHA'})",
               "reason": incremental["limitation"]}] if incremental else []),
        "reporting_contract": (
            "Candidate findings only -- never a band, a priority or a CVSS vector, "
            "which are comparisons across the whole report. End your output with a "
            "Candidates section giving each candidate a local id (<unit-id>-C01, "
            "-C02, ...), its one-line claim and its evidence. Every id must be "
            f"accounted for in {LEDGER_FILE}, so an unnumbered candidate is a "
            "candidate that can be lost."),
    }


def render_shared_context(ctx: dict) -> str:
    """Write the block as markdown as well as JSON. The subagent reads the file;
    plan.json is for the orchestrator and for the next run's delta."""
    cat = ctx["catalogues"]
    out = [
        "# Shared context",
        "",
        "Read this before starting. Every unit in this run receives this file, in every phase.",
        "It is short on purpose: the authority for anything summarised here is the file it names.",
        "",
        "## 1. Catalogues",
        "",
        f"- ASVS 5.0.0 requirement catalogue: `{cat['asvs_5_0_0']}`" if cat["asvs_5_0_0"]
        else "- ASVS 5.0.0 requirement catalogue: **not available** -- "
             "`scripts/fetch_asvs.py` did not cache one.",
        f"- CWE catalogue: `{cat['cwe']}`" if cat["cwe"]
        else "- CWE catalogue: **not available** -- verify at https://cwe.mitre.org "
             "or write `CWE unverified`.",
        "",
        cat["rule"],
        "",
        "## 2. Evidence rule",
        "",
    ]
    out += [f"- {line}" for line in ctx["evidence_rule"]]

    local = ctx["local_evidence"]
    out += ["", f"**{local['rule']}** Permitted, and expected where it settles a question:", ""]
    out += [f"- {line}" for line in local["permitted"]]
    out += ["", local["unavailable"]]

    # Read scope, tooling mode and the atlas come before the ledger and the artefact
    # map because all three change what a unit OPENS, and a unit that has already
    # started opening files has spent the saving.
    scope = ctx["read_scope"]
    impact = scope["impact"]
    out += ["", "## 3. Read scope -- what not to open", "", scope["rule"], "",
            f"**Exempt: `{scope['exempt']['path']}`.** {scope['exempt']['note']}", ""]
    if scope["exclude_paths"]:
        out += ["| Pattern | Source | Why it is not read |", "|---|---|---|"]
        # Eight lockfiles share one reason and three build directories share another.
        # Printed in full each time that is ~350 words of repetition in a file every
        # unit reads, which would be this change paying for itself in the wrong
        # direction. The first pattern to carry a reason states it; the rest point at
        # it, and plan.json still carries every reason in full against every pattern.
        first_seen: dict[str, str] = {}
        for e in scope["exclude_paths"]:
            owner = first_seen.setdefault(e["reason"], e["pattern"])
            # The media patterns are 100 characters of extension list; naming one as
            # the back-reference target costs more than the reason it saves.
            short = owner.split("{")[0] + "{...}" if "{" in owner else owner
            reason = e["reason"] if owner == e["pattern"] else f"as `{short}` above"
            out.append(f"| `{e['pattern']}` | {e['source']} | {reason} |")
        out += ["",
                f"{impact['files_excluded']} of {impact['files_seen']} file(s) under "
                f"`{impact['repo_root']}` match a pattern above: "
                f"{human_bytes(impact['bytes_excluded'])} "
                f"({impact['bytes_excluded']} bytes exactly), counted from "
                f"{impact['file_list_source']}."]
        if impact["files_excluded_unsized"]:
            out += [f"{impact['files_excluded_unsized']} of those could not be sized "
                    "and contribute no bytes to that total."]
    else:
        out += ["No read exclusions are in force for this run: every tracked file is "
                "open to every unit."]
    if scope["config_problem"]:
        out += ["", f"**Config problem:** {scope['config_problem']}"]

    tools = ctx["tooling"]
    out += ["", "## 4. Tooling mode", "",
            "Security tooling usable by this run: "
            + (", ".join(f"`{t}`" for t in tools["present"]) if tools["present"]
               else "**none**. Every unit is in enumerate mode, which is a supported "
                    "way to run this review and not a degraded one -- the first full "
                    "run had no tooling at all and produced 25 valid findings."),
            ""]
    if tools["absent"]:
        out += ["Absent: " + ", ".join(f"`{t}`" for t in tools["absent"]) + ".", ""]
    if tools["failed"]:
        out += ["Ran and produced nothing usable: "
                + ", ".join(f"`{t}`" for t in tools["failed"])
                + ". Treated exactly as absent.", ""]
    elif tools["problem"]:
        # When tools failed, the line above already says it; `problem` carries the
        # same sentence for plan.json's notes and would be printed twice here.
        out += [tools["problem"], ""]
    out += [tools["rule"], ""]

    atlas = ctx["atlas"]
    out += ["## 5. Code atlas", ""]
    out += [f"`{atlas['path']}` -- written by "
            + ", ".join(atlas["producers"])
            + ". One entry per entry point, sink and security-relevant configuration "
              "site, carrying the file path, the full enclosing function span as "
              "start and end line, that file's total line count, the verbatim source "
              "of the span, and a one-line note."
            if atlas["path"] else
            "No atlas is written in this run.", "", atlas["rule"], ""]

    out += ["## 6. Migration ledger", ""]
    mig = ctx["migration_ledger"]
    out += [f"`{mig['path']}` -- per-object create, alter, drop and revoke history."
            if mig["path"] else
            "No migration ledger is built in this run -- no inventory unit runs in "
            "this mode, so the previous run's is the one to read.",
            "", mig["rule"], "", "## 7. Corrected facts", "",
            f"`{ctx['corrected_facts']['path']}` -- facts the orchestrator has already "
            "settled this run.", "", ctx["corrected_facts"]["rule"], "",
            "Corrections propagate backwards into the detail file that stated the wrong "
            "fact, not only forwards into the consolidated view.", "",
            "## 8. Environment limits", ""]
    env = ctx["environment_limits"]
    out += [f"`{env['path']}` -- "
            + ("the trees a manifest here implies that this machine does not have."
               if env["detected"] else
               "**no detection result for this run.**"),
            "", env["rule"], "",
            "## 9. Artefact ownership -- cite, do not re-derive", "",
            "| Artefact | Owner | Cite | Cited by |", "|---|---|---|---|"]
    for a in ctx["artefact_ownership"]:
        owner = a["owner"] or "*unowned*"
        cite = f"`{a['owner_output']}`" if a["owner_output"] else "derive once, say that you did"
        sched = a.get("scheduling") or {}
        cited = list(sched.get("ordered_citers") or [])
        cited += [f"{c} (not ordered)" for c in sched.get("unordered_citers") or []]
        out.append(f"| {a['artefact']} -- {a['scope']} | {owner} | {cite} | "
                   + (", ".join(cited) if cited else "--") + " |")
    out += ["",
            "If your reading disagrees with the owner's, quote both sides with `file:line` and "
            "say so. Do not quietly substitute your own derivation.",
            "",
            "**Cited by** names the units dispatched in a LATER wave than the owner, so the file "
            "they are told to cite exists when they run. In run 2 V14 and V07 were packed into "
            "the same wave, V14 found nothing at the path the map gave it, and re-derived the "
            "session cookie -- the duplication ownership exists to remove. A citer marked *not "
            "ordered* could not be placed behind its owner without closing a cycle; its brief "
            "says so and tells it to derive the artefact itself if the file is absent. A unit "
            "not named at all has no ordering guarantee: if you need an artefact and the owner's "
            "file is not there, derive it once, show your working, and say that you did.",
            "", "## 10. Scope notes -- what no unit covers, and what moved", ""]
    out += [f"- {e['id']} -- {e['reason']}" for e in ctx["excluded_scope"]]
    out += ["", "## 11. Reporting contract", "", ctx["reporting_contract"], ""]
    return "\n".join(out)


def seed_resolved_questions(path: Path) -> bool:
    """Create the corrected-facts file before wave 1 and never overwrite it.

    init_review.py owns this file and seeds it with a fuller template including a
    worked entry. This is the fallback for a run directory that script did not
    build, and it seeds the same SHAPE rather than an empty page: seeded empty in
    run 2, the file stayed empty until a human wrote it up after wave 2, because a
    heading over a blank page reads as 'nothing goes here' while a required entry
    shape reads as an instruction. Nothing in this script may assume the file is
    empty -- by the time the planner runs on a resumed review it can already hold
    everything the earlier waves settled."""
    if path.exists():
        return False
    path.write_text(
        "# Resolved cross-unit questions\n"
        "\n"
        "Facts established during this run and settled for everyone, so that later units and\n"
        "the consolidation do not re-litigate them or reason from memory. Every unit reads this\n"
        "file before it starts; it is a declared dependency of every dispatch.\n"
        "\n"
        "Add an entry the moment a cross-unit question is settled. An entry written after the\n"
        "units that needed it saves nothing: in the first run this file was improvised\n"
        "afterwards and four units re-derived one of the two facts it held.\n"
        "\n"
        "**Populate it from the inventory before the threat model is dispatched**, and add to\n"
        "it after every wave. That step belongs to the orchestrator and is not delegated.\n"
        "\n"
        "## Required entry shape\n"
        "\n"
        "One `###` heading per fact, id `RQ-nn` in the order settled. Every field is required;\n"
        "a field you cannot fill means the question is not settled, and an unsettled question\n"
        "does not belong here.\n"
        "\n"
        "- **Question** -- the question in the form a unit would ask it.\n"
        "- **Answer** -- the settled fact, stated flatly.\n"
        "- **Evidence** -- `path:line` for every location that establishes it. Never a bare\n"
        "  filename, never a paraphrase of code nobody opened.\n"
        "- **Scope limits** -- where the answer stops holding, so it is not over-applied.\n"
        "- **Established by** -- the unit id, or `orchestrator`, and how: read the code, ran the\n"
        "  command, or read the tool output at `<path>`.\n"
        "- **Date** -- YYYY-MM-DD.\n"
        "\n"
        "This seed was written by plan_run.py because init_review.py had not written one; its\n"
        "version of this file carries the same shape plus a worked example.\n"
        "\n"
        "---\n", encoding="utf-8")
    return True


def seed_environment_limits(path: Path) -> bool:
    """Make sure the named-limitation file exists, and never overwrite one.

    init_review.py owns it and writes it on every run, including a clean one, so
    that the planner and the coverage report always have a path that exists to
    read. This is the fallback for a run directory assembled by hand or by an older
    init_review, and it exists because environment-limits.md is in every unit's
    depends_on_files: a dispatch is defective if it omits a dependency path, so a
    path that is sometimes absent gets handled sometimes.

    The stub says the detection did not run. It must not say that no limits exist:
    'nothing was detected' and 'nothing detected anything' are different claims, and
    only the second is true here."""
    if path.exists():
        return False
    path.write_text(
        "# Environment limits\n"
        "\n"
        "**Not detected for this run.** `init_review.py` writes this file with the dependency\n"
        "and build trees a manifest in the repository implies but the disk does not have --\n"
        "`node_modules/`, `vendor/`, `dist/` and their equivalents. It did not write one here,\n"
        "so either the run directory was assembled by hand or the script predates the check.\n"
        "\n"
        "Read this as *unknown*, never as *clean*. If a question turns on a library's actual\n"
        "contract and the library's source is not on disk, that is a bound on what you could\n"
        "READ: say which question you could not settle and what would settle it. An absent tree\n"
        "never licenses an absence claim -- an uninstalled dependency has an unknown contract,\n"
        "not a missing one.\n"
        "\n"
        "Re-running `init_review.py` against this repository produces the detected list, and\n"
        "the ids it assigns are what units and `06-coverage-and-limitations.md` should quote\n"
        "verbatim, so that one condition is described once rather than three times in three\n"
        "different sentences -- which is what run 2 did with an absent `node_modules/`.\n",
        encoding="utf-8")
    return True


def read_profile(run_dir: Path, override: str | None) -> dict:
    """Read a detect_stack.py profile. Never raises.

    Returns {"file", "problem", "features": {flag: [evidence]}, "stacks": [names],
    "unknown_features": [...]}. `features` holds only the flags the profile DETECTED.
    A problem is a sentence for the operator; with one, `features` and `stacks` are
    empty and the plan is built from the CLI alone -- a broken profile costs the
    profile's additions, never the run.
    """
    result: dict = {"file": None, "problem": None, "features": {}, "stacks": [],
                    "unknown_features": []}
    if override:
        path = Path(override).expanduser().resolve()
    else:
        path = run_dir / PROFILE_FILE
        if not path.exists():
            return result
    result["file"] = str(path)
    try:
        doc = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, ValueError) as exc:
        result["problem"] = (f"stack profile {path} could not be read ({exc}); the "
                             "plan uses the CLI feature flags only.")
        return result
    features = doc.get("features") if isinstance(doc, dict) else None
    if not isinstance(features, dict):
        result["problem"] = (f"stack profile {path} is malformed: no `features` "
                             "object, so it was not written by detect_stack.py; the "
                             "plan uses the CLI feature flags only.")
        return result
    for key, entry in features.items():
        if key not in FEATURE_FLAGS:
            result["unknown_features"].append(str(key))
            continue
        if isinstance(entry, dict):
            detected = entry.get("detected") is True
            evidence = entry.get("evidence")
            evidence = [str(e) for e in evidence] if isinstance(evidence, list) else []
        else:
            detected, evidence = entry is True, []
        if detected:
            result["features"][key] = evidence
    for entry in doc.get("stacks") or []:
        name = entry.get("name") if isinstance(entry, dict) else entry
        if isinstance(name, str) and name.strip():
            result["stacks"].append(name.strip())
    return result


def merge_profile(cli_features: dict[str, bool], cli_stacks: list[str],
                  profile: dict) -> tuple[dict, dict, list[str], dict]:
    """Union the CLI with the profile. Returns (features, feature_sources, stacks,
    stack_sources). The union is one-way by construction: the profile can only turn
    a flag on, so an orchestrator who set a flag the detector missed keeps it."""
    features: dict[str, bool] = {}
    sources: dict[str, str] = {}
    for f in FEATURE_FLAGS:
        cli, prof = bool(cli_features.get(f)), f in profile["features"]
        features[f] = cli or prof
        if cli or prof:
            sources[f] = "both" if cli and prof else ("cli" if cli else "profile")
    stacks: list[str] = []
    stack_sources: dict[str, str] = {}
    lowered = {s.lower(): s for s in profile["stacks"]}
    for s in cli_stacks:
        if s in stack_sources:
            continue
        stacks.append(s)
        stack_sources[s] = "both" if s.lower() in lowered else "cli"
    seen = {s.lower() for s in stacks}
    for s in profile["stacks"]:
        if s.lower() not in seen:
            seen.add(s.lower())
            stacks.append(s)
            stack_sources[s] = "profile"
    return features, sources, stacks, stack_sources


def main() -> int:
    ap = argparse.ArgumentParser(
        description="Compute the subagent dispatch plan for a security review run.")
    ap.add_argument("run_dir", help="Run directory created by init_review.py")
    ap.add_argument("--concurrency", type=int, default=2,
                    help="Maximum subagents dispatched at once (default 2)")
    ap.add_argument("--mode", choices=list(MODES), default=FULL,
                    help=f"{FULL} re-audits everything; {DIFF} reviews a named ref "
                         f"range; {INCREMENTAL} selects units from the files that "
                         "changed since the previous run's recorded SHA, reuses the "
                         "inventory and threat model, and records what it did not "
                         "re-examine under not_reassessed in plan.json")
    ap.add_argument("--stack", action="append", default=[], metavar="NAME",
                    help="Repeatable. Stack seen in Phase 1, e.g. --stack python")
    ap.add_argument("--profile", default=None, metavar="PATH",
                    help=f"Stack profile written by detect_stack.py (default: "
                         f"<run_dir>/{PROFILE_FILE} if it exists). Its flags and "
                         "stacks are ADDED to the CLI's; it never removes one")
    ap.add_argument("--resume", action="store_true",
                    help="Skip units whose output file exists and is non-empty")
    ap.add_argument("--asvs-catalogue", default=None, metavar="PATH",
                    help="ASVS 5.0.0 catalogue file (default: the one fetch_asvs.py "
                         "cached under the skill directory)")
    ap.add_argument("--cwe-catalogue", default=None, metavar="PATH",
                    help="Local CWE catalogue file, if one is available offline")
    ap.add_argument("--repo-root", default=None, metavar="PATH",
                    help="Repository the exclusions are measured against (default: "
                         "repo_root from run-metadata.json, else two levels above "
                         "the run directory)")
    ap.add_argument("--config", default=None, metavar="PATH",
                    help="Repo config supplying scope.exclude_paths (default: "
                         "<run_dir>/../config.yml)")
    ap.add_argument("--exclude", action="append", default=[], metavar="GLOB",
                    help="Repeatable. Extra path excluded from READING for this run. "
                         "Directories end in '/'; '**/' matches at any depth. Does "
                         "not narrow what is under analysis")
    ap.add_argument("--no-default-excludes", action="store_true",
                    help="Drop the built-in read exclusions (the audit's own output, "
                         "generated trees, lockfiles, node_modules, build output, "
                         "media). Units then read everything --config and --exclude "
                         "do not remove")
    for flag in FEATURE_FLAGS:
        ap.add_argument("--" + flag.replace("_", "-"), action="store_true",
                        help=FLAG_HELP.get(
                            flag, f"Set when Phase 1 shows the codebase has {flag[4:]}"))
    args = ap.parse_args()

    problems = validate_table()
    if problems:
        print("work-unit table is inconsistent:")
        for p in problems:
            print(f"  {p}")
        return 3

    if args.concurrency < 1:
        print(f"--concurrency must be at least 1, got {args.concurrency}")
        return 2

    run_dir = Path(args.run_dir).resolve()
    if not run_dir.is_dir():
        print(f"run_dir does not exist: {run_dir}\n"
              "Run scripts/init_review.py first and pass the run_dir it prints.")
        return 2

    def _has_content(path: Path) -> bool:
        """A unit counts as complete only if its output has substantive content."""
        try:
            return len(path.read_text(encoding="utf-8", errors="replace").strip()) >= 40
        except OSError:
            return False

    profile = read_profile(run_dir, args.profile)
    if profile["problem"]:
        print(f"warning: {profile['problem']}", file=sys.stderr)
    features, feature_sources, stacks_all, stack_sources = merge_profile(
        {f: bool(getattr(args, f)) for f in FEATURE_FLAGS}, list(args.stack), profile)

    # The changed set is read before unit selection because in since-last-audit mode
    # it IS the unit selection. A run whose changed set was never computed cannot be
    # planned in this mode at all: selecting from an assumed-empty set would dispatch
    # nothing and produce a plan that looks like a review of a repository nobody had
    # changed.
    changed_classes: set[str] | None = None
    incremental: dict | None = None
    if args.mode == INCREMENTAL:
        meta = load_json(run_dir / "run-metadata.json")
        changed_files, audit_output_dropped, problem = read_changed_files(run_dir)
        if problem:
            print(f"cannot plan a {INCREMENTAL} run: {problem}")
            return 2
        changed_classes, changed_by_class = classify_changes(changed_files)
        base_sha = (meta.get("incremental") or {}).get("base_sha") or meta.get("base_ref")
        incremental = {
            "base_sha": base_sha,
            "base_sha_source": meta.get("base_ref_source"),
            "previous_run": meta.get("previous_run"),
            "changed_file_count": len(changed_files),
            "changed_files": changed_files,
            "changed_file_classes": sorted(changed_classes),
            "changed_files_by_class": {c: sorted(f) for c, f in
                                       sorted(changed_by_class.items())},
            "audit_output_excluded": audit_output_dropped,
            "audit_output_rule": (
                "Files under " + " or ".join(AUDIT_OUTPUT_PREFIXES) + " are removed "
                "from the changed set before any unit is selected. This audit writes "
                "them every run by construction, so they can never be evidence that "
                "the code changed -- and on a repository that commits its audits they "
                "would dispatch every unit and make the mode `full` at full price."),
            "reuse": (
                "Phase 1 inventory and the Phase 2 threat model are NOT rebuilt. "
                "Reuse the previous run's 01-inventory.md, 01-inventory/atlas/ and "
                "02-threat-model.md and say in your output that you did. The atlas's "
                "line numbers are wrong about exactly the changed files, so read "
                "those from source."),
            "limitation": INCREMENTAL_LIMITATION,
        }
        if base_sha is None:
            # init_review.py refuses to create the directory without one, so this is a
            # hand-assembled run. Say so rather than printing "base: None".
            incremental["base_sha_source"] = (
                "UNKNOWN -- run-metadata.json records no base SHA, so the changed set "
                "in this directory cannot be attributed to a baseline")

    included, excluded = select_units(args.mode, features, changed_classes)

    # Artefact ownership is resolved before the levels are computed, not after,
    # because it CREATES levels: a unit told to cite another unit's account has to
    # run after the unit that writes it, and in run 2 nothing said so. Any edge that
    # would close a cycle is refused inside resolve_soft_dependencies, so what
    # reaches compute_levels is acyclic whenever the declared hard dependencies are.
    artefacts = resolve_artefacts(included)
    soft_edges = resolve_soft_dependencies(included, artefacts)
    level, unresolved = compute_levels(included)
    if unresolved:
        print("dependency cycle in the work-unit table involving: "
              + ", ".join(unresolved))
        return 3
    for u in included:
        u["level"] = level[u["id"]]

    # Output directories are created up front so a subagent never has to, which
    # keeps the write access a subagent needs down to a single known path.
    (run_dir / CONTROL_DIR).mkdir(parents=True, exist_ok=True)
    for u in included:
        (run_dir / u["output_file"]).parent.mkdir(parents=True, exist_ok=True)

    by_id = {u["id"]: u for u in included}
    atlas_dir = run_dir / ATLAS_DIR
    atlas_path: str | None = None
    if any(p in by_id for p in ATLAS_PRODUCERS):
        atlas_dir.mkdir(parents=True, exist_ok=True)
        atlas_path = str(atlas_dir)

    # Brief assembly is ordered, and the order is load-bearing. Tooling goes first
    # because it can REPLACE a brief outright; the atlas text and any refused
    # artefact ordering are appended to whichever brief survived that; the mode
    # sentence goes last so it always terminates the brief and a unit cannot miss it
    # at the end of a long instruction.
    repo_root, root_source = resolve_repo_root(run_dir, args.repo_root)
    config_path = (Path(args.config).expanduser().resolve() if args.config
                   else run_dir.parent / "config.yml")
    read_scope = build_read_scope(repo_root, run_dir, config_path,
                                  list(args.exclude), not args.no_default_excludes)
    read_scope["impact"]["repo_root_source"] = root_source
    tooling = read_tooling(run_dir)
    if tooling["environment_mismatch"]:
        print(f"error: {tooling['environment_mismatch']} Re-run "
              f"scripts/detect_tools.sh {run_dir} in this shell, then re-run the planner. "
              "Do not plan from a probe result taken somewhere else.", file=sys.stderr)
        return 5
    apply_tooling(included, tooling)
    if atlas_path:
        apply_atlas(included, atlas_path)
    stamp_soft_dependencies(included, soft_edges)
    stamp_tooling_mode(included)

    # init_review.py owns both of these files and normally writes them. Seeding here
    # only when it did not keeps every path in depends_on_files a path that exists,
    # and neither call overwrites: a resumed run keeps what the earlier waves settled.
    env_limits_path = run_dir / ENVIRONMENT_LIMITS_FILE
    env_limits_stubbed = seed_environment_limits(env_limits_path)
    seeded = seed_resolved_questions(run_dir / RESOLVED_QUESTIONS_FILE)

    asvs_path = find_asvs_catalogue(args.asvs_catalogue)
    shared_context = build_shared_context(
        run_dir, asvs_path, args.cwe_catalogue, artefacts, excluded,
        has_migrations="INV-migrations" in by_id, read_scope=read_scope,
        tooling=tooling, atlas_path=atlas_path, soft_edges=soft_edges,
        env_limits_detected=not env_limits_stubbed, incremental=incremental)
    (run_dir / SHARED_CONTEXT_FILE).write_text(
        render_shared_context(shared_context), encoding="utf-8")

    # Every unit reads the shared context, the corrected-facts file and the
    # environment limits, in every phase, plus the outputs of the units it depends
    # on -- hard dependencies first, then any artefact owner it was ordered behind,
    # whose file is exactly what the ordering was for. Listing them per unit rather
    # than per phase is the whole point: a phase-shaped rule is what let four briefs
    # go out without the catalogue path last time. Refused soft edges contribute no
    # path, because that file may not exist yet when the citer runs -- which is what
    # its brief has been told.
    for u in included:
        files = [SHARED_CONTEXT_FILE, RESOLVED_QUESTIONS_FILE, ENVIRONMENT_LIMITS_FILE]
        for dep in list(u["depends_on"]) + list(u["soft_depends_on"]):
            path = by_id[dep]["output_file"]
            if path not in files:
                files.append(path)
        u["depends_on_files"] = files

    skipped: list[str] = []
    for u in included:
        path = run_dir / u["output_file"]
        # Require real content, not merely a non-zero file: a subagent that failed
        # partway can leave a whitespace-only stub, and treating that as complete
        # would silently drop a work unit from the review.
        done = args.resume and path.is_file() and _has_content(path)
        u["status"] = "complete" if done else "pending"
        if done:
            skipped.append(u["id"])

    # Built after the resume check, because a unit whose output already exists was
    # examined by the session that wrote it and is not unexamined ground.
    not_reassessed = build_not_reassessed(args.mode, included, excluded, skipped)
    if incremental is not None:
        incremental["dispatched"] = [
            {"id": u["id"], "tier": u["tier"],
             "change_classes": u["change_classes"],
             "matched_classes": sorted(set(u["change_classes"]) & changed_classes),
             "status": u["status"]}
            for u in sorted(included, key=lambda u: u["declaration_order"])]
        incremental["not_dispatched"] = [
            {"id": e["id"], "reason": e["reason"],
             "reason_code": e.get("reason_code", "excluded")} for e in excluded]

    pending = [u for u in included if u["status"] == "pending"]
    waves = build_waves(pending, args.concurrency)
    for n, wave in enumerate(waves, start=1):
        for u in wave:
            u["wave"] = n
    for u in included:
        u.setdefault("wave", None)

    # The one orchestrator step that sits BETWEEN waves rather than inside one, and
    # the reason it is computed rather than remembered: resolved-questions.md is a
    # declared dependency of every unit, and a fact the inventory settled is worth
    # nothing to the threat model or the chapter walk if it is written up afterwards.
    # In run 2 the file was still as seeded until a human filled it in after wave 2.
    inventory_waves = [u["wave"] for u in included
                       if u["phase"] == "inventory" and u["wave"]]
    orchestrator_steps: list[dict] = []
    if inventory_waves:
        orchestrator_steps.append({
            "after_wave": max(inventory_waves),
            "before": "TM-threat-model",
            "step": (f"Populate {RESOLVED_QUESTIONS_FILE} from the inventory before "
                     "dispatching the next wave. One entry per cross-unit fact the "
                     "inventory settled -- the shared gate and what it actually "
                     "checks, which routes are public by design, the final state of "
                     "any object the migration ledger shows being granted then "
                     "revoked, the environment limits that bound an answer -- in the "
                     "entry shape the file already carries, each with its path:line "
                     "evidence and its scope limits. The template is not the work, "
                     "and this step is not delegated."),
        })

    confirm_units = [u["id"] for u in included if u["tooling_mode"] == "confirm"]

    notes = list(NOTES_ALWAYS)
    notes.append(
        f"Read exclusions remove {read_scope['impact']['files_excluded']} of "
        f"{read_scope['impact']['files_seen']} file(s), "
        f"{human_bytes(read_scope['impact']['bytes_excluded'])}, from what units are "
        f"told to OPEN. They remove nothing from what is under ANALYSIS -- lockfiles "
        "in particular are still assessed by SPEC-supply-chain from tool output, "
        "targeted greps and the manifest. Section 3 of "
        f"{SHARED_CONTEXT_FILE} carries the list and the reason for each pattern.")
    if args.mode == DIFF:
        notes.append(
            "Phase 1 inventory and the Phase 2 threat model are excluded in diff mode; "
            "reuse 01-inventory.md, 01-inventory/atlas/ and 02-threat-model.md from the "
            "previous run and say that you did. Dispatch TM-threat-model by hand if the "
            "change touches a trust boundary.")
    if incremental is not None:
        notes.append(
            f"Mode {INCREMENTAL}: units were selected from the "
            f"{incremental['changed_file_count']} file(s) that changed since "
            f"{incremental['base_sha'] or 'an unrecorded base'} (the previous run's "
            f"recorded SHA), classed as "
            + (", ".join(incremental["changed_file_classes"]) or "nothing this table "
                                                                "recognises")
            + f". {len(included)} unit(s) dispatched, {len(excluded)} not. "
            + incremental["reuse"])
        notes.append(INCREMENTAL_LIMITATION)
        if incremental["audit_output_excluded"]:
            notes.append(
                f"{incremental['audit_output_excluded']} changed file(s) under this "
                "audit's own output directory were removed from the changed set "
                "before selection. " + incremental["audit_output_rule"])
        if not incremental["changed_file_count"]:
            notes.append(
                "NOTHING HAS CHANGED since the previous run, so this plan dispatches "
                "nothing and this run establishes nothing. That is a true statement "
                "about the repository and a useless one about its security: the "
                "previous run's findings are carried forward untested, every unit is "
                "listed under not_reassessed, and the delta must not report anything "
                "as fixed. Run --mode full to make a fresh claim.")
    if not_reassessed["units"]:
        chapters = not_reassessed["asvs_chapters"] + not_reassessed["categories"] \
            + not_reassessed["standards"]
        notes.append(
            f"{len(not_reassessed['units'])} unit(s) were not dispatched and "
            "established nothing this run: "
            + ", ".join(f"{u['id']} ({u['reason_code']})"
                        for u in not_reassessed["units"])
            + ". Ground no dispatched unit covers: "
            + (", ".join(chapters) if chapters else "none -- every chapter a skipped "
                                                    "unit covers is also covered by a "
                                                    "unit that ran")
            + ". " + NOT_REASSESSED_RULE)
    if tooling["problem"]:
        notes.append(tooling["problem"])
    if tooling["nothing_to_scan"]:
        notes.append(
            "These tools ran and found nothing in their remit to scan, so their units "
            "enumerate; that is not a failure: "
            + ", ".join(sorted(tooling["nothing_to_scan"])))
    if profile["problem"]:
        notes.append(profile["problem"])
    elif profile["file"] is None:
        notes.append(
            f"No stack profile ({PROFILE_FILE}) was read, so every feature flag came "
            "from the CLI and an unset flag may be one nobody checked. Run "
            "scripts/detect_stack.py --root <repo> --json-out "
            f"<run_dir>/{PROFILE_FILE} and re-run the planner with --resume.")
    else:
        added = [f for f, src in feature_sources.items() if src == "profile"]
        unseen = [f for f, src in feature_sources.items() if src == "cli"]
        notes.append(
            f"Stack profile {profile['file']} was unioned with the CLI flags"
            + (f"; it added {', '.join(added)}" if added else "; it added no flag")
            + (f"; the orchestrator set {', '.join(unseen)}, which the profile did "
               "not detect -- kept, because the profile can never remove a flag"
               if unseen else "") + ".")
    if profile["unknown_features"]:
        notes.append("The stack profile names feature(s) this planner does not know, "
                     "ignored: " + ", ".join(sorted(profile["unknown_features"])))
    if confirm_units:
        notes.append(
            f"{len(confirm_units)} unit(s) are in confirm mode against installed "
            f"tooling ({', '.join(sorted(tooling['present']))}): "
            + ", ".join(confirm_units)
            + ". Their briefs still require the classes the tool does not cover, and "
            "each states its mode in its output so the coverage report can say which "
            "chapters leaned on a scanner and which enumerated by hand.")
    else:
        notes.append(
            "Every unit is in enumerate mode. That is the design's floor and a fully "
            "supported way to run the review -- the first full run had none of the "
            "seven tools installed and produced 25 valid findings -- but the coverage "
            "report must say so, because a quiet chapter that nothing scanned is not "
            "the same claim as a quiet chapter that a scanner cleared.")
    if args.no_default_excludes:
        notes.append(
            "--no-default-excludes is set, so the built-in read exclusions are OFF. "
            "Units may open the audit's own previous output under security-audit/, "
            "which was 1.9MB after a single run, along with lockfiles, node_modules "
            "and build output. Only pass this when auditing the audit.")
    if read_scope["config_problem"]:
        notes.append(read_scope["config_problem"])
    if args.concurrency > 2:
        notes.append(
            f"Concurrency is {args.concurrency}, above the default of 2. The cap exists "
            "because of environment limits, not model capability; exceeding it fails the "
            "run, and a failed run must be restarted.")
    if skipped:
        notes.append(
            f"{len(skipped)} unit(s) already had output and were skipped. Resume is a "
            "supported mode, not a degraded one.")
    if features["has_oauth"] and not features["has_oauth_interactive"]:
        notes.append(
            "--has-oauth is set but --has-oauth-interactive is not, so V10 is excluded: a "
            "machine-to-machine grant has no flow selection, no redirect URI and no state "
            "parameter to review. If an authorization-code or implicit flow does exist, set "
            "the narrower flag and re-run with --resume.")
    if not asvs_path:
        notes.append(
            (f"--asvs-catalogue {args.asvs_catalogue} is not a readable file, so no catalogue "
             if args.asvs_catalogue else "No ASVS catalogue is cached, so ")
            + "reaches the units: every unit must cite ASVS at chapter level and mark it "
            "'chapter-level (ID unverified)'. Run scripts/fetch_asvs.py and re-run the planner "
            "with --resume before dispatching if you want ID-level citation.")
    if seeded:
        notes.append(
            f"{RESOLVED_QUESTIONS_FILE} did not exist, so the planner seeded it with the entry "
            "template. init_review.py normally writes it, with a worked example; if that script "
            "ran for this review, the run directory is not the one it created.")
    if env_limits_stubbed:
        notes.append(
            f"{ENVIRONMENT_LIMITS_FILE} did not exist, so the planner wrote a stub saying the "
            "detection did not run. init_review.py owns that file and writes it on every run, "
            "including a clean one. Until it does, units must treat the environment as UNKNOWN "
            "rather than clean -- 'nothing was detected' and 'nothing detected anything' are "
            "different claims.")
    broken_edges = [e for e in soft_edges if e["status"] == "broken"]
    applied_edges = [e for e in soft_edges if e["status"] == "applied"]
    if applied_edges:
        notes.append(
            f"{len(applied_edges)} artefact-ownership edge(s) added ordering: a unit told to "
            "cite an artefact is now dispatched in a later wave than the unit that owns it. In "
            "run 2 V14 and V07 shared a wave, V14 found no file at the path the artefact map "
            "gave it, and re-derived the session cookie.")
    if broken_edges:
        notes.append(
            f"{len(broken_edges)} artefact-ownership edge(s) could not be ordered without "
            "closing a cycle and were refused: "
            + "; ".join(f"{e['citer']} may have to re-derive {e['artefact']} "
                        f"(owned by {e['owner']})" for e in broken_edges)
            + ". Each of those units has been told so in its brief, and must say in its output "
            "if it derived the artefact itself.")

    by_tier = {t: sum(1 for u in included if u["tier"] == t) for t in TIERS}
    by_phase = {p: sum(1 for u in included if u["phase"] == p) for p in PHASES}
    by_tooling_mode = {m: sum(1 for u in included if u["tooling_mode"] == m)
                       for m in ("confirm", "enumerate")}
    wave_weights = [max(u["weight"] for u in wave) for wave in waves]

    plan = {
        "schema_version": SCHEMA_VERSION,
        "generated": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "run_dir": str(run_dir),
        "mode": args.mode,
        "concurrency": args.concurrency,
        "resume": args.resume,
        "context": {"stacks": stacks_all, "features": features},
        "profile_file": profile["file"],
        "feature_sources": feature_sources,
        "stack_sources": stack_sources,
        "profile_evidence": {f: ev for f, ev in profile["features"].items()},
        "agents_by_tier": AGENT_BY_TIER,
        "totals": {
            "units": len(included),
            "pending": len(pending),
            "complete": len(skipped),
            "waves": len(waves),
            "by_tier": by_tier,
            "by_phase": by_phase,
            "by_tooling_mode": by_tooling_mode,
            # Sum of the per-wave maxima: what the dispatch costs in wall clock,
            # in the same KB units as `weight`. Lower is better; it is what wave
            # packing optimises and the only reason `weight` exists.
            "expected_wall_clock_weight": sum(wave_weights),
        },
        "shared_context": shared_context,
        # Present in every mode. See the module docstring for the shape and for why
        # `units` is populated even on a full run.
        "not_reassessed": not_reassessed,
        "incremental": incremental,
        "artefact_ownership": artefacts,
        "soft_dependencies": {
            "rule": ("A unit named as a citer of an artefact is ordered behind the "
                     "unit that owns it, so the file it is told to cite exists when "
                     "it runs. Edges are considered in artefact declaration order and "
                     "one that would close a cycle is refused, never silently "
                     "dropped."),
            "applied": [e for e in soft_edges if e["status"] == "applied"],
            "redundant": [e for e in soft_edges if e["status"] == "redundant"],
            "broken": broken_edges,
        },
        "environment_limits": {
            "file": str(env_limits_path),
            "detected": not env_limits_stubbed,
            "note": ("Written by init_review.py; stubbed by the planner when that "
                     "script did not write one. It is in every unit's "
                     "depends_on_files."),
        },
        "orchestrator_steps": orchestrator_steps,
        "read_scope": read_scope,
        "tooling": {
            "file": tooling["file"],
            "present": tooling["present"],
            "absent": tooling["absent"],
            "failed": tooling["failed"],
            "nothing_to_scan": tooling["nothing_to_scan"],
            "problem": tooling["problem"],
            "confirm_mode_units": confirm_units,
        },
        "atlas": {"path": atlas_path, "dir": ATLAS_DIR,
                  "producers": [p for p in ATLAS_PRODUCERS if p in by_id],
                  "consumers": sorted(u["id"] for u in included
                                      if u["id"] not in ATLAS_PRODUCERS
                                      and any(d in ATLAS_PRODUCERS
                                              for d in u["depends_on"]))},
        "units": [
            {k: u[k] for k in ("id", "phase", "tier", "agent", "output_file",
                               "depends_on", "soft_depends_on", "depends_on_files",
                               "applies_when", "covers", "change_classes", "brief",
                               "weight", "level", "wave", "status", "tooling_mode",
                               "tooling_tools", "tooling_present", "tooling_related")}
            for u in sorted(included, key=lambda u: u["declaration_order"])
        ],
        "waves": [
            {"wave": n,
             "expected_weight": wave_weights[n - 1],
             "units": [{"id": u["id"], "tier": u["tier"], "agent": u["agent"],
                        "output_file": u["output_file"], "weight": u["weight"],
                        "tooling_mode": u["tooling_mode"],
                        "depends_on_files": u["depends_on_files"],
                        "brief": u["brief"]}
                       for u in wave]}
            for n, wave in enumerate(waves, start=1)
        ],
        "complete": skipped,
        "excluded": excluded,
        "notes": notes,
    }
    plan_path = run_dir / "plan.json"
    plan_path.write_text(json.dumps(plan, indent=2) + "\n", encoding="utf-8")

    stacks = ", ".join(stacks_all) if stacks_all else "unspecified"
    source_label = {"cli": "cli", "profile": "profile", "both": "cli+profile"}
    set_flags = [f"{f[4:]} ({source_label[feature_sources[f]]})"
                 for f in FEATURE_FLAGS if features[f]]
    print(f"Plan for {run_dir}")
    print(f"  mode {args.mode} | concurrency {args.concurrency} | stacks: {stacks}")
    print(f"  features: {', '.join(set_flags) if set_flags else 'none set'}")
    if profile["problem"]:
        print(f"  stack profile: NOT USED -- {profile['problem']}")
    elif profile["file"] is None:
        print(f"  stack profile: none -- every flag is from the CLI; run "
              "scripts/detect_stack.py to check for flags nobody set")
    else:
        print(f"  stack profile: {profile['file']}")
        for f in FEATURE_FLAGS:
            if feature_sources.get(f) == "profile":
                ev = profile["features"][f]
                print(f"      added {f[4:]}: {ev[0] if ev else '(no evidence given)'}")
        unseen = [f[4:] for f in FEATURE_FLAGS if feature_sources.get(f) == "cli"]
        if unseen:
            print("  set by the orchestrator, NOT detected by the profile: "
                  + ", ".join(unseen) + " (kept)")
    if incremental is not None:
        print(f"  base SHA: {incremental['base_sha'] or 'UNRECORDED'} "
              f"({incremental['base_sha_source']})")
        print(f"  changed files: {incremental['changed_file_count']}, classed as "
              + (", ".join(incremental["changed_file_classes"])
                 or "nothing this table recognises"))
        if incremental["audit_output_excluded"]:
            print(f"      {incremental['audit_output_excluded']} file(s) under this "
                  "audit's own output were removed from the changed set first -- they "
                  "change every run and can never select a unit")
        print(f"  reusing from {incremental['previous_run'] or 'the previous run'}: "
              "01-inventory.md, 01-inventory/atlas/, 02-threat-model.md")
        print(f"  {len(included)} unit(s) dispatched, {len(excluded)} not")
        # Printed in full and not truncated: this is the sentence that stops an
        # incremental run being read as a clean bill of health.
        print(f"  LIMITATION: {INCREMENTAL_LIMITATION}")
    print(f"  ASVS catalogue: {asvs_path or 'NOT CACHED -- chapter-level citation only'}")
    print(f"  shared context: {run_dir / SHARED_CONTEXT_FILE}")
    print(f"  corrected facts: {run_dir / RESOLVED_QUESTIONS_FILE}"
          + (" (seeded with the entry template)" if seeded
             else " (existing, preserved)"))
    print(f"  environment limits: {env_limits_path}"
          + (" (STUB -- init_review.py wrote none, so the environment is UNKNOWN "
             "rather than clean)" if env_limits_stubbed else " (from init_review.py)"))
    print("  code atlas: " + (atlas_path or "not produced this run -- no inventory "
                              "unit runs in this mode, so the previous run's atlas is "
                              "the one to read"))

    impact = read_scope["impact"]
    print("  tooling: "
          + (", ".join(sorted(tooling["present"])) if tooling["present"]
             else "none detected")
          + f" -- {by_tooling_mode['confirm']} unit(s) in confirm mode, "
            f"{by_tooling_mode['enumerate']} enumerating")
    print(f"  read scope: {len(read_scope['exclude_paths'])} exclusion pattern(s)"
          + ("" if read_scope["defaults_applied"] else " (DEFAULTS OFF)")
          + f", removing {impact['files_excluded']} of {impact['files_seen']} file(s) "
            f"and {human_bytes(impact['bytes_excluded'])} "
            f"({impact['bytes_excluded']} bytes) from what units READ")
    for row in impact["by_pattern"][:6]:
        # The media patterns carry twenty-two extensions and would break the columns;
        # plan.json and shared-context.md both carry them in full.
        pattern = row["pattern"]
        if len(pattern) > 28:
            pattern = pattern[:25] + "..."
        print(f"      {pattern:<30}{row['files']:>5} file(s)  "
              f"{human_bytes(row['bytes']):>10}")
    if len(impact["by_pattern"]) > 6:
        print(f"      ... and {len(impact['by_pattern']) - 6} more pattern(s); the "
              "full list with reasons is in plan.json and shared-context.md")
    print("      Lockfiles and every other excluded path REMAIN IN ANALYSIS SCOPE -- "
          "this list is about what is opened, not what is reviewed.")
    if impact["files_seen"] == 0:
        print(f"      WARNING: no files found under {impact['repo_root']} "
              f"(source: {impact['file_list_source']}, root from {root_source}). "
              "Pass --repo-root if the run directory is not inside the repository.")
    print()

    def print_not_reassessed() -> None:
        """What established nothing this run, printed wherever the run ends.

        On the CLI as well as in plan.json because the operator reads one of the two,
        and a coverage claim that only exists in a file nobody opens is the same
        failure as not recording it. Never truncated to a count: the reasons are the
        content, and 'V17 was skipped' and 'V17 was skipped because nothing in the
        changed set touches WebRTC' are different statements to a reader deciding
        whether to trust the delta.
        """
        if not not_reassessed["units"]:
            return
        print(f"\nNOT RE-ASSESSED -- {len(not_reassessed['units'])} unit(s) were not "
              "dispatched and established nothing this run:")
        for entry in not_reassessed["units"]:
            print(f"  {entry['id']:<32}{entry['chapter']:<26}{entry['reason']}")
        aggregate = (not_reassessed["asvs_chapters"] + not_reassessed["categories"]
                     + not_reassessed["standards"])
        print("  Ground covered by NO dispatched unit: "
              + (", ".join(aggregate) if aggregate
                 else "none -- every chapter above is also covered by a unit that ran"))
        print("  " + NOT_REASSESSED_RULE)

    if not pending:
        if skipped:
            print(f"All {len(included)} units complete -- {len(skipped)} output file(s) "
                  "already present, nothing to dispatch.")
            print("Proceed to consolidation: read the unit files, deduplicate, "
                  "then Phase 4.")
        elif incremental is not None:
            print("NO UNIT WAS DISPATCHED. Nothing in the changed set touches any "
                  "unit's ground, so this run examines nothing and establishes "
                  "nothing. The previous run's findings stand untested -- do not "
                  "report anything as fixed on the strength of this run.")
        else:
            print("No units apply to this configuration. Check the Phase 1 feature flags.")
        print_not_reassessed()
        print(f"\nPlan written to {plan_path}")
        return 0

    for n, wave in enumerate(waves, start=1):
        print(f"Wave {n}  ({len(wave)} of max {args.concurrency}, "
              f"expected weight {wave_weights[n - 1]})")
        for u in wave:
            brief = u["brief"]
            if len(brief) > 66:
                brief = brief[:63] + "..."
            mode = "confirm" if u["tooling_mode"] == "confirm" else "enum"
            print(f"  {u['id']:<32}{u['tier']:<8}{u['weight']:>4}  "
                  f"{mode:<9}{brief}")
        for step in orchestrator_steps:
            if step["after_wave"] == n:
                print(f"  AFTER THIS WAVE, before wave {n + 1}: populate "
                      f"{RESOLVED_QUESTIONS_FILE} from the inventory. Never "
                      "delegated; plan.json orchestrator_steps has the full "
                      "instruction.")
        print()

    print(f"Totals: {len(included)} unit(s) -- "
          + ", ".join(f"{t} {by_tier[t]}" for t in TIERS)
          + f"; {len(waves)} wave(s); {len(skipped)} skipped as complete")
    print(f"Tooling modes: confirm {by_tooling_mode['confirm']}, "
          f"enumerate {by_tooling_mode['enumerate']}"
          + (f" -- confirming: {', '.join(confirm_units)}" if confirm_units
             else " -- no scanner output, so every unit enumerates in full"))
    fixed = build_waves(pending, args.concurrency, size_aware=False)
    fixed_cost = sum(max(u["weight"] for u in w) for w in fixed)
    saved = fixed_cost - sum(wave_weights)
    print(f"Expected wall clock: {sum(wave_weights)} weight across {len(waves)} wave(s)"
          + (f" -- {saved} less than fixed-slot packing ({fixed_cost})" if saved > 0
             else " -- unchanged by packing at this concurrency"))
    if applied_edges or broken_edges:
        print(f"Artefact ordering: {len(applied_edges)} citer(s) placed behind the "
              "unit that owns what they cite"
              + (f"; {len(broken_edges)} refused to avoid a cycle -- "
                 + ", ".join(f"{e['citer']} may re-derive {e['artefact']}"
                             for e in broken_edges)
                 if broken_edges else ""))
    if excluded:
        print(f"Excluded {len(excluded)} unit(s): "
              + ", ".join(f"{e['id']} ({e['reason']})" for e in excluded))
    print_not_reassessed()
    print(f"\nPlan written to {plan_path}")
    return 0


def cli() -> int:
    """main(), with the two failure modes an orchestrator must not misread.

    An unexpected exception is a defect in the skill. Bare, it prints a traceback
    that reads like any other tool's complaint, and an orchestrator improvises a plan
    instead -- the thing this script exists to prevent. SystemExit is not caught:
    argparse uses it for --help and bad arguments, which have their own codes."""
    try:
        return main()
    except KeyboardInterrupt:
        print(f"{SCRIPT_NAME}: interrupted; re-run with --resume to continue",
              file=sys.stderr)
        return 130
    except SystemExit:
        raise
    except Exception as exc:  # noqa: BLE001 -- the whole point
        print(f"{SCRIPT_NAME}: INTERNAL ERROR ({type(exc).__name__}: {exc}). This is a "
              "defect in the security-audit skill, not a finding about the repository. "
              "Stop the run and report this message verbatim.", file=sys.stderr)
        traceback.print_exc(file=sys.stderr)
        return 70


if __name__ == "__main__":
    raise SystemExit(cli())
