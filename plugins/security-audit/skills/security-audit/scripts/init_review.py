#!/usr/bin/env python3
"""Initialise a security review run directory.

Creates security-audit/<YYYY-MM-DD>/ at the repository root, stamps run metadata
(skill version, standards versions, git SHA, mode), locates the previous run for
delta comparison, records the environment the run will be read under, seeds the
cross-unit facts file, and prints a JSON object for the caller to consume.

The last two exist because the second real run paid for their absence.

ENVIRONMENT LIMITS. Three units in that run independently hit an absent
node_modules/ -- a library's actual contract could not be read, so three
questions were answered from the call site alone -- and each recorded it as a
one-off caveat in its own words. An absent dist/ bounded a fourth. That is four
descriptions of two conditions, none of which reached the coverage report, and a
reader could not tell a control that is missing from one that could not be seen.
The condition is detectable before dispatch, from the manifests in the
repository, so it is detected once here and named once, and a directory is only
reported when a manifest says it should be there: a repository with no Go and no
PHP manifest is not missing vendor/.

HANDOFF -- this script does not write shared-context.md. plan_run.py owns that
file. This script writes environment-limits.md into the run directory and prints
its path as `environment_limits_file`, with a machine-readable summary in
`environment_limits`. The planner folds those named limitations into the shared
context and into every unit's depends_on_files; the orchestrator states them once,
up front, in 06-coverage-and-limitations.md. A limitation carried in neither is a
limitation each unit rediscovers and words differently.

RESOLVED QUESTIONS. resolved-questions.md is seeded with its entry template
rather than as an empty file. Seeded empty it stayed empty until a human filled it
in after wave 2: a blank file under a heading reads as "nothing goes here", and a
unit that settles a cross-unit fact has no shape to write it in. plan_run.py seeds
the same file when this script has not, and neither overwrites an existing one, so
a resumed run keeps whatever the earlier waves recorded.

MODES. `full` re-audits everything. `diff` compares against a ref the caller names,
which defaults to origin/main...HEAD -- a branch comparison, not a statement about
time. `since-last-audit` is the third: the base is the git SHA THE PREVIOUS RUN
RECORDED, read from previous_run_dir/run-metadata.json (`git.sha`), so the changeset
is exactly what has happened to the repository since the last audit looked at it. It
was added because neither of the other two answers the question a repeat user asks:
on a clean tree `diff` yields an empty changeset and `full` charges for a complete
re-audit.

The base SHA is resolved BEFORE the run directory is created, and every failure to
resolve it is fatal (exit 4) rather than silently falling back to another base. A
changeset measured from the wrong place while still labelled "since the last audit"
is worse than no changeset: plan_run.py drives unit selection off it, so a wrong
base silently un-dispatches units nobody knows were skipped.

PREFLIGHT. `--preflight PATH` copies the JSON preflight.py already wrote to
<run_dir>/preflight.json. Before it existed the skill ran preflight twice -- once to
decide, and again after this script, only to save its output -- and the second run
repeated a git fetch, every scanner's version command and the network checks. The
file is checked BEFORE anything is created, and refused (exit 5) unless it parses,
says "status": "ready", and records the commit that is checked out now: a preflight
taken against other code, or one that said stop, is not a preflight of this run.

Exit codes:
    0    run directory created; anything printed to stderr was a warning
    2    bad arguments -- --root was given but is not a directory, or --base-ref was
         combined with --mode since-last-audit
    4    --mode since-last-audit could not resolve a base SHA; nothing was created and
         the message names --mode full as the alternative
    5    --preflight refused: the file is missing or not valid JSON, its status is not
         "ready", or it records a different repository or commit from the one checked
         out now. Nothing was created. Re-run preflight.py here and pass its new output
    6    the run directory could not be created or written (permissions, disk full).
         The message names the path; anything already created is named too
    70   internal error -- a defect in this script, not a finding about the repository
    130  interrupted

Usage:
    python3 init_review.py --mode full
    python3 init_review.py --mode diff --base-ref origin/main
    python3 init_review.py --mode since-last-audit
    python3 init_review.py --mode full --preflight /tmp/preflight.json
"""
from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import traceback
from datetime import datetime, timezone
from pathlib import Path

SCRIPT = "init_review.py"
SKILL_DIR = Path(__file__).resolve().parent.parent
PREFLIGHT_FILE = "preflight.json"

STANDARDS = {
    "owasp_top_10": "2025",
    "owasp_asvs": "5.0.0",
    "asvs_level": "L2",
    "owasp_llm_top_10": "2026",
    "owasp_agentic_top_10": "2026",
    "owasp_masvs": "2.1.0",
    "cvss": "4.0",
    "epss": "v4",
}

DATE_DIR = re.compile(r"^\d{4}-\d{2}-\d{2}(-\d+)?$")

ENVIRONMENT_LIMITS_FILE = "environment-limits.md"
RESOLVED_QUESTIONS_FILE = "resolved-questions.md"
CHANGED_FILES_FILE = "changed-files.txt"

FULL, DIFF, INCREMENTAL = "full", "diff", "since-last-audit"
MODES = (FULL, DIFF, INCREMENTAL)

# This audit writes into these directories on every run, by construction. A file
# under one of them is never evidence that the CODE changed, so it is removed from
# the changed set before anything reads it: plan_run.py selects units from that set,
# and last run's own markdown must never be the reason a unit is dispatched -- or,
# on a repository that commits its audits, every incremental run would dispatch
# everything and the mode would quietly become `full` at full price.
AUDIT_OUTPUT_PREFIXES = ("security-audit/", "security-review/")

# Stated in the printed JSON, in run-metadata.json and again by plan_run.py in
# plan.json and on the CLI. It is a property of the mode rather than a caveat about
# one run, and it is the reason `not_reassessed` exists in the plan.
INCREMENTAL_LIMITATION = (
    "An incremental run examines only the units whose ground the changed files "
    "touch. A vulnerability in code that did NOT change, but that became reachable "
    "because other code did, is not found by it -- the unit that would have found it "
    "was never dispatched. Everything plan.json lists under not_reassessed is "
    "territory this run did not look at, and the previous run's verdict on it is "
    "being carried forward untested.")

# Dependency and build trees, each with the manifests that imply it should exist.
#
# `manifests` is an any-of and it is the whole guard against crying wolf: a tree no
# manifest implies is never reported, so vendor/ is silent in a repository with no
# Go and no PHP manifest, and target/ is silent without a Cargo.toml. `paths` is
# also an any-of -- the alternative conventional locations for the same tree, since
# a Python environment is as often venv/ as .venv/ and reporting an absence without
# checking both is a false alarm.
#
# `blocks` states what cannot be READ, never what is absent from the system: an
# uninstalled tree bounds an answer, it does not license one. `unit_line` is the
# sentence a blocked unit writes, given in full so that three units hitting the
# same wall produce the same sentence rather than three descriptions a reader has
# to recognise as one condition.
DEPENDENCY_TREES: tuple[dict, ...] = (
    {
        "id": "ENV-node-modules",
        "label": "node_modules/ is not installed",
        "paths": ("node_modules",),
        "manifests": ("package.json",),
        "restored_by": "npm install (or bun install / pnpm install / yarn install)",
        "blocks": "the contract of every installed JavaScript or TypeScript library -- "
                  "what a dependency's function does with the argument this code hands "
                  "it, which overload it resolves, and which version is actually on disk",
        "unit_line": "node_modules/ is not installed, so this is answered from the call "
                     "site alone and the library's own behaviour is unverified",
    },
    {
        "id": "ENV-vendor",
        "label": "vendor/ is not present",
        "paths": ("vendor",),
        "manifests": ("go.mod", "composer.json"),
        "restored_by": "go mod vendor, or composer install",
        "blocks": "the source of vendored Go or PHP dependencies",
        "unit_line": "vendor/ is not present, so the dependency's own source could not "
                     "be read and this is answered from the call site alone",
        "caveat": "Go vendoring is optional; a module-mode checkout resolves from the "
                  "module cache instead and is not missing anything.",
    },
    {
        "id": "ENV-python-env",
        "label": "no Python environment directory is present",
        "paths": (".venv", "venv", "env"),
        "manifests": ("pyproject.toml", "requirements.txt", "Pipfile", "setup.py"),
        "restored_by": "python3 -m venv .venv && .venv/bin/pip install -r requirements.txt",
        "blocks": "the installed source of every Python dependency",
        "unit_line": "no Python environment directory is present, so the dependency's "
                     "own source could not be read and this is answered from the call "
                     "site alone",
        "caveat": "A Python environment legitimately lives outside the repository -- a "
                  "global site-packages, a conda or a poetry-managed path -- so confirm "
                  "before treating the dependency source as unreadable.",
    },
    {
        "id": "ENV-cargo-target",
        "label": "target/ is not present",
        "paths": ("target",),
        "manifests": ("Cargo.toml",),
        "restored_by": "cargo fetch (or cargo build)",
        "blocks": "fetched crate sources and Rust build output",
        "unit_line": "target/ is not present, so no crate source was available to read "
                     "and this is answered from the call site alone",
    },
    {
        "id": "ENV-build-output",
        "label": "no build output directory is present",
        "paths": ("dist", "build", "out"),
        "manifests": ("package.json", "vite.config.ts", "vite.config.js",
                      "vite.config.mjs", "webpack.config.js", "rollup.config.js",
                      "rollup.config.mjs"),
        "restored_by": "the project's documented build command (npm run build)",
        "blocks": "every question about the shipped artefact rather than its source -- "
                  "whether a credential reaches the client bundle, what the served "
                  "bundle actually contains, what a build step injects",
        "unit_line": "no build output directory is present, so this is answered from "
                     "the source only and what the shipped artefact contains is "
                     "unverified",
        "caveat": "Build output is absent by design in a clean checkout. Its absence "
                  "bounds what can be said about the built artefact and nothing else.",
    },
)

# Manifest discovery walks the tree rather than checking the root only, because a
# monorepo installs per workspace and a root-only check would report a repository as
# uninstalled when three of its four packages are fine. Depth is bounded and the trees
# below are pruned: they are what is being looked for, never where to look.
MANIFEST_SCAN_DEPTH = 3
SCAN_SKIP = {".git", ".hg", ".svn", "node_modules", "vendor", "dist", "build", "out",
             "target", ".venv", "venv", "env", ".next", "coverage", "__pycache__",
             "security-audit", "security-review"}


def skill_version() -> str:
    # VERSION.txt is preferred: Windows Attachment Manager blocks extraction of
    # extensionless files from downloaded archives. Plain VERSION is still read
    # for installs made before 1.1.1.
    for name in ("VERSION.txt", "VERSION"):
        vf = SKILL_DIR / name
        if vf.exists():
            return vf.read_text(encoding="utf-8").strip()
    return "unknown"


def run(cmd: list[str], cwd: Path | None = None) -> str | None:
    try:
        out = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, timeout=20)
        return out.stdout.strip() if out.returncode == 0 else None
    except (OSError, subprocess.SubprocessError):
        return None


def repo_root() -> Path:
    top = run(["git", "rev-parse", "--show-toplevel"])
    return Path(top) if top else Path.cwd()


def sort_key(name: str) -> tuple:
    """Order 2026-08-19 before 2026-08-19-2, and both before 2026-08-20."""
    parts = name.split("-")
    date = "-".join(parts[:3])
    seq = int(parts[3]) if len(parts) > 3 else 1
    return (date, seq)


def strip_audit_output(paths: list[str]) -> tuple[list[str], int]:
    """Drop this audit's own output from a changed-file list. Returns (kept, dropped)."""
    kept, dropped = [], 0
    for raw in paths:
        rel = raw.replace("\\", "/")
        if rel.startswith("./"):
            rel = rel[2:]
        if rel.startswith(AUDIT_OUTPUT_PREFIXES):
            dropped += 1
            continue
        kept.append(rel)
    return kept, dropped


def resolve_last_audit_sha(previous_dir: str | None,
                           root: Path) -> tuple[str | None, str | None]:
    """The base ref for since-last-audit mode: the SHA the previous run recorded.

    Returns (sha, problem). Every problem names `--mode full` as the alternative,
    because the alternatives this function refuses to take are worse than stopping:
    falling back to origin/main...HEAD measures a branch rather than a period of
    time, and falling back to HEAD~1 or to an empty changeset measures nothing while
    the run still calls itself an audit. Unit selection is driven off this SHA, so a
    wrong base does not produce a wrong number -- it produces units that were never
    dispatched and nobody knows were skipped.
    """
    if not previous_dir:
        return None, (
            "--mode since-last-audit measures from the previous run's recorded SHA "
            f"and there is no previous run under {root / 'security-audit'}. Run "
            "--mode full: the first audit of a repository has no baseline by "
            "definition, and an incremental run without one would report a clean "
            "sheet it never checked.")
    meta_path = Path(previous_dir) / "run-metadata.json"
    if not meta_path.is_file():
        return None, (
            f"the previous run at {previous_dir} has no run-metadata.json, so it "
            "recorded no SHA to measure from. Run --mode full.")
    try:
        meta = json.loads(meta_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        return None, (f"{meta_path} could not be read ({exc}), so the previous run's "
                      "SHA is unavailable. Run --mode full.")
    git = meta.get("git") if isinstance(meta, dict) else None
    sha = str((git or {}).get("sha") or "").strip() if isinstance(git, dict) else ""
    if not sha:
        return None, (
            f"{meta_path} records no git.sha -- the previous run was made outside a "
            "git checkout, or by a version of this script that did not stamp one. "
            "There is nothing to measure from: run --mode full.")
    # A SHA this checkout cannot resolve -- history rewritten, a shallow clone, a
    # different repository, or no git at all -- would make the diff fail and the
    # changed set come back EMPTY, which reads as "nothing changed" rather than as
    # "the base is unknown". Those are opposite claims and only one is safe.
    if run(["git", "rev-parse", "--verify", "--quiet", f"{sha}^{{commit}}"],
           cwd=root) is None:
        return None, (
            f"the previous run's SHA {sha} could not be resolved as a commit in "
            f"{root} -- a rewritten history, a shallow clone, a different repository, "
            "or no git available. An unresolvable base yields an empty changeset, "
            "which reads as 'nothing changed'. Run --mode full.")
    return sha, None


def changed_since(sha: str, root: Path) -> tuple[list[str], int, bool]:
    """Files that differ between `sha` and the working tree right now.

    Returns (paths, audit_output_dropped, working_tree_dirty). The changed set takes
    two commands because one does not answer the question: `git diff <sha>` covers
    tracked files including uncommitted edits, and misses a brand-new file entirely --
    and a new file is the most likely thing to be added between two audits. A third
    command supplies the dirty flag alone. Ignored files stay ignored.
    """
    diff = run(["git", "diff", "--name-only", sha, "--"], cwd=root) or ""
    untracked = run(["git", "ls-files", "--others", "--exclude-standard"],
                    cwd=root) or ""
    # Dirty means "uncommitted changes to the CODE". A repository that commits its
    # audits has a security-audit/ directory that is dirty on every run by
    # construction, and reporting that as a dirty working tree would be a fact about
    # this script rather than about the repository.
    porcelain = [ln[3:].split(" -> ")[-1].strip().strip('"')
                 for ln in (run(["git", "status", "--porcelain"], cwd=root)
                            or "").splitlines() if ln.strip()]
    dirty = bool(strip_audit_output(porcelain)[0])
    merged = {ln.strip() for ln in (diff + "\n" + untracked).splitlines() if ln.strip()}
    kept, dropped = strip_audit_output(sorted(merged))
    return kept, dropped, dirty


def find_manifest_dirs(root: Path, names: set[str]) -> dict[str, list[Path]]:
    """Directories holding each manifest name, walking down from the repository root."""
    found: dict[str, list[Path]] = {n: [] for n in names}
    root = root.resolve()
    for dirpath, dirnames, filenames in os.walk(root):
        here = Path(dirpath)
        try:
            depth = len(here.resolve().relative_to(root).parts)
        except ValueError:
            depth = MANIFEST_SCAN_DEPTH
        if depth >= MANIFEST_SCAN_DEPTH:
            dirnames[:] = []
        else:
            dirnames[:] = [d for d in dirnames
                           if d not in SCAN_SKIP and not d.startswith(".")]
        for name in names & set(filenames):
            found[name].append(here)
    return found


def has_build_script(manifest: Path) -> bool:
    """Does this package.json declare a build step?

    A package.json on its own says a JavaScript project; it does not say that
    anything is ever built. Without this check every library repository in
    existence would be reported as missing its dist/.
    """
    try:
        doc = json.loads(manifest.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return False
    scripts = doc.get("scripts") if isinstance(doc, dict) else None
    if not isinstance(scripts, dict):
        return False
    return any(k == "build" or k.startswith("build:") for k in scripts)


def implied_by(tree: dict, manifest_dir: Path, manifest_name: str) -> bool:
    """Does this manifest actually imply this tree? Every pairing in the table is
    unconditional except one: a package.json implies node_modules whatever it says,
    but implies a build output directory only if it declares a build."""
    if tree["id"] == "ENV-build-output" and manifest_name == "package.json":
        return has_build_script(manifest_dir / manifest_name)
    return True


def detect_environment_limits(root: Path) -> list[dict]:
    """Which implied dependency or build trees are not on disk.

    Reports per manifest location, so a monorepo with three of four workspaces
    installed is described as exactly that rather than as installed or absent.
    """
    names: set[str] = set()
    for tree in DEPENDENCY_TREES:
        names.update(tree["manifests"])
    manifest_dirs = find_manifest_dirs(root, names)

    limits: list[dict] = []
    for tree in DEPENDENCY_TREES:
        implying: list[tuple[Path, str]] = []
        for name in tree["manifests"]:
            for d in manifest_dirs.get(name, []):
                if implied_by(tree, d, name):
                    implying.append((d, name))
        if not implying:
            continue  # nothing in this repository implies the tree; say nothing

        absent: list[str] = []
        present: list[str] = []
        seen: set[Path] = set()
        for d, _name in implying:
            if d in seen:
                continue
            seen.add(d)
            rel = d.relative_to(root).as_posix() or "."
            if any((d / p).is_dir() for p in tree["paths"]):
                present.append(rel)
            else:
                absent.append(rel)
        if not absent:
            continue

        limits.append({
            "id": tree["id"],
            "label": tree["label"],
            "status": "absent" if not present else "partial",
            "expected_paths": list(tree["paths"]),
            "implied_by": sorted({n for _d, n in implying}),
            "absent_at": sorted(absent),
            "present_at": sorted(present),
            "blocks": tree["blocks"],
            "unit_line": tree["unit_line"],
            "caveat": tree.get("caveat"),
            "restored_by": tree["restored_by"],
        })
    return limits


def render_environment_limits(limits: list[dict], root: Path, run_name: str) -> str:
    """The named-limitation file every unit labels this condition from.

    Written on every run, including a clean one, so the planner and the coverage
    report always have a path that exists to read. A file that is sometimes absent
    gets handled sometimes.
    """
    out = [
        "# Environment limits",
        "",
        f"Detected before dispatch by `init_review.py` for run `{run_name}` over `{root}`.",
        "",
        "These are conditions of the machine this review ran on, not findings about the "
        "code. Each carries an id. **Use the id verbatim** wherever the condition bounds "
        "an answer -- in the unit output, in the finding's `negative_claim_scope`, and in "
        "`06-coverage-and-limitations.md`. Three units in one earlier run described the "
        "same absent `node_modules/` in three different sentences and none of the three "
        "reached the coverage report, so a reader could not tell a control that is missing "
        "from one that could not be seen.",
        "",
        "**What a limit licenses, and what it does not.** It bounds what could be READ. It "
        "never licenses an absence claim: a library whose source is not installed has an "
        "unknown contract, not a missing one. Where an answer genuinely requires the tree, "
        "say which question you could not settle and cite the id -- that record is how the "
        "next run knows what to install before it starts.",
        "",
    ]
    if not limits:
        out += [
            "## None detected",
            "",
            "Every dependency and build tree implied by a manifest in this repository is "
            "present on disk. No unit needs to caveat a missing tree, and the coverage "
            "report says so positively rather than saying nothing.",
            "",
        ]
        return "\n".join(out)

    for lim in limits:
        scope = ("Absent everywhere it is implied." if lim["status"] == "absent" else
                 f"Absent at {len(lim['absent_at'])} of "
                 f"{len(lim['absent_at']) + len(lim['present_at'])} implied locations.")
        out += [
            f"## {lim['id']} — {lim['label']}",
            "",
            f"- **Scope:** {scope}",
            f"- **Implied by:** {', '.join(lim['implied_by'])}",
            f"- **Expected at:** {', '.join(lim['expected_paths'])}",
            f"- **Absent at:** {', '.join(lim['absent_at'])}",
        ]
        if lim["present_at"]:
            out.append(f"- **Present at:** {', '.join(lim['present_at'])}")
        out += [
            f"- **Bounds:** {lim['blocks']}.",
            f"- **Would be restored by:** `{lim['restored_by']}`",
        ]
        if lim["caveat"]:
            out.append(f"- **Note:** {lim['caveat']}")
        out += [
            "",
            f"A unit blocked by this writes, in these words: *\"{lim['id']}: "
            f"{lim['unit_line']}.\"* Then it states what it would have checked.",
            "",
        ]
    return "\n".join(out)


def seed_resolved_questions(path: Path) -> bool:
    """Write the cross-unit facts file with its entry template. Never overwrite.

    Seeded empty in the second real run, this file stayed empty until a human wrote
    it up after wave 2 -- by which point the units that needed the facts had run.
    A heading over a blank page reads as "nothing goes here"; a required entry shape
    and one worked example read as an instruction. The example is deliberately
    fictional so that no unit can cite it as a fact about the repository.
    """
    if path.exists():
        return False
    path.write_text(
        "# Resolved cross-unit questions\n"
        "\n"
        "Facts established during this run and settled for everyone, so later units and\n"
        "the consolidation do not re-litigate them or reason from memory. Every unit reads\n"
        "this file before it starts; it is a declared dependency of every dispatch.\n"
        "\n"
        "Add an entry the moment a cross-unit question is settled. An entry written after\n"
        "the units that needed it saves nothing -- in the first run this file was\n"
        "improvised afterwards and four units re-derived one of the two facts it held.\n"
        "\n"
        "## Required entry shape\n"
        "\n"
        "One `###` heading per fact, id `RQ-nn` in the order settled. Every field is\n"
        "required. A field you cannot fill means the question is not settled yet, and an\n"
        "unsettled question does not belong here.\n"
        "\n"
        "- **Question** — the question in the form a unit would ask it.\n"
        "- **Answer** — the settled fact, stated flatly.\n"
        "- **Evidence** — `path:line` for every location that establishes it. Never a bare\n"
        "  filename, never a paraphrase of code nobody opened.\n"
        "- **Scope limits** — where the answer stops holding, so it is not over-applied.\n"
        "- **Established by** — the unit id, or `orchestrator`, and how: read the code, ran\n"
        "  the command, or read the tool output at `<path>`.\n"
        "- **Date** — YYYY-MM-DD.\n"
        "\n"
        "## Worked example\n"
        "\n"
        "Invented to show the shape. It describes no repository and must never be cited.\n"
        "\n"
        "### RQ-00 — Does the shared admin gate check the caller's role?\n"
        "\n"
        "- **Question:** Every admin handler calls `require_admin()`. Does that function\n"
        "  verify a role, or does it return as soon as a bearer token decodes?\n"
        "- **Answer:** It verifies. It resolves the caller id from the bearer token and\n"
        "  then queries the roles table, raising on anything that is not `admin` or\n"
        "  `editor`. A handler that calls it before its first I/O is gated.\n"
        "- **Evidence:** `src/auth/gate.py:41-68`; the roles query at `src/auth/gate.py:57`.\n"
        "- **Scope limits:** Says nothing about OBJECT-level authorisation — the gate\n"
        "  answers \"is this caller privileged\", never \"does this caller own this row\".\n"
        "  V08 still checks ownership per handler.\n"
        "- **Established by:** V06-authentication, read in full at the definition.\n"
        "- **Date:** 2026-08-20\n"
        "\n"
        "---\n"
        "\n"
        "## Entries\n"
        "\n"
        "*No entries yet.*\n", encoding="utf-8")
    return True


def check_preflight(path: Path, root: Path) -> tuple[dict | None, str | None]:
    """Is this preflight result a preflight of the run about to start? (doc, problem).

    Three refusals, each a run that would otherwise carry a preflight.json describing
    something other than what it audited: a file that cannot be read, a preflight that
    said stop, and a preflight taken at another commit -- the code changed after the
    checks passed, so the stale-checkout check in particular no longer holds.
    """
    rerun = "Re-run preflight.py in this repository and pass the file it writes."
    if not path.is_file():
        return None, f"{path} does not exist. {rerun}"
    try:
        doc = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError) as exc:
        return None, f"{path} could not be read ({exc}). {rerun}"
    except json.JSONDecodeError as exc:
        return None, f"{path} is not valid JSON ({exc}). {rerun}"
    if not isinstance(doc, dict):
        return None, f"{path} is not a preflight result (expected a JSON object). {rerun}"
    status = doc.get("status")
    if status != "ready":
        return None, (f"{path} has status {status!r}, not 'ready'. A preflight that "
                      "stopped the run cannot start it; report its stops to the operator.")
    repo = doc.get("repository") if isinstance(doc.get("repository"), dict) else {}
    recorded = str(repo.get("sha") or "").strip()
    current = run(["git", "rev-parse", "HEAD"], cwd=root)
    if not recorded:
        return None, f"{path} records no repository.sha. {rerun}"
    if not current:
        return None, (f"the current commit of {root} could not be resolved, so it cannot "
                      f"be matched to the preflight's {recorded}. {rerun}")
    if recorded != current:
        return None, (f"{path} was taken at commit {recorded}, but {root} is now at "
                      f"{current}: the code changed after preflight. {rerun}")
    recorded_root = repo.get("root")
    current_root = run(["git", "rev-parse", "--show-toplevel"], cwd=root)
    if recorded_root and current_root and \
            Path(recorded_root).resolve() != Path(current_root).resolve():
        return None, (f"{path} describes the repository at {recorded_root}, not "
                      f"{current_root}. {rerun}")
    return doc, None


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--mode", choices=list(MODES), required=True)
    ap.add_argument("--base-ref", default=None,
                    help="Base ref for diff mode (default: origin/main...HEAD). Not "
                         "accepted with --mode since-last-audit, whose base is the "
                         "previous run's recorded SHA and nothing else")
    ap.add_argument("--root", default=None, help="Override repository root")
    ap.add_argument("--preflight", default=None, metavar="PATH",
                    help="The JSON preflight.py wrote for this run (its --json-out). "
                         "Checked before anything is created, then copied to "
                         "<run_dir>/preflight.json. Refused (exit 5) unless its status "
                         "is ready and it records the commit checked out now")
    args = ap.parse_args()

    if args.root and not Path(args.root).is_dir():
        # Creating security-audit/ under a mistyped path would look like a successful
        # run whose previous-run history had vanished.
        print(f"--root {args.root} is not a directory", file=sys.stderr)
        return 2

    if args.mode == INCREMENTAL and args.base_ref:
        # Honouring it would produce a run labelled "since the last audit" that
        # measured from somewhere else, and the label is what the coverage report and
        # the delta both read. The other mode already does exactly this.
        print(f"--base-ref is not accepted with --mode {INCREMENTAL}: its base is the "
              "previous run's recorded SHA. To compare against a ref you choose, use "
              f"--mode diff --base-ref {args.base_ref}", file=sys.stderr)
        return 2

    root = Path(args.root).resolve() if args.root else repo_root()
    base = root / "security-audit"

    # Runs before v2.1 wrote to security-review/. Renaming the output directory would
    # otherwise orphan the baseline silently: the delta would find no previous run and
    # report every finding as New, which reads as a clean sheet rather than as lost
    # history. Warn rather than migrate -- moving a directory in someone's repository is
    # not this script's decision to make.
    legacy = root / "security-review"
    legacy_warning = None
    if legacy.is_dir() and not base.exists():
        legacy_warning = (
            f"Found a pre-v2.1 output directory at {legacy}. Output now goes to "
            f"{base}. Until it is moved, the delta has no baseline and every finding "
            "will be reported as New. To keep the history: "
            "git mv security-review security-audit")

    existing = sorted(
        (d.name for d in base.iterdir() if d.is_dir() and DATE_DIR.match(d.name))
        if base.is_dir() else [],
        key=sort_key,
    )

    today = datetime.now().strftime("%Y-%m-%d")
    name, n = today, 1
    while (base / name).exists():
        n += 1
        name = f"{today}-{n}"

    # Previous run = the latest run strictly before this one, so a stale future-dated
    # folder cannot be mistaken for the baseline.
    earlier = [e for e in existing if sort_key(e) < sort_key(name)]
    previous = earlier[-1] if earlier else None
    previous_dir = str(base / previous) if previous else None

    # Resolved BEFORE anything is created. A half-built run directory left behind by a
    # mode that could not start is indistinguishable from a run that produced nothing,
    # and the next run would pick it up as its baseline.
    base_ref = args.base_ref
    base_ref_source = "--base-ref" if args.base_ref else None
    changed_files: list[str] = []
    audit_output_dropped = 0
    working_tree_dirty = False
    if args.mode == INCREMENTAL:
        base_ref, problem = resolve_last_audit_sha(previous_dir, root)
        if problem:
            print(f"cannot start a {INCREMENTAL} run: {problem}", file=sys.stderr)
            return 4
        base_ref_source = f"previous run ({previous}) run-metadata.json git.sha"
        changed_files, audit_output_dropped, working_tree_dirty = changed_since(
            base_ref, root)

    preflight_src: Path | None = None
    if args.preflight:
        preflight_src = Path(args.preflight).expanduser().resolve()
        _doc, problem = check_preflight(preflight_src, root)
        if problem:
            print(f"{SCRIPT}: --preflight refused, nothing was created: {problem}",
                  file=sys.stderr)
            return 5

    run_dir = base / name
    try:
        return _create_run(args, root, base, name, run_dir, previous, previous_dir,
                           base_ref, base_ref_source, changed_files,
                           audit_output_dropped, working_tree_dirty, legacy_warning,
                           preflight_src)
    except OSError as exc:
        made = f" {run_dir} was partly created; delete it before retrying." \
            if run_dir.exists() else " Nothing was created."
        print(f"{SCRIPT}: could not create or write the run directory "
              f"({type(exc).__name__}: {exc}).{made}", file=sys.stderr)
        return 6


def _create_run(args, root: Path, base: Path, name: str, run_dir: Path,
                previous: str | None, previous_dir: str | None, base_ref,
                base_ref_source, changed_files: list[str], audit_output_dropped: int,
                working_tree_dirty: bool, legacy_warning: str | None,
                preflight_src: Path | None) -> int:
    base.mkdir(parents=True, exist_ok=True)
    run_dir.mkdir()
    (run_dir / "tool-output").mkdir()

    preflight_dest = None
    if preflight_src is not None:
        preflight_dest = run_dir / PREFLIGHT_FILE
        shutil.copyfile(preflight_src, preflight_dest)
        print(f"{SCRIPT}: preflight result copied to {preflight_dest}", file=sys.stderr)

    if args.mode == DIFF:
        if not base_ref:
            base_ref = "origin/main...HEAD"
            base_ref_source = "default for diff mode"
        diff = run(["git", "diff", "--name-only", base_ref], cwd=root)
        if diff is None and "..." in base_ref:
            diff = run(["git", "diff", "--name-only", base_ref.split("...")[0]], cwd=root)
        changed_files, audit_output_dropped = strip_audit_output(
            [ln.strip() for ln in (diff or "").splitlines() if ln.strip()])

    meta = {
        "skill": "security-audit",
        "skill_version": skill_version(),
        "mode": args.mode,
        "base_ref": base_ref,
        "base_ref_source": base_ref_source,
        "started": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "repo_root": str(root),
        "git": {
            "sha": run(["git", "rev-parse", "HEAD"], cwd=root),
            "branch": run(["git", "rev-parse", "--abbrev-ref", "HEAD"], cwd=root),
            "dirty": bool(run(["git", "status", "--porcelain"], cwd=root)),
        },
        "standards": STANDARDS,
        "previous_run": previous,
        "changed_file_count": len(changed_files),
        "changed_files_audit_output_excluded": audit_output_dropped,
    }
    if args.mode == INCREMENTAL:
        meta["incremental"] = {
            "base_sha": base_ref,
            "base_sha_source": base_ref_source,
            "previous_run": previous,
            "working_tree_dirty": working_tree_dirty,
            "changed_file_count": len(changed_files),
            "audit_output_excluded": audit_output_dropped,
            "limitation": INCREMENTAL_LIMITATION,
        }
    (run_dir / "run-metadata.json").write_text(
        json.dumps(meta, indent=2) + "\n", encoding="utf-8")

    # Written even when EMPTY in incremental mode, and only then, because plan_run.py
    # has to tell "no file changed since the last audit" from "nobody computed the
    # changed set". Those select opposite plans -- the first dispatches nothing and
    # says so, the second must refuse to plan at all.
    changed_files_file = run_dir / CHANGED_FILES_FILE
    if changed_files or args.mode == INCREMENTAL:
        changed_files_file.write_text(
            "".join(f"{p}\n" for p in changed_files), encoding="utf-8")

    limits = detect_environment_limits(root)
    env_file = run_dir / ENVIRONMENT_LIMITS_FILE
    env_file.write_text(render_environment_limits(limits, root, name), encoding="utf-8")

    questions_file = run_dir / RESOLVED_QUESTIONS_FILE
    questions_seeded = seed_resolved_questions(questions_file)

    waivers = base / "waivers.yml"
    if not waivers.exists():
        example = SKILL_DIR / "assets" / "waivers.example.yml"
        waivers.write_text(
            example.read_text(encoding="utf-8") if example.exists()
            else "version: 1\nwaivers: []\n",
            encoding="utf-8")

    if legacy_warning:
        print(legacy_warning, file=sys.stderr)

    print(json.dumps({
        "run_dir": str(run_dir),
        "previous_run_dir": previous_dir,
        "repo_root": str(root),
        "mode": args.mode,
        "base_ref": base_ref,
        # Named separately from base_ref so a reader never has to work out which kind
        # of thing the base is. In since-last-audit mode it is a commit the previous
        # run recorded; in diff mode it is whatever ref the caller named.
        "base_ref_source": base_ref_source,
        "base_sha": base_ref if args.mode == INCREMENTAL else None,
        "changed_files": changed_files,
        "changed_files_file": str(changed_files_file)
                              if changed_files_file.exists() else None,
        "changed_files_audit_output_excluded": audit_output_dropped,
        "working_tree_dirty": meta["git"]["dirty"],
        "incremental_limitation": (INCREMENTAL_LIMITATION
                                   if args.mode == INCREMENTAL else None),
        "waivers_file": str(waivers),
        "skill_version": meta["skill_version"],
        "legacy_dir_warning": legacy_warning,
        # For plan_run.py and the orchestrator: fold these into shared-context.md and
        # into 06-coverage-and-limitations.md. See the HANDOFF note in the docstring.
        "environment_limits_file": str(env_file),
        "environment_limits": [
            {"id": lim["id"], "label": lim["label"], "status": lim["status"],
             "absent_at": lim["absent_at"], "blocks": lim["blocks"]}
            for lim in limits],
        "resolved_questions_file": str(questions_file),
        "resolved_questions_seeded": questions_seeded,
        "preflight_file": str(preflight_dest) if preflight_dest else None,
    }, indent=2))
    return 0


def _guarded_main() -> int:
    """Exit 130 on Ctrl-C and 70 on anything unexpected, never a bare traceback that an
    orchestrator might read as a result. SystemExit (argparse, explicit exits) passes."""
    try:
        return main()
    except KeyboardInterrupt:
        print(f"{SCRIPT}: interrupted", file=sys.stderr)
        return 130
    except Exception as exc:  # noqa: BLE001 -- the whole point is to catch everything
        print(f"{SCRIPT}: INTERNAL ERROR ({type(exc).__name__}: {exc}). This is a defect "
              "in the security-audit skill, not a finding about the repository. Stop the "
              "run and report this message verbatim.", file=sys.stderr)
        traceback.print_exc()
        return 70


if __name__ == "__main__":
    sys.exit(_guarded_main())
