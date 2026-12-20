#!/usr/bin/env python3
"""Compare this run's findings against the previous run and apply waivers.

Classifies each finding Fixed / Persisting / Regressed / New / NotReassessed by
fingerprint, carries forward first_seen dates, flags likely rename-pairs for human
confirmation, and suppresses findings covered by an unexpired waiver.

Writes delta.json, delta.md and prior-art.md into the run directory, and annotates
findings.json in place with delta_status, first_seen, waived.

The fixed count is the one number in this output a reader acts on without
checking it, so it is the one number that has to defend itself. Three guards do
that. The first two were written after the 2026-08-20 run reported 25 findings
fixed -- among them the previous run's P0 -- over a clean working tree in which
nothing had been fixed at all. The skill version had gone 1.2.0 -> 2.2.0 and the
category-code and slug conventions moved with it, so not one fingerprint from
the earlier run matched and every one of its findings looked resolved:

  1. ACROSS SKILL VERSIONS the count is not emitted at all. Fingerprints written
     under two conventions are not comparable, so a disappearance cannot be told
     from a rename, and the previous run's findings are listed as UNMATCHED for
     hand reconciliation rather than as fixed.
  2. WITHIN one version, a non-zero count is corroborated against the commits
     between the two runs' recorded SHAs. Findings do not fix themselves: with no
     commit touching a source file, the count is fingerprint churn until each
     finding is confirmed absent in the code.
  3. WITHIN A PARTIAL RUN -- incremental mode audits only the files changed since
     the previous run's SHA -- a previous finding is eligible for the count only
     if this run opened every file it cited. Anything else is NOTREASSESSED, the
     fifth state and the only one of the five that asserts nothing about the
     current code. A finding in a file this run never opened has not been fixed;
     it has not been assessed. Classifying it Fixed would reintroduce the failure
     closed by guard 1, one week later, through a different door: the delta would
     again report findings remediated that nobody had looked at.

None of the three lives in a reference file. A caveat a reader has to go and find
does not qualify a number they have already copied, so all three travel inline with
the count in every place it appears -- delta.json, delta.md and stdout. In a partial
run that includes the word `scope`: `fixed` then means "fixed within the audited
scope" and is not the same measurement as a full run's `fixed`, so the two must
never be added, charted or trended together.

A classification is not the whole of what the previous run left behind. For every
finding this run re-derived, and every one from the previous run this run does not
account for, prior-art.md carries that run's FULL record -- description, impact,
exploit path, remediation, verification, evidence -- so the current author reads
what the last one knew BEFORE finalising rather than after. delta.json carries the
same lineage as `prior_art`, keyed by this run's finding ids, for anything reading
the delta rather than the prose. Written after the 2026-08-20 run re-derived the
previous run's P0 and substituted a remediation that silently does nothing for one
that works, with the working one sitting in the tracker throughout: the delta
compared fingerprints, nothing compared understanding, and nothing noticed.

Usage:
    python3 compare_runs.py <run_dir> [--previous <previous_run_dir>] [--waivers <path>]

Exit codes:
    0    delta.json, delta.md and prior-art.md written; anything printed was a warning
    1    a findings.json could not be used: this run's is not valid JSON, is not an
         object with a `findings` list of objects, or the previous run's exists but
         cannot be read. Nothing was written, and this run's findings.json was NOT
         rewritten. Read leniently, an unreadable current file would report every
         previous finding Fixed, and an unreadable previous one every finding New
    2    bad arguments -- run_dir has no findings.json (printed on stdout), or --previous
         is not a directory holding a findings.json
    3    an output could not be written (permissions, disk full); the message names it
    70   internal error -- a defect in this script, not a finding about the repository
    130  interrupted
"""
from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
import traceback
from datetime import date, datetime
from pathlib import Path

SCRIPT = "compare_runs.py"

DATE_DIR = re.compile(r"^\d{4}-\d{2}-\d{2}(-\d+)?$")

# Paths that cannot be the change that fixed a finding. Deliberately a short list.
# A false "no source commits" warning costs a reader one check; a missed one
# publishes live findings as remediated. So anything that could plausibly carry a
# control -- a CI workflow, a Dockerfile, a lockfile, an IaC or policy file --
# counts as source here, and only this audit's own output and prose are excluded.
NON_SOURCE_PREFIXES = (
    ("security-audit/", "this skill's own output"),
    ("security-review/", "this skill's own output, under its pre-2.1 name"),
)
PROSE_SUFFIXES = (".md", ".rst", ".txt", ".adoc")

# A run that audited part of the tree cannot speak to the rest of it. These are the
# keys the planner may have recorded the audited set under -- only names that say
# "audited" or "changed" outright. Never a bare `files` or `paths`: plan.json also
# carries the read-scope EXCLUSION lists, and reading one of those as the audited set
# would mark precisely the unopened files as opened, which is the inversion this
# whole state exists to prevent.
SCOPE_FILE_KEYS = ("audited_files", "changed_files", "files_audited", "audited_paths",
                   "changed_paths", "changed_file_set")
SCOPE_CONTAINERS = ("scope", "incremental", "not_reassessed", "partial")
# `diff` is here as well as `incremental`: it predates both and has always meant "audit
# the diff", which is a partial audit whether or not anyone called it one.
PARTIAL_MODES = ("diff", "since-last-audit", "incremental", "partial", "changed")
CHANGED_FILES_TXT = "changed-files.txt"


def sort_key(name: str) -> tuple:
    parts = name.split("-")
    return ("-".join(parts[:3]), int(parts[3]) if len(parts) > 3 else 1)


def load_json(p: Path) -> dict:
    try:
        doc = json.loads(p.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return doc if isinstance(doc, dict) else {}


def load_findings(p: Path) -> tuple[dict | None, str | None]:
    """A findings.json that must be read strictly. (doc, problem).

    load_json's leniency is right for metadata and wrong here: {} for this run means
    "no findings", which classifies every previous finding Fixed -- and the file is
    then rewritten in place, destroying what could not be read.
    """
    try:
        doc = json.loads(p.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        return None, f"{p} could not be read as JSON ({type(exc).__name__}: {exc})"
    if not isinstance(doc, dict):
        return None, f"{p} is not a JSON object"
    findings = doc.get("findings", [])
    if not isinstance(findings, list) or not all(isinstance(f, dict) for f in findings):
        return None, f"{p}: 'findings' must be a list of objects"
    return doc, None


class WriteFailed(Exception):
    """An output could not be written. Exit 3 with the path, never a traceback."""


def write_out(path: Path, text: str) -> None:
    try:
        path.write_text(text, encoding="utf-8")
    except OSError as exc:
        raise WriteFailed(f"could not write {path}: {exc}") from exc


def find_previous(run_dir: Path) -> Path | None:
    base = run_dir.parent
    sibs = sorted((d.name for d in base.iterdir()
                   if d.is_dir() and DATE_DIR.match(d.name) and d.name != run_dir.name),
                  key=sort_key)
    for name in reversed(sibs):
        if sort_key(name) < sort_key(run_dir.name) and (base / name / "findings.json").exists():
            return base / name
    return None


def parse_waivers(path: Path) -> tuple[dict[str, dict], list[str]]:
    """Return (active waivers by fingerprint, problems). YAML parsed without PyYAML
    if unavailable -- the format is deliberately flat."""
    problems: list[str] = []
    if not path.exists():
        return {}, problems
    try:
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        # Failing toward reporting: an unreadable waivers file applies no waivers, so
        # every finding is shown at full priority and the problem says why.
        return {}, [f"{path} could not be read ({exc}) -- NO waivers were applied"]
    entries: list[dict] = []
    try:
        import yaml  # type: ignore
        try:
            doc = yaml.safe_load(text) or {}
        except yaml.YAMLError as exc:
            return {}, [f"{path} is not valid YAML ({' '.join(str(exc).split())}) -- NO "
                        "waivers were applied"]
        raw_entries = doc.get("waivers") if isinstance(doc, dict) else None
        entries = [w for w in raw_entries if isinstance(w, dict)] \
            if isinstance(raw_entries, list) else []
    except ImportError:
        cur: dict = {}
        for raw in text.splitlines():
            line = raw.rstrip()
            if re.match(r"^\s*-\s", line):
                if cur:
                    entries.append(cur)
                cur = {}
                line = re.sub(r"^\s*-\s", "", line)
            m = re.match(r"^\s*([a-z_]+):\s*(.*)$", line)
            if m:
                cur[m.group(1)] = m.group(2).strip().strip('"\'')
        if cur:
            entries.append(cur)

    active: dict[str, dict] = {}
    today = date.today()
    for w in entries:
        fp = str(w.get("fingerprint", "")).strip().strip('"\'')
        if not fp:
            continue
        exp = str(w.get("expires_on", "")).strip()
        if not exp:
            problems.append(f"waiver {w.get('id', fp)} has no expires_on -- REJECTED. "
                            "Every waiver must carry an expiry date.")
            continue
        try:
            expires = datetime.strptime(exp[:10], "%Y-%m-%d").date()
        except ValueError:
            problems.append(f"waiver {w.get('id', fp)} has unparseable expires_on {exp!r} "
                            "-- REJECTED")
            continue
        if expires < today:
            problems.append(f"waiver {w.get('id', fp)} EXPIRED on {expires} -- finding "
                            "reinstated at full priority")
            continue
        w["_expires"] = str(expires)
        active[fp] = w
    return active, problems


def suppression_reason(cur_meta: dict, prev_meta: dict, prev_dir: Path | None) -> str | None:
    """Return why a fixed count must not be emitted, or None if it may be.

    A fingerprint is only a stable identity while the conventions that produce it
    hold still. Between 1.2.0 and 2.2.0 both halves moved -- the category codes and
    the weakness slugs -- so every fingerprint from the older run failed to match
    and its findings, including a P0, were reported as fixed. There is no way to
    tell that outcome from a genuine one by comparing the fingerprints alone, so
    the count is withheld rather than qualified: a wrong number with a caveat
    attached is still read as a number.

    An unknown version on either side is treated the same way. It is not evidence
    that the conventions matched; it is the absence of evidence that they did.
    """
    if prev_dir is None:
        return None
    cur_v = str(cur_meta.get("skill_version") or "").strip()
    prev_v = str(prev_meta.get("skill_version") or "").strip()
    unknown = {"", "unknown"}
    if cur_v.lower() in unknown or prev_v.lower() in unknown:
        missing = ("neither run records" if cur_v.lower() in unknown
                   and prev_v.lower() in unknown else
                   f"the {'previous' if prev_v.lower() in unknown else 'current'} run "
                   "does not record")
        return (f"{missing} a skill_version in run-metadata.json, so the fingerprint "
                "conventions behind the two runs cannot be confirmed to match; a "
                "disappearance cannot be distinguished from a rename. Reconcile by hand.")
    if cur_v != prev_v:
        return (f"skill_version changed {prev_v} -> {cur_v}; fingerprint conventions are "
                "not comparable across versions, so a disappearance cannot be "
                "distinguished from a rename. Reconcile by hand.")
    return None


def normalise_path(raw) -> str:
    """One spelling of a path, so two records of the same file compare equal."""
    path = str(raw or "").strip().replace("\\", "/")
    while path.startswith("./"):
        path = path[2:]
    return path


def collect_paths(value) -> list[str]:
    """Every path in a value some other script wrote.

    Three shapes are accepted -- a list of strings, a list of `{"path": ...}` records,
    and one newline-joined blob -- because the audited-file set is not this script's to
    format and the cost of guessing wrong is asymmetric. Reading nothing where a list
    existed sends every previous finding to NotReassessed: safe, but noisy enough that
    somebody switches the check off, and a check that has been switched off protects
    nothing.
    """
    raw: list = []
    if isinstance(value, str):
        raw = value.splitlines()
    elif isinstance(value, list):
        for item in value:
            if isinstance(item, str):
                raw.append(item)
            elif isinstance(item, dict):
                for key in ("path", "file", "filename"):
                    if isinstance(item.get(key), str):
                        raw.append(item[key])
                        break
    return [p for p in (normalise_path(x) for x in raw) if p]


def scope_files(doc) -> tuple[list[str] | None, str]:
    """(the audited file set, where in `doc` it was found), or (None, "")."""
    if not isinstance(doc, dict):
        return None, ""
    for key in SCOPE_FILE_KEYS:
        found = collect_paths(doc.get(key))
        if found:
            return found, key
    for container in SCOPE_CONTAINERS:
        inner = doc.get(container)
        if isinstance(inner, dict):
            for key in SCOPE_FILE_KEYS:
                found = collect_paths(inner.get(key))
                if found:
                    return found, f"{container}.{key}"
    return None, ""


def undispatched_units(plan: dict) -> list[dict]:
    """The review units a partial run did not dispatch, as plan.json listed them.

    Reported rather than acted on: they are the chapters nobody looked at, which is
    the half of the coverage question the file set cannot answer.
    """
    block = plan.get("not_reassessed")
    rows = block.get("units") if isinstance(block, dict) else block
    if not isinstance(rows, list):
        return []
    out = []
    for row in rows:
        if isinstance(row, dict):
            out.append({"id": row.get("id") or row.get("unit") or row.get("unit_id"),
                        "chapter": row.get("chapter") or row.get("chapter_name")
                        or row.get("title")})
        elif isinstance(row, str):
            out.append({"id": row, "chapter": None})
    return out


def audited_scope(run_dir: Path, plan: dict, meta: dict) -> dict:
    """Which files this run opened, and whether that was all of them.

    Full scope is both the default and the fallback. A run with no plan.json, no mode
    and no changed-file list is classified exactly as it was before this function
    existed, which is what keeps the fifth state invisible to every full run. The
    reverse default would put a wall of NotReassessed on runs that audited everything.

    The partial signal comes from the planner, never from this script's own inference:
    a `mode` on either document, or the `not_reassessed` block plan.json writes when it
    leaves units undispatched. The file set comes from whichever of plan.json,
    run-metadata.json and changed-files.txt records one.

    A partial run whose file set cannot be read stays partial, with an EMPTY audited
    set, so every previous finding lands in NotReassessed. Knowing a run was partial
    and not knowing what it covered is not grounds for concluding anything about what
    it did not cover -- and an unreadable scope record is a defect to fix, not a reason
    to fall back to the reading that publishes unchecked findings as fixed.
    """
    modes = [str(doc.get("mode") or "").strip().lower() for doc in (meta, plan)]
    partial_modes = [m for m in modes if m in PARTIAL_MODES]
    # Either document naming a partial mode is enough, and the partial one wins where the
    # two disagree. They are written by two different scripts and one saying "full" is not
    # a rebuttal of the other saying "incremental" -- it is a discrepancy, and the reading
    # that resolves a discrepancy by assuming full coverage is the one that publishes
    # unopened files as clean.
    mode = next(iter(partial_modes + [m for m in modes if m]), "")
    units = undispatched_units(plan)
    signals = []
    if partial_modes:
        signals.append("run-metadata.json/plan.json records mode "
                       + " and ".join(sorted({repr(m) for m in partial_modes})))
    if units:
        signals.append(f"plan.json lists {len(units)} review unit(s) as not dispatched")

    files, where = scope_files(plan)
    source = f"plan.json ({where})" if files else ""
    if files is None:
        files, where = scope_files(meta)
        source = f"run-metadata.json ({where})" if files else ""
    if files is None:
        listed = run_dir / CHANGED_FILES_TXT
        try:
            files = collect_paths(listed.read_text(encoding="utf-8")) or None
        except OSError:
            files = None
        source = CHANGED_FILES_TXT if files else ""

    scope = {
        "partial": bool(signals),
        "mode": mode or None,
        "signals": signals,
        "source": source or None,
        "files": sorted(set(files or [])),
        "not_reassessed_units": units,
    }
    # Sets for the membership tests, list for the output. Keys starting with "_" are
    # dropped on the way into delta.json, which is why the split is spelled this way.
    scope["_files"] = set(scope["files"])
    scope["_lower"] = {p.lower() for p in scope["files"]}
    if not scope["partial"]:
        scope["detail"] = ("Nothing records this run as partial, so it is compared as a "
                           "full-scope audit and no finding is NotReassessed.")
    elif scope["files"]:
        scope["detail"] = (
            f"Partial audit: {len(scope['files'])} file(s) were in scope, read from "
            f"{scope['source']} ({'; '.join(signals)}). Nothing in this delta speaks to a "
            "file outside that set.")
    else:
        scope["detail"] = (
            f"Partial audit ({'; '.join(signals)}), but the audited file set could not be "
            f"read from plan.json, run-metadata.json or {CHANGED_FILES_TXT}. No previous "
            "finding can be shown to have been reassessed, so every one of them is treated "
            "as NotReassessed. Fix the scope record rather than reading this as a result.")
    return scope


def cited_paths(prev: dict) -> list[str]:
    """Every file the previous run cited for one finding.

    Its evidence entries, plus the normalised path inside its fingerprint -- which is
    the primary evidence location by definition, and the only locator left when an old
    record carries no evidence list.
    """
    paths = []
    evidence = prev.get("evidence")
    if isinstance(evidence, list):
        for e in evidence:
            if isinstance(e, dict):
                paths.append(normalise_path(e.get("path")))
    bits = str(prev.get("fingerprint") or "").split("|")
    if len(bits) > 1:
        paths.append(normalise_path(bits[1]))
    return list(dict.fromkeys(p for p in paths if p))


def not_reassessed_reason(prev: dict, scope: dict) -> str | None:
    """Why nothing this run learned bears on `prev`, or None if the run did assess it.

    THE RULE, and it is all-or-nothing: a previous finding is eligible to be called
    Fixed only if EVERY path it cited is inside the audited set. One unaudited citation
    is enough to disqualify it.

    Partial coverage cannot establish absence. A finding routinely cites two locations
    that only mean something together -- the sink and the guard that should protect it,
    the caller and the callee, the policy and the column it fails to cover. A run that
    opened one of the two and not the other has read half a sentence: the weakness may
    have moved into the file it did not open, or the guard it cannot see may be exactly
    what it would have had to read to know. Absence at one cited location is not absence
    of the weakness.

    The tie-break is the asymmetry this script is built around, the same one that keeps
    NON_SOURCE_PREFIXES short. A finding wrongly held back as NotReassessed costs a
    reader one look at the code. A finding wrongly released as Fixed publishes a live
    weakness as remediated, and nobody looks again. Where the two errors cost that
    differently, the rule goes to the cheap one.

    A finding citing nothing at all is NotReassessed for the same reason: "every cited
    path was audited" is vacuously true of an empty set, and vacuous truth is exactly
    how an unchecked finding would slip into the count.

    Matching folds case, because the path inside a fingerprint is lowercased by
    convention and no exact form of it survives. Two files in one tree differing only in
    case is a hazard nobody has; a check that fired on every `Dockerfile` and `README.md`
    is one somebody turns off.
    """
    if not scope.get("partial"):
        return None
    cited = cited_paths(prev)
    if not cited:
        return ("this run audited only part of the tree and the previous run cited no "
                "path for this finding, so there is nothing to show it was reassessed")
    missed = [p for p in cited if p not in scope["_files"]
              and p.lower() not in scope["_lower"]]
    if not missed:
        return None
    shown = ", ".join(f"`{p}`" for p in missed[:4])
    more = f" and {len(missed) - 4} more" if len(missed) > 4 else ""
    if len(missed) == len(cited):
        return f"this run did not audit {shown}{more}, the only file(s) it cites"
    return (f"this run audited {len(cited) - len(missed)} of the {len(cited)} file(s) this "
            f"finding cites but not {shown}{more}; partial coverage of a finding's evidence "
            "cannot establish that the finding is gone")


def scope_caveat(scope: dict, not_reassessed: int) -> str:
    """The label that must travel with a partial run's fixed count, everywhere.

    Two counts with the same name measuring different things is how a trend line lies.
    """
    audited = (f"{len(scope['files'])} audited file(s)" if scope["files"]
               else "an audited file set that could not be read")
    return (f"PARTIAL AUDIT -- this fixed count means 'fixed within the audited scope' "
            f"({audited}), not 'fixed'. {not_reassessed} previous finding(s) were not "
            "reassessed at all and are counted under not_reassessed, never here. A partial "
            "run's fixed count is not the same measurement as a full run's: do not add, "
            "chart or trend the two together.")


def non_source_reason(rel: str) -> str | None:
    """Why `rel` cannot be the change that fixed a finding, or None if it could."""
    path = normalise_path(rel)
    if not path:
        return None
    for prefix, reason in NON_SOURCE_PREFIXES:
        if path == prefix.rstrip("/") or path.startswith(prefix):
            return reason
    if path.lower().endswith(PROSE_SUFFIXES):
        return "documentation and prose"
    return None


def git(repo_root: Path, args: list[str]) -> str | None:
    """git output, or None. A missing binary, a directory that is not a checkout,
    an unresolvable revision and a timeout all mean the same thing here: the check
    could not be performed. None and an empty string must never be conflated --
    the first is "it did not run", the second is "it ran and found nothing", and
    only the second is evidence about the repository."""
    try:
        out = subprocess.run(["git", *args], cwd=repo_root, capture_output=True,
                             text=True, timeout=30)
    except (OSError, subprocess.SubprocessError):
        return None
    return out.stdout if out.returncode == 0 else None


def git_range(repo_root: Path, old_sha: str, new_sha: str) -> tuple[int, list[str]] | None:
    """(commit count, changed paths) between two commits, or None.

    Two calls rather than one parsed stream, and deliberately so. The obvious
    single-call version prints commits and paths into one output and tells them
    apart by a marker in `--pretty=format:`; with an ASCII separator as that marker
    it silently fails, because Python classes those separators as whitespace and
    `strip()` removes them -- every commit SHA is then counted as a changed source
    file and the check reports "source changed" over a range in which nothing had,
    which is the exact false reassurance it exists to prevent. With
    `--pretty=format:` empty the commit line is blank, so every non-empty line is a
    path and nothing has to be distinguished by eye.
    """
    count = git(repo_root, ["rev-list", "--count", f"{old_sha}..{new_sha}"])
    if count is None:
        return None
    names = git(repo_root, ["log", "--name-only", "--pretty=format:",
                            f"{old_sha}..{new_sha}"])
    if names is None:
        return None
    try:
        commits = int(count.strip() or "0")
    except ValueError:
        return None
    return commits, [ln.strip() for ln in names.splitlines() if ln.strip()]


def repo_root_for(run_dir: Path, meta: dict) -> Path:
    """The checkout the run described. Metadata first, then the layout this skill
    creates -- <repo>/security-audit/<run>/ -- then the working directory."""
    recorded = str(meta.get("repo_root") or "").strip()
    if recorded and Path(recorded).is_dir():
        return Path(recorded)
    guess = run_dir.parent.parent
    return guess if guess.is_dir() else Path.cwd()


def corroborate_fixed(repo_root: Path, old_sha: str | None, new_sha: str | None,
                      dirty: bool | None) -> dict:
    """Did anything change in this repository that could have fixed a finding?

    A finding is a property of the code. If no commit between the two runs touched
    a file that can hold a control, the code that produced the finding is the code
    that is still there, and a count claiming otherwise is fingerprint churn. This
    does not decide the question -- an uncommitted edit is a real possibility, and
    the dirty flag is reported alongside for that reason -- but it turns a silent
    number into one a reader is told to check.
    """
    result: dict = {
        "status": "unavailable",
        "range": f"{(old_sha or '?')[:12]}..{(new_sha or '?')[:12]}",
        "repo_root": str(repo_root),
        "commits": None,
        "source_files_changed": None,
        "source_sample": [],
        "non_source_reasons": [],
        "working_tree_dirty": dirty,
        "detail": "",
    }
    if not old_sha or not new_sha:
        which = ("neither run recorded" if not old_sha and not new_sha else
                 f"the {'previous' if not old_sha else 'current'} run did not record")
        result["detail"] = (
            f"The supporting-commit check could not be performed: {which} a git SHA in "
            "run-metadata.json, so there is no commit range to inspect. The fixed count "
            "below is therefore uncorroborated -- confirm each finding in the code.")
        return result

    inspected = git_range(repo_root, old_sha, new_sha)
    if inspected is None:
        result["detail"] = (
            f"The supporting-commit check could not be performed: git could not resolve "
            f"{result['range']} in {repo_root}. Either git is not available here, this is "
            "not a checkout, or one of the commits is no longer present (a shallow clone "
            "or a rebase does that). The fixed count below is uncorroborated -- confirm "
            "each finding in the code.")
        return result

    commits, paths = inspected
    source: list[str] = []
    other: dict[str, str] = {}
    for line in paths:
        reason = non_source_reason(line)
        if reason:
            other.setdefault(line, reason)
        else:
            source.append(line)

    source = list(dict.fromkeys(source))
    result["commits"] = commits
    result["source_files_changed"] = len(source)
    result["source_sample"] = source[:5]
    result["non_source_reasons"] = sorted(set(other.values()))

    dirt = (" The working tree was recorded dirty for this run, so an uncommitted edit "
            "is the one remaining explanation for a real fix -- check it." if dirty else
            " The working tree was recorded clean for this run, so there is no "
            "uncommitted edit to account for it either." if dirty is False else "")

    if source:
        result["status"] = "ok"
        result["detail"] = (
            f"{len(source)} source file(s) changed across {commits} commit(s) in "
            f"{result['range']}, so a real fix is possible here.")
        return result

    result["status"] = "no-source-commits"
    if old_sha == new_sha:
        what = ("Both runs recorded the same commit, so nothing in this repository "
                "changed between them at all.")
    elif commits == 0:
        what = (f"There are no commits at all in {result['range']}, so nothing in this "
                "repository changed between the two runs.")
    else:
        changed = "; ".join(result["non_source_reasons"]) or "nothing"
        what = (f"No commit in {result['range']} touched a file that could hold a "
                f"control: all {commits} of them changed only {changed}.")
    result["detail"] = what + dirt
    return result


def fixed_note(suppressed: str | None, unmatched: int, corr: dict, has_previous: bool,
               scope: dict, not_reassessed: int) -> str:
    """The sentence that must travel with the number wherever it is written."""
    if not has_previous:
        return ("There is no previous run to compare against, so the zero here means "
                "'nothing was compared', not 'nothing was fixed'.")
    partial = scope.get("partial")
    # In a partial run the scope label leads, because it changes what the number MEANS
    # rather than qualifying how far to trust it.
    prefix = scope_caveat(scope, not_reassessed) + " " if partial else ""
    if suppressed:
        return (prefix + "NO FIXED COUNT IS AVAILABLE FOR THIS COMPARISON. " + suppressed +
                f" {unmatched} finding(s) from the previous run have no fingerprint "
                "match here and are listed as unmatched, not fixed.")
    if unmatched == 0:
        return prefix + ("No finding from the previous run is absent from the files this "
                         "run audited." if partial else
                         "No finding from the previous run is absent from this one.")
    lead = (f"{unmatched} finding(s) from the previous run are absent from "
            + ("the files this run audited. " if partial else "this one. ")
            + "Absence from a static review is not proof of a fix -- confirm each in the "
              "code before reporting it as remediated. ")
    if corr.get("status") == "no-source-commits":
        return (prefix + "WARNING -- THIS COUNT IS ALMOST CERTAINLY FINGERPRINT CHURN. "
                + lead + corr["detail"] + " Findings do not fix themselves.")
    return prefix + lead + corr.get("detail", "")


def scope_lines(scope: dict, not_reassessed_rows: list[dict],
                prev_dir: Path | None) -> list[str]:
    """The opening of delta.md for a partial run: what was audited, and what follows.

    It opens the file rather than closing it. Everything below it -- the counts table
    first of all -- is a statement about the audited subset, and a reader who learns that
    afterwards has already read the table as a statement about the repository.
    """
    files = scope["files"]
    if files:
        listed = "\n".join(f"- `{p}`" for p in files[:25])
        if len(files) > 25:
            listed += f"\n- …and {len(files) - 25} more (the full list is in `delta.json`)"
        audited = [f"This run audited **{len(files)} file(s)**, not the whole repository. "
                   f"Scope was read from {scope['source']}.", "", listed, ""]
    else:
        audited = [f"This run was partial ({'; '.join(scope['signals'])}), and **the audited "
                   "file set could not be read** from `plan.json`, `run-metadata.json` or "
                   f"`{CHANGED_FILES_TXT}`. Nothing can be shown to have been reassessed, so "
                   "every previous finding below is Not reassessed. That is a defect in the "
                   "run record, not a result.", ""]
    where = f"`{prev_dir.name}`" if prev_dir else "the previous run"
    units = scope["not_reassessed_units"]
    if not_reassessed_rows:
        carried = (
            f"**{len(not_reassessed_rows)} finding(s) from {where} were not reassessed.** "
            "Every file they cite was outside the audited set, so this run neither confirmed "
            "nor cleared them. They are listed below and carried in full in `prior-art.md`, "
            "with their original band and first_seen. **They are not fixed. They were not "
            "checked.**")
    elif prev_dir:
        carried = (f"**No finding from {where} was left unreassessed:** this run audited a "
                   "file cited by every one of them. That is a statement about those "
                   "findings only, not about the rest of the repository.")
    else:
        carried = ("There is no previous run, so nothing was carried into this one and "
                   "nothing is unreassessed. The scope statement above still applies: this "
                   "run is a baseline over part of the tree, not over the repository.")
    lines = ["## Scope of this run — PARTIAL AUDIT", ""] + audited + [
        carried,
        "",
        "An incremental run can miss a finding in unchanged code that only became reachable "
        "because other code changed. A new route, a lifted guard or a widened grant elsewhere "
        "can make a file that has not been edited for a year newly exploitable, and this run "
        "did not open it.",
        "",
        "`Fixed` below means **fixed within the audited scope**, which is a different "
        "measurement from a full run's `Fixed`. Do not add, chart or trend the two together.",
        "",
        "**Two incremental runs in a row do not compound into full coverage.** A finding can "
        "sit in Not reassessed indefinitely while every run looks green — and because this "
        "run's `findings.json` does not carry it, the next comparison will not see it at all. "
        "Run a full audit periodically — monthly, or before any release that leans on this "
        "delta — and until then reconcile the list below against the last full run.",
        "",
    ]
    if units:
        named = ", ".join(
            f"`{u['id']}`" + (f" ({u['chapter']})" if u.get("chapter") else "")
            for u in units[:12] if u.get("id"))
        lines += [f"Review units not dispatched: {named}"
                  + (f", and {len(units) - 12} more." if len(units) > 12 else "."),
                  "",
                  "Those chapters were not reviewed at all, in any file. Their absence from "
                  "the findings below is not a result either.",
                  ""]
    return lines


def evidence_line(e: dict) -> str:
    """One previous evidence entry as a reader can open it."""
    if not isinstance(e, dict):
        return f"- {e!r}"
    loc = str(e.get("path") or "?")
    start, end = e.get("start_line"), e.get("end_line")
    if isinstance(start, int):
        loc += f":{start}" + (f"-{end}" if isinstance(end, int) and end != start else "")
    out = f"- `{loc}`"
    symbol = str(e.get("symbol") or "").strip()
    if symbol:
        out += f" (`{symbol}`)"
    note = str(e.get("note") or "").strip()
    if note:
        out += f" — {note}"
    return out


def prior_art_record(p: dict, status_line: str) -> list[str]:
    """One previous finding, whole. Nothing here is summarised, and that is the point:
    a summary of the previous run is what delta.md already is, and a summary is what the
    2026-08-20 run had in front of it when it substituted its own remediation for the
    one that worked. The impact paragraph matters as much as the fix -- the element that
    run lost was in the previous run's impact text, not in its title."""
    lines = [f"### {p.get('id', '?')} ({p.get('band', '?')}) {p.get('title', '')}".rstrip(),
             "",
             f"- **Fingerprint**: `{p.get('fingerprint', '')}`",
             f"- **Category**: {p.get('category') or 'not recorded'}",
             f"- **First seen**: {p.get('first_seen') or 'not recorded'}",
             f"- **In this run**: {status_line}",
             ""]
    for label, key in (("Description", "description"),
                       ("Impact", "impact"),
                       ("Exploit path", "exploit_path"),
                       ("Remediation the previous run reached", "remediation"),
                       ("Verification", "verification")):
        text = str(p.get(key) or "").strip()
        lines += [f"**{label}**", "", text or "_not recorded by the previous run_", ""]
    ev = p.get("evidence")
    lines += ["**Evidence**", ""]
    lines += ([evidence_line(e) for e in ev] if isinstance(ev, list) and ev
              else ["_none recorded_"])
    lines.append("")
    return lines


def prior_art_lines(prev_name: str, carried: list[tuple[dict, dict]],
                    unmatched: list[dict], not_reassessed: list[dict]) -> list[str]:
    """prior-art.md: what the previous run knew about everything this run touched.

    Addressed to the author of the CURRENT run, before they finalise. `sound_controls`
    and `withdrawn` record what a run concluded; until this file existed, nothing
    carried forward what a run KNEW, and a later run could re-derive a finding and
    quietly replace its remediation with a weaker one without any check firing.
    """
    lines = [
        "# Prior art — what the previous run knew",
        "",
        "Read this **before** finalising this run's findings, not after. Every record below "
        f"is `{prev_name}`'s own account of a finding this run has re-derived, cannot "
        "account for, or never reassessed: its description, its impact, the exploit path "
        "it constructed, the "
        "remediation it reached, how it said the fix should be verified, and the code it "
        "cited. Verbatim, because a summary is what the delta already gave you.",
        "",
        "**The remediation is the part to read hardest.** On 2026-08-20 this skill "
        "re-derived the previous run's P0 and proposed a weaker instrument that silently "
        "does nothing, while the working fix sat in the tracker throughout. The same run "
        "lost the sharpest part of the impact the earlier one had established. The delta "
        "compared fingerprints and found the finding again. Nothing compared understanding, "
        "so nothing noticed the substitution.",
        "",
        "A previous run is prior art produced by the same process at the same rigour, not a "
        "rough draft to be improved on by default. **Where a finding persists, inherit its "
        "remediation. If you disagree with it, say why, with evidence** — in the finding's "
        "`remediation_change_reason`, which `findings_to_outputs.py` requires as soon as the "
        "wording materially changes.",
        "",
    ]
    if carried:
        lines += [f"## Re-derived in this run — {len(carried)} finding(s)",
                  "",
                  "This run found each of these again. Its remediation should be the previous "
                  "one unless this run can say what is wrong with it.",
                  ""]
        for cur, prev in carried:
            status = (f"**{cur.get('delta_status', 'Persisting')}** as "
                      f"{cur.get('id')} — {cur.get('title', '')}")
            lines += prior_art_record(prev, status)
    if unmatched:
        lines += [f"## Not accounted for by this run — {len(unmatched)} finding(s)",
                  "",
                  "No fingerprint from this run matches these. Each is fixed, renamed, or "
                  "missed — and only reading the code tells you which. The record is here "
                  "because reconciling from a title and a fingerprint is how a live finding "
                  "gets reported as remediated.",
                  ""]
        for prev in unmatched:
            lines += prior_art_record(
                prev, "no fingerprint match — reconcile against the code before concluding "
                      "anything about it")
    if not_reassessed:
        lines += [f"## Not reassessed by this run — {len(not_reassessed)} finding(s)",
                  "",
                  "This run audited part of the tree and did not open the file(s) these cite. "
                  "They are here because they are precisely the records a reader must not "
                  "assume are gone: nothing this run did bears on them, so each still stands "
                  "exactly as the previous run left it — same band, same first_seen, same "
                  "remediation still owed. Absence from this run's findings is a fact about "
                  "what was read, not about the code.",
                  ""]
        for prev in not_reassessed:
            lines += prior_art_record(
                prev, "**NOT REASSESSED** — "
                      + str(prev.get("not_reassessed_reason") or "outside the audited scope")
                      + ". Still open until a run that reads the file says otherwise.")
    if not carried and not unmatched and not not_reassessed:
        lines += ["## Nothing to carry forward",
                  "",
                  f"`{prev_name}` recorded no findings, so this run inherits none. Every "
                  "finding here is new work.",
                  ""]
    return lines


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("run_dir")
    ap.add_argument("--previous", default=None)
    ap.add_argument("--waivers", default=None)
    args = ap.parse_args()

    run_dir = Path(args.run_dir).resolve()
    cur_path = run_dir / "findings.json"
    if not cur_path.exists():
        print(f"missing {cur_path}")
        return 2
    cur, problem = load_findings(cur_path)
    if cur is None:
        print(f"{SCRIPT}: {problem}. Nothing was written. Run findings_to_outputs.py "
              "first: it validates this file.", file=sys.stderr)
        return 1
    findings = cur.get("findings", [])

    if args.previous:
        prev_dir = Path(args.previous).resolve()
        if not (prev_dir / "findings.json").is_file():
            print(f"{SCRIPT}: --previous {args.previous} is not a run directory holding "
                  "a findings.json", file=sys.stderr)
            return 2
    else:
        prev_dir = find_previous(run_dir)
    prev = {}
    if prev_dir:
        prev, problem = load_findings(prev_dir / "findings.json")
        if prev is None:
            print(f"{SCRIPT}: the previous run's {problem}. Compared against nothing, "
                  "every finding would be reported New and the previous run's history "
                  "would vanish from the delta. Repair it, or name another run with "
                  "--previous. Nothing was written.", file=sys.stderr)
            return 1
    prev_findings = prev.get("findings", [])
    prev_by_fp = {f.get("fingerprint"): f for f in prev_findings}

    cur_meta = load_json(run_dir / "run-metadata.json")
    prev_meta = load_json(prev_dir / "run-metadata.json") if prev_dir else {}
    # What this run actually opened. Both documents are read leniently and a run that
    # says nothing about scope is a full one, so nothing here changes a full comparison.
    scope = audited_scope(run_dir, load_json(run_dir / "plan.json"), cur_meta)

    waivers_path = Path(args.waivers) if args.waivers else run_dir.parent / "waivers.yml"
    waivers, waiver_problems = parse_waivers(waivers_path)

    today = date.today().isoformat()
    # first_seen is the run's own date, taken from the directory name, so a review
    # re-processed later does not backdate or forward-date its findings.
    run_date = "-".join(run_dir.name.split("-")[:3]) or today
    new, persisting, regressed = [], [], []
    # (this run's finding, the previous run's record of it) for everything re-derived.
    # Both halves are needed: prior-art.md prints the previous record under this run's id.
    carried: list[tuple[dict, dict]] = []

    for f in findings:
        fp = f.get("fingerprint")
        p = prev_by_fp.get(fp)
        if p:
            f["first_seen"] = p.get("first_seen") or (prev_dir.name if prev_dir else run_date)
            if p.get("delta_status") == "Fixed":
                f["delta_status"] = "Regressed"
                regressed.append(f)
            else:
                f["delta_status"] = "Persisting"
                persisting.append(f)
            carried.append((f, p))
        else:
            f["first_seen"] = run_date
            f["delta_status"] = "New"
            new.append(f)

        w = waivers.get(fp)
        if w:
            f["waived"] = True
            f["waiver"] = {"id": w.get("id"), "reason": w.get("reason"),
                           "accepted_by": w.get("accepted_by"), "expires_on": w["_expires"]}
        else:
            f["waived"] = False

    cur_fps = {f.get("fingerprint") for f in findings}
    # Previous findings whose fingerprint is not present now. That is all this list is;
    # every name for it beyond "absent" is a conclusion, and the three guards below
    # decide which conclusions the evidence supports.
    absent = [p for p in prev_findings if p.get("fingerprint") not in cur_fps]

    # Guard 3 first, because it is about what was READ and the other two are about what
    # was compared. A finding in a file this run never opened is not evidence of
    # anything, so it is taken out of the comparison entirely rather than counted and
    # then qualified. It keeps its band and its first_seen: nothing this run learned
    # bears on it.
    not_reassessed, unmatched = [], []
    for p in absent:
        reason = not_reassessed_reason(p, scope)
        if reason:
            p["delta_status"] = "NotReassessed"
            p["not_reassessed_reason"] = reason
            not_reassessed.append(p)
        else:
            unmatched.append(p)

    suppressed = suppression_reason(cur_meta, prev_meta, prev_dir)
    for p in unmatched:
        p["delta_status"] = "Unmatched" if suppressed else "Fixed"

    in_scope = " within the audited scope" if scope["partial"] else ""
    if suppressed:
        corr = {"status": "not-checked",
                "detail": "No fixed count is emitted for this comparison, so there is "
                          "nothing to corroborate."}
    elif not unmatched:
        corr = {"status": "not-applicable",
                "detail": f"No finding disappeared{in_scope}, so there is nothing to "
                          "corroborate."}
    else:
        git_meta = cur_meta.get("git") or {}
        prev_git = prev_meta.get("git") or {}
        corr = corroborate_fixed(
            repo_root_for(run_dir, cur_meta),
            str(prev_git.get("sha") or "").strip() or None,
            str(git_meta.get("sha") or "").strip() or None,
            git_meta.get("dirty") if isinstance(git_meta.get("dirty"), bool) else None)

    # Likely renames: same category + weakness slug, different path or symbol.
    def parts(fp: str) -> tuple[str, str]:
        bits = (fp or "").split("|")
        return (bits[0] if bits else "", bits[3] if len(bits) > 3 else "")

    likely_renames = []
    for p in unmatched:
        pc, ps = parts(p.get("fingerprint", ""))
        for n in new:
            nc, ns = parts(n.get("fingerprint", ""))
            if pc and pc == nc and ps and ps == ns:
                likely_renames.append({
                    "fixed_id": p.get("id"), "fixed_fingerprint": p.get("fingerprint"),
                    "new_id": n.get("id"), "new_fingerprint": n.get("fingerprint"),
                    "action": "Read the code and confirm whether this is one finding that "
                              "moved, or genuinely one fixed and one new. Do not pass through "
                              "unexamined.",
                })

    active_bands: dict[str, int] = {}
    for f in findings:
        if not f.get("waived"):
            active_bands[f["band"]] = active_bands.get(f["band"], 0) + 1

    note = fixed_note(suppressed, len(unmatched), corr, prev_dir is not None,
                      scope, len(not_reassessed))
    unmatched_rows = [{"id": p.get("id"), "band": p.get("band"), "title": p.get("title"),
                       "fingerprint": p.get("fingerprint")} for p in unmatched]
    # Band and first_seen unchanged, because nothing this run learned bears on either.
    # The fallback is the previous run's own directory, exactly as the Persisting branch
    # dates a record whose first_seen predates the field.
    not_reassessed_rows = [
        {"id": p.get("id"), "band": p.get("band"), "title": p.get("title"),
         "fingerprint": p.get("fingerprint"),
         "first_seen": p.get("first_seen") or (prev_dir.name if prev_dir else run_date),
         "reason": p.get("not_reassessed_reason")}
        for p in not_reassessed]

    # Prior art. delta.md says what each finding IS in this run; this says what the last
    # run KNEW about it, which is what a classification throws away. Keyed by this run's
    # finding id so anything joining on findings.json needs no second lookup, and carrying
    # the previous remediation inline because that is the field that was silently replaced.
    prior_art = {
        cur["id"]: {
            "previous_run": prev_dir.name if prev_dir else None,
            "previous_id": p.get("id"),
            "previous_fingerprint": p.get("fingerprint"),
            "delta_status": cur.get("delta_status"),
            "previous_remediation": str(p.get("remediation") or ""),
        }
        for cur, p in carried
    }
    prior_art_file = None
    if prev_dir:
        write_out(run_dir / "prior-art.md",
                  "\n".join(prior_art_lines(prev_dir.name, carried, unmatched,
                                            not_reassessed)))
        prior_art_file = "prior-art.md"

    # counts carries its own qualification. A reader who copies the counts object --
    # which is what the orchestrator quotes and what stdout prints -- takes the caveat
    # with it, and there is no shape of this output in which the number travels alone.
    # fixed_scope is inside counts for the same reason and answers a different question:
    # not "how far can I trust this number" but "what does this number measure".
    counts = {"new": len(new), "persisting": len(persisting),
              "regressed": len(regressed),
              "fixed": None if suppressed else len(unmatched),
              "not_reassessed": len(not_reassessed),
              "waived": sum(1 for f in findings if f.get("waived")),
              "fixed_note": note}
    if scope["partial"]:
        counts["fixed_scope"] = scope_caveat(scope, len(not_reassessed))
    if suppressed:
        counts["fixed_suppressed_reason"] = suppressed

    delta = {
        "generated": today,
        "previous_run": prev_dir.name if prev_dir else None,
        "comparison_available": prev_dir is not None,
        "skill_version": cur_meta.get("skill_version"),
        "previous_skill_version": prev_meta.get("skill_version") if prev_dir else None,
        "counts": counts,
        "active_bands": {b: active_bands.get(b, 0) for b in ["P0", "P1", "P2", "P3"]},
        "new": [{"id": f["id"], "band": f["band"], "title": f["title"]} for f in new],
        "persisting": [{"id": f["id"], "band": f["band"], "title": f["title"],
                        "first_seen": f["first_seen"]} for f in persisting],
        "regressed": [{"id": f["id"], "band": f["band"], "title": f["title"]}
                      for f in regressed],
        # null, not [], when suppressed: an empty list is a claim that nothing
        # disappeared, and that claim would be false. unmatched_previous always holds
        # the findings themselves, because they are what a reviewer reconciles from.
        "fixed": None if suppressed else unmatched_rows,
        "unmatched_previous": unmatched_rows,
        # Never null, and never folded into `fixed`: these are the findings the run has
        # nothing to say about, and they are the ones a reader must not assume are gone.
        "not_reassessed": not_reassessed_rows,
        "scope": {k: v for k, v in scope.items() if not k.startswith("_")},
        "prior_art": prior_art,
        "prior_art_file": prior_art_file,
        "fixed_corroboration": corr,
        "likely_renames": likely_renames,
        "waiver_problems": waiver_problems,
        "caveats": [
            note,
            "Fingerprint matching is imperfect across refactors. A large diff between runs "
            "inflates both Fixed and New counts.",
            "likely_renames entries are unresolved by design and require human confirmation.",
            "A finding re-derived from a previous run inherits that run's remediation unless "
            "this run states what is wrong with it. prior-art.md carries the previous records "
            "in full; prior_art above carries the id and the remediation.",
        ],
    }
    if scope["partial"]:
        delta["caveats"] += [
            "An incremental run can miss a finding in unchanged code that only became "
            "reachable because other code changed. Nothing in this delta speaks to a file "
            "this run did not open.",
            "Two incremental runs in a row do not compound into full coverage. A finding can "
            "sit in not_reassessed indefinitely while every run looks green, and this run's "
            "findings.json does not carry it, so the next comparison cannot see it either. "
            "Run a full audit periodically -- monthly, or before any release that relies on "
            "the delta -- and reconcile not_reassessed against the last full run.",
        ]
    if suppressed:
        delta["fixed_suppressed_reason"] = suppressed
    write_out(run_dir / "delta.json", json.dumps(delta, indent=2) + "\n")
    write_out(cur_path, json.dumps(cur, indent=2) + "\n")

    lines = ["# Delta against previous run", ""]
    # The scope statement opens the file. A reader who takes only the counts table has
    # then already been told what the table is a table OF -- which is the whole
    # difference between "nothing was fixed" and "nothing was looked at".
    if scope["partial"]:
        lines += scope_lines(scope, not_reassessed_rows, prev_dir)
    if not prev_dir:
        lines += ["No previous run found. This is the baseline; every finding is New.", ""]
    else:
        lines += [f"Compared against `{prev_dir.name}`.", ""]
    c = delta["counts"]
    fixed_cell = ("**not computed**" if suppressed else
                  f"{c['fixed']} — unconfirmed" if c["fixed"] else str(c["fixed"]))
    if scope["partial"]:
        lines += [
            "| New | Persisting | Regressed | Fixed (audited scope only) | "
            "Not reassessed | Waived |",
            "|---|---|---|---|---|---|",
            f"| {c['new']} | {c['persisting']} | {c['regressed']} | {fixed_cell} | "
            f"{c['not_reassessed']} | {c['waived']} |",
            "",
            "The Fixed column counts findings fixed **within the files this run audited**. "
            "It is not the same measurement as a full run's Fixed column and the two must "
            "not be added, charted or trended together.",
            "",
        ]
    else:
        lines += [
            "| New | Persisting | Regressed | Fixed | Waived |",
            "|---|---|---|---|---|",
            f"| {c['new']} | {c['persisting']} | {c['regressed']} | {fixed_cell} | "
            f"{c['waived']} |",
            "",
        ]
    if prior_art_file:
        lines += [
            "## Prior art — read `prior-art.md` before finalising this run",
            "",
            f"`{prior_art_file}` in this directory holds `{prev_dir.name}`'s full record — "
            f"description, impact, exploit path, remediation, verification and evidence — for "
            f"the {len(carried)} finding(s) this run re-derived, the {len(unmatched)} it "
            f"does not account for"
            + (f", and the {len(not_reassessed_rows)} it never reassessed. "
               if scope["partial"] else ". ")
            + "Read it before writing this run's remediations, not after: "
            "a finding that persists inherits the previous run's remediation unless this run "
            "can say what is wrong with it.",
            "",
            "The 2026-08-20 run re-derived the previous run's P0 and proposed a weaker "
            "instrument that silently does nothing, with the working fix in the tracker the "
            "whole time, and lost the sharpest element of the impact the earlier run had "
            "established. The delta had matched the fingerprint and said Persisting. A "
            "classification is not what the previous run knew.",
            "",
        ]
    if prev_dir and suppressed:
        lines += [
            "## No fixed count for this comparison",
            "",
            f"**{suppressed}**",
            "",
            "The findings below disappeared from the fingerprint match. That is all it "
            "means. Under a changed convention every finding disappears, whether it was "
            "fixed, renamed or left exactly where it was — the 2026-08-20 run reported 25 "
            "fixed on a clean tree, one of them the previous run's P0, and every one was "
            "still live. Do not report any of them as remediated without opening the code.",
            "",
        ]
        if unmatched_rows:
            lines += [f"### Unmatched findings from `{prev_dir.name}` — reconcile by hand",
                      "",
                      "Each one is either still present under a new fingerprint, or fixed. "
                      "Reading the code is the only thing that distinguishes the two.",
                      ""]
            lines += [f"- **{r['id']}** ({r['band']}) {r['title']} — `{r['fingerprint']}`"
                      for r in unmatched_rows] + [""]
    elif prev_dir and unmatched_rows:
        headline = ("## Fixed — WARNING: no source commit supports this count"
                    if corr.get("status") == "no-source-commits" else
                    "## Fixed — the supporting-commit check could not be performed"
                    if corr.get("status") == "unavailable" else
                    "## Fixed — confirm before reporting as remediated")
        lines += [headline, "", note, ""]
        lines += [f"- **{r['id']}** ({r['band']}) {r['title']} — `{r['fingerprint']}`"
                  for r in unmatched_rows] + [""]
    if not_reassessed_rows:
        lines += [
            f"## Not reassessed — {len(not_reassessed_rows)} finding(s) this run did not check",
            "",
            "Absent from this run's findings because this run never opened the file(s) they "
            "cite. Each keeps the band and the first_seen the previous run gave it, because "
            "nothing here bears on either. **None of these is fixed, and none was assessed** "
            "— do not close, downgrade or omit one on the strength of this run.",
            "",
        ]
        lines += [f"- **{r['id']}** ({r['band']}) {r['title']} — first seen {r['first_seen']} "
                  f"— `{r['fingerprint']}` — {r['reason']}" for r in not_reassessed_rows] + [""]
    if regressed:
        lines += ["## Regressed", "",
                  "Previously fixed, now present again. Usually a reverted fix or a "
                  "reintroduced pattern.", ""]
        lines += [f"- **{f['id']}** ({f['band']}) {f['title']}" for f in regressed] + [""]
    stale = [f for f in persisting if f["band"] in ("P0", "P1")]
    if stale:
        lines += ["## High-priority findings persisting", ""]
        lines += [f"- **{f['id']}** ({f['band']}) {f['title']} — first seen {f['first_seen']}"
                  for f in stale] + [""]
    if likely_renames:
        lines += ["## Likely renames — require confirmation", "",
                  "Same category and weakness, different location. Confirm in code before "
                  "reporting these as a fix.", ""]
        lines += [f"- `{r['fixed_fingerprint']}` → `{r['new_fingerprint']}` "
                  f"({r['fixed_id']} → {r['new_id']})" for r in likely_renames] + [""]
    if waiver_problems:
        lines += ["## Waiver problems", ""] + [f"- {p}" for p in waiver_problems] + [""]
    write_out(run_dir / "delta.md", "\n".join(lines))

    print(json.dumps({k: delta[k] for k in
                      ("previous_run", "counts", "active_bands")}, indent=2))
    if scope["partial"]:
        print(f"\nPARTIAL AUDIT: {scope['detail']}\n"
              f"{len(not_reassessed_rows)} previous finding(s) were NOT REASSESSED -- not "
              "fixed, not checked. The fixed count above means 'fixed within the audited "
              "scope' and is not comparable with a full run's. Two incremental runs in a row "
              "do not compound into full coverage; run a full audit periodically. See "
              "delta.md.")
    if suppressed:
        print(f"\nNO FIXED COUNT: {suppressed}\n"
              f"{len(unmatched_rows)} previous finding(s) are listed as unmatched in "
              "delta.md and must be reconciled by hand.")
    elif corr.get("status") == "no-source-commits":
        print(f"\nWARNING: {len(unmatched_rows)} finding(s) counted as fixed. "
              f"{corr['detail']} Findings do not fix themselves -- treat this count as "
              "fingerprint churn until each is confirmed in the code. See delta.md.")
    elif corr.get("status") == "unavailable":
        print(f"\n{corr['detail']}")
    if prior_art_file:
        print(f"\nprior-art.md holds {prev_dir.name}'s full record for "
              f"{len(carried)} re-derived and {len(unmatched)} unaccounted-for finding(s)"
              + (f", and {len(not_reassessed)} this run never reassessed"
                 if not_reassessed else "")
              + " -- read it BEFORE finalising this run's remediations. A finding that "
                "persists inherits the previous remediation unless this run says what is "
                "wrong with it.")
    if likely_renames:
        print(f"\n{len(likely_renames)} likely rename-pair(s) need confirmation "
              "-- see delta.md")
    if waiver_problems:
        print(f"{len(waiver_problems)} waiver problem(s) -- see delta.md")
    return 0


def _guarded_main() -> int:
    """Exit 130 on Ctrl-C and 70 on anything unexpected, never a bare traceback that an
    orchestrator might read as a result. SystemExit (argparse, explicit exits) passes."""
    try:
        return main()
    except WriteFailed as exc:
        print(f"{SCRIPT}: {exc}. The delta outputs are incomplete; fix the cause and "
              "re-run.", file=sys.stderr)
        return 3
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
