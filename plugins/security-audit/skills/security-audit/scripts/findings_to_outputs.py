#!/usr/bin/env python3
"""Validate findings.json and emit findings.csv, evidence.csv and findings.sarif.

findings.json is canonical. The derived files must never be hand-written -- if
validation fails, fix findings.json and re-run.

Validation is deliberately hostile, and every rule here was written after a defect
reached a reader. The first real run shipped eight evidence entries naming symbols
that do not appear in the file cited, a 177-line "span" covering six unrelated
functions, a citation 370 lines from the code it described, and two findings
published to GitHub code scanning at severity 0.0. None of that is visible by
reading findings.json; all of it is mechanically checkable. Where the repository is
reachable the evidence is read back off disk, so an invented symbol fails here
rather than in review -- which matters because the fingerprint is built from the
symbol, and a fingerprint that cannot be reproduced breaks delta matching and
GitHub alert continuity on every subsequent run.

The PREVIOUS run's findings.json is read too, where one is reachable, and a finding
that continues one of its findings may not replace that finding's remediation without
saying why. The 2026-08-20 run re-derived the previous run's P0 and proposed a weaker
instrument that silently does nothing, while the remediation that works sat in the
tracker throughout. `sound_controls` and `withdrawn` record what a run CONCLUDED;
nothing carried forward what a run KNEW, so nothing in the process noticed the
substitution. A missing or unreadable previous run degrades silently: the check adds
rigour where a previous run exists and blocks nothing where one does not.

Usage:
    python3 findings_to_outputs.py <run_dir>
    python3 findings_to_outputs.py <run_dir> --no-repo-check

Exit codes:
    0    outputs written; anything printed was a warning
    1    schema or evidence errors, including a findings.json that is not valid JSON or
         not a JSON object -- no derived file was written
    2    bad arguments -- run_dir or findings.json missing, or findings.json unreadable
    3    the derived files could not be written (permissions, disk full); the message
         names the file and which of the three, if any, were written before it
    70   internal error -- a defect in this script, not a finding about the repository
    130  interrupted
"""
from __future__ import annotations

import argparse
import csv
import json
import re
import sys
import traceback
from pathlib import Path

SCRIPT = "findings_to_outputs.py"

CATEGORIES = {
    "A01:2025 Broken Access Control",
    "A02:2025 Security Misconfiguration",
    "A03:2025 Software Supply Chain Failures",
    "A04:2025 Cryptographic Failures",
    "A05:2025 Injection",
    "A06:2025 Insecure Design",
    "A07:2025 Authentication Failures",
    "A08:2025 Software or Data Integrity Failures",
    "A09:2025 Security Logging and Alerting Failures",
    "A10:2025 Mishandling of Exceptional Conditions",
}
BANDS = {"P0", "P1", "P2", "P3"}
EFFORT = {"S", "M", "L", "XL"}
# Structural work is never S. If the change is under a day it is a finding's
# remediation, not an architectural theme.
STRUCTURAL_EFFORT = {"M", "L", "XL"}
CONF = {"High", "Medium", "Low"}
REACH = {"unauthenticated", "authenticated", "privileged", "unreachable"}
EXPOSURE = {"internet", "internal", "local"}
SCORING_BASIS = {"cvss", "control-gap", "disclosure-accuracy"}
FP = re.compile(r"^[a-z0-9\-]+\|[^|]+\|[^|]+\|[a-z0-9\-]+$")
# The path segment must not carry a line number. FP alone does not catch this --
# its [^|]+ happily accepts src/handlers.py:11 -- and the message has always
# claimed otherwise. A fingerprint containing a line number churns on every
# unrelated edit above it, which produces the wave of spurious Fixed/New pairs
# the rule exists to prevent and makes the SARIF ruleId unstable, so GitHub
# closes and reopens the alert each run. Only the path segment is checked: the
# symbol segment legitimately carries digits and capitals (getUser2), and the
# slug segment is already constrained by FP.
FP_PATH_LINE_NUMBER = re.compile(r":\d+(-\d+)?$")
FID = re.compile(r"^F-\d{3,}$")
HID = re.compile(r"^H-\d{3,}$")
SLUG = re.compile(r"^[a-z0-9]+(-[a-z0-9]+)*$")

SARIF_LEVEL = {"P0": "error", "P1": "error", "P2": "warning", "P3": "note"}
# Used as security-severity when the finding is not CVSS-scored. CVSS models
# neither a missing detective control nor an inaccurate disclosure, so those
# findings carry no base score -- and publishing them at 0.0 files a P1 into the
# lowest bucket GitHub has, below every informational alert.
BAND_SEVERITY = {"P0": 9.0, "P1": 7.0, "P2": 4.5, "P3": 2.0}

MAX_EVIDENCE_SPAN = 25
# How far above the cited lines the symbol's declaration may sit before the
# citation stops being plausibly inside it. Evidence legitimately points at a
# line in a function body, and the function's name appears only at the
# declaration above -- so absence from the span itself proves nothing. Absence
# from the whole region above it does: the cited lines are then inside some
# other construct, which is how a citation lands 370 lines from the code it
# describes.
SYMBOL_LOOKBACK = 200
CODE_SUFFIXES = {".ts", ".tsx", ".js", ".mjs", ".py", ".go", ".rb", ".java"}
# Absence claims are the class of finding most often withdrawn, because the
# quantifier is never written down: "no writer validates" means "none of the
# writers I happened to open".
NEGATIVE_CLAIM = re.compile(
    r"\b(no|none|nothing|never|only \d+ of \d+|not \w+ anywhere|absent)\b", re.I)
# Cost belongs in fix_effort and in the action plan's ordering, not in the band.
# A band that has absorbed effort cannot be compared with one that has not.
COST_WORDS = re.compile(r"\b(effort|leverage|cheap|trivial)\b", re.I)
P2_SHARE_LIMIT = 0.40

DATE_DIR = re.compile(r"^\d{4}-\d{2}-\d{2}(-\d+)?$")
PREV_QUOTE_LIMIT = 400

# -- "materially different", for a remediation ---------------------------------------
# Exact string equality is unusable: a renamed file or a moved comma inside the text
# would demand a written justification, the rule would be read as noise and routed
# around inside one run. So the comparison is over CONTENT WORDS -- lowercased, crudely
# stemmed, function words dropped -- scored with the Dice coefficient,
# 2|A n B| / (|A| + |B|), over the two token sets.
#
# Dice rather than |A n B| / min(|A|,|B|): it is symmetric, and it falls when either
# side drops the other's words. The overlap coefficient scores a short subset as
# identical, which is precisely the shape of a fix quietly narrowed to less than the
# previous one.
#
# Negations are NOT stopwords. "do not grant" and "grant" are opposite instructions and
# must not normalise to the same token set.
#
# 0.60 is the threshold, placed from measurement rather than taste. Against the
# 2026-08-19 remediation that this rule exists to protect -- "revoke the blanket column
# grant on public.articles, then re-grant only the columns the public site renders" --
# rewording, shortening and elaborating the SAME instrument score 0.74 to 1.00, because
# a reword keeps the nouns that name the instrument and its objects and changes the
# words around them. Swapping the instrument scores 0.00 to 0.19: an RLS policy, an
# application-side select list and a table split each retain only the object names.
# The two populations are far apart and 0.60 sits in the gap.
#
# One case sits between them, and is treated as a change deliberately: a rewrite that
# replaces every noun and verb with a synonym ("withdraw the table-wide grant ... issue
# a narrow grant") scores 0.33. A reader cannot distinguish that from a substitution by
# reading it either, and the answer is one sentence in remediation_change_reason -- or
# keeping the previous wording, which is the better answer when the fix is the same.
# The asymmetry is deliberate throughout: an unnecessary justification costs a sentence,
# and a missed substitution cost the 2026-08-20 run its P0.
REMEDIATION_SIMILARITY = 0.60
REMEDIATION_STOPWORDS = frozenset("""
a an the this that these those it its they them their there here
is are was were be been being am do does did done have has had
and or but if when while where which who whom whose because since as
at by for from in into of on onto to with within upon over under
we you your our my i he she his her
will would can could may might must shall should
also just only any some each every both all other another same
""".split())


def render_ids(ids: list[str], limit: int = 8) -> str:
    shown = ", ".join(ids[:limit])
    return shown if len(ids) <= limit else f"{shown} and {len(ids) - limit} more"


def walk_strings(node, prefix: str = ""):
    """Yield (field_path, text) for every string anywhere inside a finding."""
    if isinstance(node, str):
        yield prefix, node
    elif isinstance(node, dict):
        for k, v in node.items():
            yield from walk_strings(v, f"{prefix}.{k}" if prefix else str(k))
    elif isinstance(node, list):
        for i, v in enumerate(node):
            yield from walk_strings(v, f"{prefix}[{i}]")


class RepoFiles:
    """Text and line counts for files under the repository root, read once each.

    A run cites the same file from a dozen evidence entries; re-reading it per
    entry turns validation into the slowest step of the review.
    """

    def __init__(self, root: Path | None) -> None:
        self.root = root
        self._cache: dict[str, tuple[str | None, int]] = {}

    @property
    def enabled(self) -> bool:
        return self.root is not None

    def get(self, rel: str) -> tuple[str | None, int]:
        """Return (text, line_count). text is None when the path is not a readable file."""
        if rel in self._cache:
            return self._cache[rel]
        result: tuple[str | None, int] = (None, 0)
        if self.root is not None:
            full = self.root / rel
            if full.is_file():
                try:
                    text = full.read_text(encoding="utf-8", errors="replace")
                    result = (text, len(text.splitlines()) or 1)
                except OSError:
                    result = (None, 0)
        self._cache[rel] = result
        return result


def run_sort_key(name: str) -> tuple:
    """Order run directories. Same rule as compare_runs.py -- 2026-08-20-2 follows
    2026-08-20 -- because both scripts have to pick the same previous run."""
    parts = name.split("-")
    return ("-".join(parts[:3]), int(parts[3]) if len(parts) > 3 else 1)


def find_previous_run(run_dir: Path) -> Path | None:
    """The most recent earlier sibling run that has a findings.json, or None.

    Derived exactly as compare_runs.py derives it. Two answers to "which run came
    before this one" would put the delta and this validator on different previous runs,
    and the disagreement would surface as a contradiction the reader has to resolve.
    """
    base = run_dir.parent
    try:
        sibs = sorted((d.name for d in base.iterdir()
                       if d.is_dir() and DATE_DIR.match(d.name) and d.name != run_dir.name),
                      key=run_sort_key)
    except OSError:
        return None
    for name in reversed(sibs):
        if run_sort_key(name) < run_sort_key(run_dir.name) \
                and (base / name / "findings.json").exists():
            return base / name
    return None


def stem_token(t: str) -> str:
    """Crude, symmetric stemming. Both sides pass through it, so a collision costs a
    little sensitivity and never a false accusation of change."""
    if len(t) > 4 and t.endswith("ies"):
        return t[:-3] + "y"
    for suffix in ("ing", "ed"):
        if t.endswith(suffix) and len(t) - len(suffix) >= 4:
            return t[: -len(suffix)]
    if t.endswith("es") and len(t) - 2 >= 4:
        return t[:-2]
    if t.endswith("s") and len(t) - 1 >= 3:
        return t[:-1]
    return t


def content_tokens(text: str) -> set[str]:
    return {stem_token(w) for w in re.findall(r"[a-z0-9_]+", text.lower())
            if len(w) > 1 and w not in REMEDIATION_STOPWORDS}


def remediation_similarity(a: str, b: str) -> float:
    """Dice coefficient over content words. 1.0 identical, 0.0 nothing in common."""
    ta, tb = content_tokens(a), content_tokens(b)
    if not ta and not tb:
        return 1.0
    if not ta or not tb:
        return 0.0
    return 2 * len(ta & tb) / (len(ta) + len(tb))


def secondary_key(f: dict) -> str:
    """`category|path` -- the weaker join, for a finding whose symbol or weakness slug
    was written differently this time. Taken from the fingerprint's first two fields
    where they are present, and from the category label and the primary evidence path
    where they are not."""
    bits = str(f.get("fingerprint") or "").split("|")
    code = bits[0].strip().lower() if len(bits) > 1 else ""
    path = bits[1].strip() if len(bits) > 1 else ""
    if not code:
        code = str(f.get("category") or "").split(":")[0].strip().lower()
    if not path:
        first = (f.get("evidence") or [{}])[0]
        path = str(first.get("path") or "").strip() if isinstance(first, dict) else ""
    path = path.replace("\\", "/")
    while path.startswith("./"):
        path = path[2:]
    return f"{code}|{path}" if code and path else ""


def quote(text: str, limit: int = PREV_QUOTE_LIMIT) -> str:
    text = " ".join(text.split())
    return text if len(text) <= limit else text[: limit - 1] + "…"


class PriorRun:
    """The previous run's findings, joined to this run's.

    `sound_controls` and `withdrawn` record what a run concluded. Nothing recorded what
    a run KNEW, so a later run could re-derive the same finding and replace its
    remediation with a weaker one, and no step in the process compared the two. That is
    what happened on 2026-08-20 to the previous run's P0.

    Three joins, strongest first, each finding claimed once:

      supersedes    the author's own declaration of lineage
      fingerprint   the same finding by the delta's own definition
      category|path the same category in the same file -- weaker, so it warns and
                    never errors, and is used only where the key is unique on BOTH
                    sides. Two findings in one file under one category are ordinary,
                    and pairing them arbitrarily would attribute a remediation to a
                    finding that never had it.
    """

    def __init__(self, run_dir: Path, findings: list[dict]) -> None:
        self.name: str | None = None
        self.by_id: dict[str, dict] = {}
        self._matched: dict[str, tuple[dict, str]] = {}

        prev_dir = find_previous_run(run_dir)
        if prev_dir is None:
            return
        try:
            data = json.loads((prev_dir / "findings.json").read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError, ValueError):
            # Degrades silently and on purpose: the previous run is a source of extra
            # rigour, and an unreadable one must not block this run's outputs.
            return
        previous = [p for p in (data.get("findings") or []) if isinstance(p, dict)]
        if not previous:
            return

        self.name = prev_dir.name
        self.by_id = {str(p.get("id")): p for p in previous if p.get("id")}
        current = [f for f in findings if isinstance(f, dict)]

        by_fp: dict[str, dict] = {}
        for p in previous:
            fp = str(p.get("fingerprint") or "").strip()
            if fp:
                by_fp.setdefault(fp, p)

        prev_keys: dict[str, list[dict]] = {}
        for p in previous:
            key = secondary_key(p)
            if key:
                prev_keys.setdefault(key, []).append(p)
        cur_keys: dict[str, int] = {}
        for f in current:
            key = secondary_key(f)
            if key:
                cur_keys[key] = cur_keys.get(key, 0) + 1

        claimed: set[int] = set()
        for f in current:
            fid = str(f.get("id") or "")
            if not fid:
                continue
            declared = str(f.get("supersedes") or "").strip()
            match, how = (self.by_id.get(declared), "supersedes") if declared else (None, "")
            if match is None:
                match, how = by_fp.get(str(f.get("fingerprint") or "").strip()), "fingerprint"
            if match is not None:
                self._matched[fid] = (match, how)
                claimed.add(id(match))
        for f in current:
            fid = str(f.get("id") or "")
            if not fid or fid in self._matched:
                continue
            key = secondary_key(f)
            if not key or cur_keys.get(key, 0) != 1:
                continue
            bucket = prev_keys.get(key) or []
            if len(bucket) == 1 and id(bucket[0]) not in claimed:
                self._matched[fid] = (bucket[0], "category-path")
                claimed.add(id(bucket[0]))

    @property
    def enabled(self) -> bool:
        return self.name is not None

    def match(self, fid: str) -> tuple[dict, str] | None:
        return self._matched.get(fid)


def check_prior_art(f: dict, prior: PriorRun, bad, warn) -> bool:
    """`supersedes`, and the rule that a remediation already reached is not replaced
    silently. See REMEDIATION_SIMILARITY above for what "materially" means here.

    Returns True when this finding continues a previous one without declaring it. That
    is reported once for the whole run rather than once per finding: on a second run it
    is true of every persisting finding, and thirty copies of one notice bury the
    warnings that fired once.
    """
    declared = f.get("supersedes")
    if declared is not None:
        if not isinstance(declared, str) or not FID.match(declared.strip()):
            bad("supersedes must be the previous run's finding id as F-NNN, or null. It "
                "records which finding this one continues, so the lineage is in the data "
                "instead of being re-derived from a fingerprint on every future run.")
        elif prior.enabled and declared.strip() not in prior.by_id:
            bad(f"supersedes '{declared.strip()}' names no finding in the previous run "
                f"({prior.name}). A lineage that points at nothing is worse than none: it "
                "reads as a checked continuation and is not one.")

    if not prior.enabled:
        return False
    matched = prior.match(str(f.get("id") or ""))
    if matched is None:
        return False
    previous, how = matched
    pid = previous.get("id")
    undeclared = how == "fingerprint" and not str(f.get("supersedes") or "").strip()

    reason = f.get("remediation_change_reason")
    if reason is not None and not isinstance(reason, str):
        bad("remediation_change_reason must be a string, or absent")
        reason = None

    prev_rem = str(previous.get("remediation") or "").strip()
    cur_rem = str(f.get("remediation") or "").strip()
    if not prev_rem or not cur_rem:
        return undeclared
    score = remediation_similarity(prev_rem, cur_rem)
    if score >= REMEDIATION_SIMILARITY or str(reason or "").strip():
        return undeclared

    joined = {"supersedes": "declared by supersedes", "fingerprint": "same fingerprint",
              "category-path": "same category and file, different symbol or weakness slug"}
    head = (f"remediation differs materially from the one the previous run ({prior.name}) "
            f"reached for {pid} ({joined.get(how, how)}; content-word overlap "
            f"{score:.2f}, below {REMEDIATION_SIMILARITY:.2f}). That run said: "
            f"\"{quote(prev_rem)}\" ")
    if how == "category-path":
        warn(head + "This join is category and file only, so the two may not be the same "
             "finding -- check. If they are, carry that remediation forward, or set "
             "remediation_change_reason and set supersedes to the id it continues.")
    else:
        bad(head + "Carry it forward, or add remediation_change_reason saying why it was "
            "not. A previous run is prior art produced by this process at this rigour, not "
            "a draft to be improved on by default: on 2026-08-20 a re-derived P0 kept the "
            "finding and swapped a remediation that works for one that silently does "
            "nothing, with the working one in the tracker throughout, and nothing in the "
            "process noticed.")
    return undeclared


def apply_back_compat(findings: list[dict]) -> list[str]:
    """Map pre-2.0 fields onto the current schema so an older run still validates.

    Mapping is not silent: a single `confidence` value cannot answer both questions
    the split asks, and treating it as if it did is how a wrong finding kept a High
    rating all the way to publication.
    """
    notes: list[str] = []
    mapped: list[str] = []
    assumed: list[str] = []
    for f in findings:
        if not isinstance(f, dict):
            continue
        fid = str(f.get("id", "?"))
        if f.get("confidence") and not f.get("evidence_confidence") \
                and not f.get("claim_confidence"):
            f["evidence_confidence"] = f["confidence"]
            f["claim_confidence"] = f["confidence"]
            reason = f.get("confidence_reason")
            if reason:
                f.setdefault("evidence_confidence_reason", reason)
                f.setdefault("claim_confidence_reason", reason)
            mapped.append(fid)
        if "scoring_basis" not in f:
            f["scoring_basis"] = "cvss"
            assumed.append(fid)
    if mapped:
        notes.append(
            f"findings.json: WARNING: DEPRECATED 'confidence' on {len(mapped)} finding(s) "
            f"({render_ids(mapped)}) copied into both evidence_confidence and "
            "claim_confidence. The copy is almost certainly wrong on the claim side: the "
            "old confidence_reason field was in practice always a statement about whether "
            "the code had been read correctly, never about whether the finding is true. "
            "Rewrite claim_confidence_reason to argue the claim, then delete 'confidence'.")
    if assumed:
        notes.append(
            f"findings.json: WARNING: DEPRECATED missing 'scoring_basis' on "
            f"{len(assumed)} finding(s) ({render_ids(assumed)}); assuming \"cvss\". Set it "
            "explicitly. A control gap or an inaccurate disclosure is not a CVSS-scorable "
            "vulnerability, and forcing one through CVSS produces a 0.0 that ships to code "
            "scanning as the lowest severity the tool can express.")
    return notes


def check_evidence(e: dict, label: str, repo: RepoFiles, bad, warn) -> None:
    """Validate one evidence entry. Used for findings and for rebuttal evidence.

    The span limit and the "module" warning are computed from findings.json alone
    and always run. Only existence, line bounds and symbol presence need the tree.
    """
    if not isinstance(e, dict):
        bad(f"{label} must be an object")
        return

    path = str(e.get("path") or "").strip()
    if not path:
        bad(f"{label}.path missing")
    start = e.get("start_line")
    end = e.get("end_line")
    if not isinstance(start, int) or isinstance(start, bool):
        bad(f"{label}.start_line must be an integer")
        start = None
    if end is not None and (not isinstance(end, int) or isinstance(end, bool)):
        bad(f"{label}.end_line must be an integer or null")
        end = None

    oversized = False
    if isinstance(start, int) and isinstance(end, int):
        if end < start:
            bad(f"{label}.end_line {end} is before start_line {start}")
        else:
            span = end - start + 1
            if span > MAX_EVIDENCE_SPAN:
                oversized = True
                bad(f"{label} spans {span} lines ({start}-{end}). Evidence cites the lines "
                    f"that prove the claim, at most {MAX_EVIDENCE_SPAN}. A span this wide "
                    "is a chapter reference: it hides how many unrelated functions sit "
                    "inside it and makes the reader locate the defect themselves. Cite the "
                    "specific lines, and add a separate evidence entry per location.")

    symbol = str(e.get("symbol") or "").strip()
    if not symbol:
        bad(f"{label}.symbol missing. Give the enclosing function, method or class; where the "
            "lines are at module scope in a code file, name the module-level binding they "
            "belong to (CSP_DIRECTIVES, config). Reserve \"module\" for files that name "
            "nothing -- a grant, a policy, a config key.")
    # Deliberately NOT narrowed by an indentation heuristic. "First non-blank cited
    # line at column zero implies module scope" is plausible and wrong in exactly
    # the direction that costs something: a grep hit lands on an import, on an
    # `export function handler(` declaration or on a closing brace, all of which sit
    # at column zero, so the heuristic would exempt the citations this warning exists
    # to catch while still nagging a module-scope object nested inside a namespace.
    # A false negative here is silent; a warning the author reads and dismisses is
    # not. The distinction therefore lives in the message, not in the code.
    if symbol == "module" and path and Path(path).suffix.lower() in CODE_SUFFIXES:
        warn(f"{label} uses symbol \"module\" on a code file ({path}). Name something: if the "
             "cited lines are inside a function, method or class, that is the symbol; if they "
             "are genuinely at module scope -- a CSP array, an exported config object, a "
             "constant -- name the module-level binding instead (CSP_DIRECTIVES, config). A "
             "named binding is checked against the file exactly as a function name is, and "
             "gives the fingerprint something that survives line-number churn, which "
             "\"module\" does not. \"module\" remains correct where the file names nothing at "
             "all: SQL, Dockerfiles, ignore files, plain config.")

    if not repo.enabled or not path:
        return

    parts = Path(path).parts
    if path.startswith("/") or path.startswith("\\") or ".." in parts or ":" in path[:3]:
        bad(f"{label}.path '{path}' must be relative to the repository root, with no "
            "'..' segments. Paths outside the tree cannot be re-resolved on the next run.")
        return

    text, nlines = repo.get(path)
    if text is None:
        bad(f"{label}.path '{path}' does not exist under the repository root. The "
            "fingerprint is built from this path, so a path that is not in the tree "
            "produces a finding that can never be matched against a later run.")
        return

    in_range = True
    for name, value in (("start_line", start), ("end_line", end)):
        if isinstance(value, int) and not 1 <= value <= nlines:
            bad(f"{label}.{name} {value} is outside {path}, which has {nlines} line(s).")
            in_range = False

    if symbol and symbol != "module":
        if symbol not in text:
            bad(f"{label}.symbol '{symbol}' does not occur anywhere in {path}. The "
                "fingerprint is category|path|symbol|slug and the SARIF ruleId is the "
                "fingerprint, so an invented symbol makes both non-reproducible: delta "
                "matching reports the finding as fixed-and-new every run, and GitHub "
                "closes and reopens the alert. Copy the identifier out of the file.")
        elif isinstance(start, int) and in_range and not oversized:
            # Skipped where the lines are out of range or the span is already a
            # chapter reference: both have their own error, and re-reporting the
            # same defect a second way buries the entries that fired once.
            lines = text.splitlines()
            hi = end if isinstance(end, int) else start
            hi = min(max(start, hi), len(lines))
            occurrences = [i + 1 for i, ln in enumerate(lines) if symbol in ln]
            if not any(start - SYMBOL_LOOKBACK <= n <= hi for n in occurrences):
                at = ", ".join(str(n) for n in occurrences[:5])
                warn(f"{label}.symbol '{symbol}' occurs in {path} only at line(s) {at}, "
                     f"none of them inside the cited lines {start}-{hi} or in the "
                     f"{SYMBOL_LOOKBACK} lines above them. A declaration precedes the body "
                     f"it encloses, so lines {start}-{hi} are probably inside some other "
                     "construct and the citation points at unrelated code.")


def validate(data: dict, repo: RepoFiles, prior: PriorRun) -> list[str]:
    errs: list[str] = []
    findings = data.get("findings")
    if not isinstance(findings, list):
        return ["findings.json: 'findings' must be a list"]

    hypotheses = data.get("unverified_hypotheses")
    hyp_ids: set[str] = set()
    if hypotheses is None:
        errs.append(
            "findings.json: 'unverified_hypotheses' is required (an empty list is a valid "
            "answer). Findings depend on these by id, so the list has to exist before a "
            "dependency can be declared.")
        hypotheses = []
    elif not isinstance(hypotheses, list):
        errs.append("findings.json: 'unverified_hypotheses' must be a list")
        hypotheses = []
    else:
        for i, h in enumerate(hypotheses):
            label = f"unverified_hypotheses[{i}]"
            if not isinstance(h, dict):
                errs.append(f"{label} must be an object")
                continue
            hid = str(h.get("id", ""))
            if not HID.match(hid):
                errs.append(f"{label}.id must match H-NNN. Without an id a finding cannot "
                            "declare that it depends on this assumption, and an assumption "
                            "that would gut a finding sits in a list nobody joins to it.")
            elif hid in hyp_ids:
                errs.append(f"{label}: duplicate id '{hid}'")
            else:
                hyp_ids.add(hid)
            for key in ("hypothesis", "why_unverifiable", "how_to_resolve"):
                if not str(h.get(key, "")).strip():
                    errs.append(f"{label}.{key} is required")

    withdrawn = data.get("withdrawn")
    withdrawn_ids: set[str] = set()
    if withdrawn is None:
        errs.append(
            "findings.json: 'withdrawn' is required (an empty list is a valid answer). A "
            "retraction that lives only in the coverage narrative leaves findings.json "
            "still asserting the withdrawn claim, and findings.json is what the CSV, the "
            "SARIF and every downstream consumer read.")
        withdrawn = []
    elif not isinstance(withdrawn, list):
        errs.append("findings.json: 'withdrawn' must be a list")
        withdrawn = []
    else:
        for i, w in enumerate(withdrawn):
            label = f"withdrawn[{i}]"
            if not isinstance(w, dict):
                errs.append(f"{label} must be an object")
                continue
            wid = str(w.get("id", ""))
            if not FID.match(wid):
                errs.append(f"{label}.id must match F-NNN -- the id the finding carried "
                            "when it was published or circulated")
            else:
                withdrawn_ids.add(wid)
            for key in ("claim", "rebuttal", "raised_by"):
                if not str(w.get(key, "")).strip():
                    errs.append(
                        f"{label}.{key} is required. Record the claim as it was stated, "
                        "what refutes it, and who raised the objection -- a withdrawal "
                        "with no attribution cannot be audited or reversed.")
            orig = w.get("original_evidence")
            if not isinstance(orig, list) or not orig:
                errs.append(f"{label}.original_evidence must list what the withdrawn "
                            "finding cited")
            else:
                # Checked loosely on purpose: a finding is often withdrawn precisely
                # because its evidence was wrong, and a withdrawal must stay recordable.
                for j, e in enumerate(orig):
                    if not isinstance(e, dict) or not str(e.get("path") or "").strip():
                        errs.append(f"{label}.original_evidence[{j}].path missing")
            reb = w.get("rebuttal_evidence")
            if not isinstance(reb, list) or not reb:
                errs.append(f"{label}.rebuttal_evidence must cite the code that refutes "
                            "the claim, at path:line. Prose alone reproduces the original "
                            "error in the opposite direction.")
            else:
                for j, e in enumerate(reb):
                    check_evidence(
                        e, f"{label}.rebuttal_evidence[{j}]", repo,
                        lambda m: errs.append(m),
                        lambda m: errs.append(f"WARNING: {m}"))

    seen_ids: set[str] = set()
    seen_fp: set[str] = set()
    root_causes: dict[str, list[str]] = {}
    referenced_hyps: set[str] = set()
    undeclared_lineage: list[str] = []
    withdrawn_ref = (re.compile(r"\b(" + "|".join(re.escape(w) for w in sorted(withdrawn_ids))
                                + r")\b") if withdrawn_ids else None)

    for i, f in enumerate(findings):
        p = f.get("id", f"index {i}") if isinstance(f, dict) else f"index {i}"

        def bad(msg: str) -> None:
            errs.append(f"[{p}] {msg}")

        def warn(msg: str) -> None:
            errs.append(f"[{p}] WARNING: {msg}")

        if not isinstance(f, dict):
            errs.append(f"[index {i}] finding must be an object")
            continue

        fid = f.get("id", "")
        if not FID.match(str(fid)):
            bad("id must match F-NNN")
        elif fid in seen_ids:
            bad("duplicate id")
        else:
            seen_ids.add(fid)
        if fid in withdrawn_ids:
            bad(f"id '{fid}' also appears in 'withdrawn'. A finding is either live or "
                "retracted; reuse the next free id for the replacement finding.")

        fp = str(f.get("fingerprint", ""))
        if not FP.match(fp):
            bad("fingerprint must be '<category-code>|<path>|<symbol>|<weakness-slug>', "
                "lowercase, no line numbers")
        elif FP_PATH_LINE_NUMBER.search(fp.split("|")[1]):
            bad(f"fingerprint path segment '{fp.split('|')[1]}' ends in a line number. "
                "Cite the path only: the fingerprint has to survive edits above the "
                "finding, and one carrying a line number reports the same weakness as "
                "fixed-and-new on the next run and makes GitHub close and reopen its "
                "alert. Line numbers belong in evidence[], which is checked against the "
                "file and is allowed to move.")
        elif fp in seen_fp:
            bad(f"duplicate fingerprint '{fp}' -- merge these into one finding "
                "with multiple evidence entries")
        else:
            seen_fp.add(fp)

        if f.get("category") not in CATEGORIES:
            bad(f"category {f.get('category')!r} is not an exact OWASP Top 10:2025 label")
        band = f.get("band")
        if band not in BANDS:
            bad("band must be P0/P1/P2/P3")
        if f.get("fix_effort") not in EFFORT:
            bad("fix_effort must be S/M/L/XL")
        if not str(f.get("remediation", "")).strip():
            bad("remediation is required")
        if check_prior_art(f, prior, bad, warn):
            undeclared_lineage.append(str(fid))

        # -- confidence, split in two ------------------------------------------
        ev_conf = f.get("evidence_confidence")
        claim_conf = f.get("claim_confidence")
        if ev_conf not in CONF:
            bad("evidence_confidence must be High/Medium/Low -- how sure you are you read "
                "the code correctly")
        if claim_conf not in CONF:
            bad("claim_confidence must be High/Medium/Low -- how sure you are the finding "
                "is true as stated. These are different questions: a correctly read file "
                "supports a false conclusion whenever the conclusion generalises beyond "
                "what was read.")
        if not str(f.get("evidence_confidence_reason", "")).strip():
            bad("evidence_confidence_reason is required")
        if not str(f.get("claim_confidence_reason", "")).strip():
            bad("claim_confidence_reason is required, and must argue the claim rather than "
                "the reading. 'Handler read and traced' is an evidence reason; the claim "
                "reason says why no other code path, config or deployment state makes the "
                "finding false.")

        deps = f.get("depends_on_hypotheses", [])
        if not isinstance(deps, list):
            bad("depends_on_hypotheses must be a list of H-NNN ids (empty if none)")
            deps = []
        for d in deps:
            if str(d) not in hyp_ids:
                bad(f"depends_on_hypotheses references '{d}', which is not an id in "
                    "unverified_hypotheses")
            else:
                referenced_hyps.add(str(d))
        if deps and claim_conf not in {"Medium", "Low"}:
            if f.get("exploit_path_constructible") is True:
                bad(f"exploit_path_constructible is true and the finding depends on "
                    f"{render_ids([str(d) for d in deps])}, but claim_confidence is "
                    f"{claim_conf!r}. Asserting a constructible exploit while an "
                    "unresolved assumption could remove it is the shape of the two "
                    "findings withdrawn from the first run. Set claim_confidence to "
                    "Medium or Low, or resolve the hypothesis.")
            else:
                bad(f"claim_confidence {claim_conf!r} is not available while the finding "
                    f"depends on {render_ids([str(d) for d in deps])}. High means nothing "
                    "outstanding could falsify the claim; a declared dependency is exactly "
                    "such a thing.")
        # -- scoring basis ------------------------------------------------------
        basis = f.get("scoring_basis")
        cvss = f.get("cvss_v4")
        if basis not in SCORING_BASIS:
            bad(f"scoring_basis must be one of {sorted(SCORING_BASIS)}")
        elif basis == "cvss":
            score = cvss_score(f)
            if score is None:
                bad("scoring_basis is \"cvss\" but cvss_v4.base_score is absent. Either "
                    "score it, or set scoring_basis to control-gap or disclosure-accuracy "
                    "and write severity_rationale.")
            elif score <= 0.0:
                bad("scoring_basis is \"cvss\" with base_score 0.0. CVSS returning zero "
                    "means the model does not describe this finding, not that the finding "
                    "is harmless -- and a 0.0 reaches GitHub code scanning in the lowest "
                    "severity bucket there is. Use control-gap or disclosure-accuracy.")
        else:
            if cvss is not None:
                bad(f"scoring_basis is {basis!r}, so cvss_v4 must be null. A vector "
                    "retained alongside a non-CVSS basis is read as a score by every "
                    "downstream consumer.")
            if not str(f.get("severity_rationale", "")).strip():
                bad(f"severity_rationale is required when scoring_basis is {basis!r}. "
                    "Nothing else carries the severity argument once CVSS is absent.")

        # -- band hygiene -------------------------------------------------------
        just = str(f.get("band_justification", ""))
        if not just.strip():
            bad("band_justification is required")
        else:
            found = sorted({m.group(1).lower() for m in COST_WORDS.finditer(just)})
            if found:
                warn(f"band_justification mentions {', '.join(found)}. The band states risk "
                     "only. Cost enters once, in fix_effort, and again in the action plan's "
                     "ordering; folding it into the band makes this finding incomparable "
                     "with every finding banded on risk alone.")

        bic = f.get("band_if_confirmed")
        if bic is not None:
            if not isinstance(bic, dict):
                bad("band_if_confirmed must be an object {band, condition, resolves_via}")
            else:
                if bic.get("band") not in BANDS:
                    bad("band_if_confirmed.band must be P0/P1/P2/P3")
                elif bic.get("band") == band:
                    warn("band_if_confirmed.band equals the assigned band, so it records "
                         "no change. Drop it, or state the band the condition would move "
                         "the finding to.")
                if not str(bic.get("condition", "")).strip():
                    bad("band_if_confirmed.condition is required -- state what would have "
                        "to be true for the finding to move to that band")
                if not str(bic.get("resolves_via", "")).strip():
                    bad("band_if_confirmed.resolves_via is required -- name the check or "
                        "hypothesis id that would settle the condition, so the conditional "
                        "band is resolvable rather than permanent")
                rv = str(bic.get("resolves_via", ""))
                if HID.match(rv.strip()) and rv.strip() not in hyp_ids:
                    bad(f"band_if_confirmed.resolves_via '{rv.strip()}' is not an id in "
                        "unverified_hypotheses")

        rcid = f.get("root_cause_id")
        if rcid is not None:
            if not isinstance(rcid, str) or not SLUG.match(rcid):
                bad("root_cause_id must be a lowercase hyphenated slug, or null")
            else:
                root_causes.setdefault(rcid, []).append(str(fid))

        # -- absence claims -----------------------------------------------------
        claim_text = f"{f.get('title', '')} {f.get('description', '')}"
        hit = NEGATIVE_CLAIM.search(claim_text)
        if hit:
            scope = f.get("negative_claim_scope")
            if not isinstance(scope, dict):
                bad(f"the title or description makes an absence claim (matched "
                    f"{hit.group(0)!r}), so negative_claim_scope "
                    "{command, paths_searched, exclusions} is required. Both findings "
                    "withdrawn from the first run were absence claims over a scope that "
                    "was never written down: state the search that establishes 'none', "
                    "or restate the finding over the instances you actually read.")
            else:
                if not str(scope.get("command", "")).strip():
                    bad("negative_claim_scope.command is required -- the exact search, "
                        "reproducible verbatim by the reader")
                paths = scope.get("paths_searched")
                if not (isinstance(paths, list) and paths) and \
                        not str(paths or "").strip():
                    bad("negative_claim_scope.paths_searched is required -- the roots the "
                        "search covered")
                exclusions = scope.get("exclusions")
                if not (isinstance(exclusions, list) and exclusions) and \
                        not str(exclusions or "").strip():
                    bad("negative_claim_scope.exclusions is required. Write \"none\" "
                        "explicitly if nothing was excluded; an omitted field is "
                        "indistinguishable from an unconsidered one.")

        # -- withdrawn claims must not survive in prose -------------------------
        if withdrawn_ref is not None:
            for field, text in walk_strings(f):
                m = withdrawn_ref.search(text)
                if m:
                    bad(f"{field} references {m.group(1)}, which is withdrawn. A retracted "
                        "claim cannot be load-bearing for a live finding: restate this "
                        "finding on its own evidence, or withdraw it too.")
                    break

        asvs = f.get("asvs") or {}
        if not asvs.get("chapter"):
            bad("asvs.chapter is required (e.g. 'V8')")
        if asvs.get("requirement_id") and not asvs.get("id_verified"):
            bad("asvs.requirement_id set but id_verified is false -- either verify against "
                "the fetched ASVS catalogue or set requirement_id to null")

        ctx = f.get("context") or {}
        if ctx.get("reachability") not in REACH:
            bad(f"context.reachability must be one of {sorted(REACH)}")
        if ctx.get("exposure") not in EXPOSURE:
            bad(f"context.exposure must be one of {sorted(EXPOSURE)}")

        # -- P0 earns its band mechanically -------------------------------------
        # P0 is the only band with preconditions the validator enforces, because it
        # is the band that gets acted on out of hours. Both errors below are
        # self-contradictions inside the finding -- a field the author set denies
        # the band -- and both have an honest alternative: a lower band, or the
        # same band recorded as conditional in band_if_confirmed.
        if band == "P0":
            epc = f.get("exploit_path_constructible")
            if epc is not True:
                bad("band P0 requires exploit_path_constructible: true, and it is "
                    + ("absent" if epc is None else f"{epc!r}")
                    + ". P0 asserts that the finding is exploitable now, so the path has to "
                    "exist and be written out in exploit_path. Construct it and set the flag "
                    "true, or band this P2/P3: a weakness with no constructible path is a "
                    "real result, but it is not one to wake somebody for.")
            if deps:
                bad(f"band P0 depends on unresolved hypotheses "
                    f"({render_ids([str(d) for d in deps])}), so the P0 rests on something "
                    "nobody has checked. A P0 that rests on an unresolved assumption is a P1 "
                    "with a band_if_confirmed of P0, and the schema has that field for "
                    "exactly this: set band to what today's evidence supports, then record "
                    "band_if_confirmed with band \"P0\", the condition, and resolves_via "
                    "naming the hypothesis id. Or resolve the hypothesis and empty "
                    "depends_on_hypotheses.")
            # Reachability stays a WARNING, unlike the two above, and on purpose.
            # Those two are answered by editing the finding; this one is a claim
            # about the world that can be legitimately argued -- a `privileged` path
            # whose privilege is self-service, or a chain whose first hop is
            # unauthenticated, is honestly P0 with reachability recorded as it is.
            # Promoting it to an error would mostly be cleared by relabelling
            # reachability, which feeds the scoring factors in risk-scoring.md, and
            # that moves the falsehood into a field where it is harder to see and
            # does more damage than the band it was protecting.
            if ctx.get("reachability") not in {"unauthenticated"}:
                warn(f"band P0 with reachability '{ctx.get('reachability')}'. P0 means "
                     "exploitable from an untrusted position. Justify or demote.")

        ev = f.get("evidence")
        if not isinstance(ev, list) or not ev:
            bad("at least one evidence entry is required")
        else:
            for j, e in enumerate(ev):
                check_evidence(e, f"evidence[{j}]", repo, bad, warn)

    # -- run-level checks --------------------------------------------------------
    if "sound_controls" not in data:
        errs.append("findings.json: 'sound_controls' is required -- record what you "
                    "verified as correctly implemented, not just what failed")

    structural = data.get("structural_work")
    covered: set[str] = set()
    if structural is not None:
        if not isinstance(structural, list):
            errs.append("findings.json: 'structural_work' must be a list")
        else:
            for i, s in enumerate(structural):
                label = f"structural_work[{i}]"
                if not isinstance(s, dict):
                    errs.append(f"{label} must be an object")
                    continue
                for key in ("theme", "change"):
                    if not str(s.get(key, "")).strip():
                        errs.append(f"{label}.{key} is required. Name the architectural "
                                    "change, not the list of patches -- twenty missing "
                                    "ownership checks is one missing authorisation layer.")
                if s.get("effort") not in STRUCTURAL_EFFORT:
                    errs.append(f"{label}.effort must be M/L/XL")
                ids = s.get("finding_ids")
                if not isinstance(ids, list) or not ids:
                    errs.append(f"{label}.finding_ids must list the findings this theme "
                                "resolves")
                else:
                    for fid_ref in ids:
                        if str(fid_ref) not in seen_ids:
                            errs.append(f"{label}.finding_ids references '{fid_ref}', "
                                        "which is not a finding in this run")
                        else:
                            covered.add(str(fid_ref))

    for rc, ids in sorted(root_causes.items()):
        if len(ids) >= 3 and not set(ids) & covered:
            errs.append(
                f"findings.json: WARNING: root_cause_id '{rc}' groups {len(ids)} findings "
                f"({render_ids(ids)}) but no structural_work entry names any of them. "
                "Three findings from one cause is a structural item with one change and "
                "several fixes; left as separate tickets the shared cause is never fixed.")

    if undeclared_lineage:
        errs.append(
            f"findings.json: WARNING: {len(undeclared_lineage)} finding(s) "
            f"({render_ids(undeclared_lineage)}) continue a finding in the previous run "
            f"({prior.name}) under the same fingerprint but carry no 'supersedes'. Set each "
            "one to the id it continues. Lineage stated in the data survives a fingerprint "
            "convention change; lineage re-derived from the fingerprint on every run does "
            "not, and that is the failure that reported a live P0 as fixed.")

    orphans = sorted(hyp_ids - referenced_hyps)
    if orphans:
        errs.append(
            f"findings.json: WARNING: {len(orphans)} unverified hypothes(es) "
            f"({render_ids(orphans)}) are referenced by no finding. Either a finding "
            "depends on the assumption and should say so in depends_on_hypotheses, or the "
            "assumption bears on nothing and is noise. An unlinked hypothesis that would "
            "gut a finding reads to the reader as a caveat about the review rather than "
            "about that finding.")

    if findings:
        p2 = sum(1 for f in findings if isinstance(f, dict) and f.get("band") == "P2")
        share = p2 / len(findings)
        if share > P2_SHARE_LIMIT:
            errs.append(
                f"findings.json: WARNING: {p2} of {len(findings)} findings "
                f"({share:.0%}) are P2, above the {P2_SHARE_LIMIT:.0%} mark where the band "
                "has stopped discriminating and become the default for anything not "
                "obviously urgent. Split them on exploit_path_constructible: those with a "
                "constructible path belong at P1, those without at P3.")
    return errs


def cvss_score(f: dict) -> float | None:
    """Base score, or None when the finding carries no CVSS score at all.

    None and 0.0 are different facts and must stay distinguishable: 0.0 is a score
    that was computed, None is a finding CVSS does not model. Collapsing them with
    a falsy test is what put a P1 into code scanning at severity 0.0.
    """
    cv = f.get("cvss_v4")
    if not isinstance(cv, dict):
        return None
    raw = cv.get("base_score")
    if raw is None:
        return None
    try:
        return float(raw)
    except (TypeError, ValueError):
        return None


def security_severity(f: dict) -> float:
    """The number GitHub code scanning sorts and filters by."""
    if f.get("scoring_basis", "cvss") == "cvss":
        score = cvss_score(f)
        if score is not None and score > 0.0:
            return score
    return BAND_SEVERITY.get(str(f.get("band", "")), BAND_SEVERITY["P3"])


def band_if_confirmed_text(f: dict) -> str:
    bic = f.get("band_if_confirmed")
    if not isinstance(bic, dict) or not bic.get("band"):
        return ""
    cond = str(bic.get("condition", "")).strip()
    return f"{bic['band']} if {cond}" if cond else str(bic["band"])


def write_findings_csv(path: Path, findings: list[dict]) -> None:
    cols = ["id", "band", "band_if_confirmed", "title", "category", "root_cause_id",
            "asvs_chapter", "asvs_requirement", "cwe", "scoring_basis", "cvss_v4_score",
            "cvss_v4_vector", "security_severity", "epss", "evidence_confidence",
            "claim_confidence", "depends_on_hypotheses", "reachability", "exposure",
            "data_sensitivity", "fix_effort", "exploit_path_constructible", "waived",
            "delta_status", "first_seen", "supersedes", "remediation_change_reason",
            "primary_file", "primary_line", "evidence_count", "remediation"]
    with path.open("w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=cols)
        w.writeheader()
        for f in findings:
            ev = (f.get("evidence") or [{}])[0]
            asvs = f.get("asvs") or {}
            ctx = f.get("context") or {}
            score = cvss_score(f)
            w.writerow({
                "id": f.get("id"),
                "band": f.get("band"),
                "band_if_confirmed": band_if_confirmed_text(f),
                "title": f.get("title"),
                "category": f.get("category"),
                "root_cause_id": f.get("root_cause_id") or "",
                "asvs_chapter": f"{asvs.get('chapter','')} {asvs.get('chapter_name','')}".strip(),
                "asvs_requirement": asvs.get("requirement_id") or "chapter-level only",
                "cwe": f.get("cwe") if f.get("cwe_verified") else
                       (f"{f.get('cwe')} (unverified)" if f.get("cwe") else "unverified"),
                "scoring_basis": f.get("scoring_basis", ""),
                # Empty means unscored; 0.0 means a score of zero. Never conflate them.
                "cvss_v4_score": "" if score is None else score,
                "cvss_v4_vector": (f.get("cvss_v4") or {}).get("vector", ""),
                "security_severity": security_severity(f),
                "epss": f.get("epss") if f.get("epss") is not None else "N/A (no CVE)",
                "evidence_confidence": f.get("evidence_confidence"),
                "claim_confidence": f.get("claim_confidence"),
                "depends_on_hypotheses": " ".join(
                    str(d) for d in (f.get("depends_on_hypotheses") or [])),
                "reachability": ctx.get("reachability"),
                "exposure": ctx.get("exposure"),
                "data_sensitivity": ctx.get("data_sensitivity", ""),
                "fix_effort": f.get("fix_effort"),
                "exploit_path_constructible": f.get("exploit_path_constructible", ""),
                "waived": f.get("waived", False),
                "delta_status": f.get("delta_status", ""),
                "first_seen": f.get("first_seen", ""),
                # The lineage travels beside the remediation, because the remediation is
                # the column a triager reads and the one that was quietly replaced.
                "supersedes": f.get("supersedes") or "",
                "remediation_change_reason": f.get("remediation_change_reason") or "",
                "primary_file": ev.get("path", ""),
                "primary_line": ev.get("start_line", ""),
                "evidence_count": len(f.get("evidence") or []),
                "remediation": f.get("remediation", ""),
            })


def write_evidence_csv(path: Path, findings: list[dict]) -> None:
    cols = ["finding_id", "band", "category", "path", "start_line", "end_line",
            "symbol", "note"]
    with path.open("w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=cols)
        w.writeheader()
        for f in findings:
            for e in f.get("evidence") or []:
                w.writerow({
                    "finding_id": f.get("id"), "band": f.get("band"),
                    "category": f.get("category"), "path": e.get("path"),
                    "start_line": e.get("start_line"), "end_line": e.get("end_line", ""),
                    "symbol": e.get("symbol", ""), "note": e.get("note", ""),
                })


def write_sarif(path: Path, findings: list[dict], version: str) -> None:
    rules, results = [], []
    for f in findings:
        if f.get("waived"):
            continue
        # ruleId is the fingerprint: stable across runs, so GitHub keeps alert
        # continuity instead of closing and reopening alerts each review.
        rid = f["fingerprint"]
        asvs = f.get("asvs") or {}
        basis = f.get("scoring_basis", "cvss")
        scoring = (f"{cvss_score(f)}" if basis == "cvss"
                   else f"{basis} -- {f.get('severity_rationale', '')}")
        rules.append({
            "id": rid,
            "name": re.sub(r"[^A-Za-z0-9]", "", f.get("title", "Finding"))[:120] or "Finding",
            "shortDescription": {"text": f.get("title", "")[:200]},
            "fullDescription": {"text": f.get("description", "")[:2000]},
            "help": {
                "text": f.get("remediation", ""),
                "markdown": (
                    f"**Category:** {f.get('category')}\n\n"
                    f"**ASVS 5.0:** {asvs.get('chapter','')} {asvs.get('chapter_name','')}"
                    f"{' ' + asvs['requirement_id'] if asvs.get('requirement_id') else ''}\n\n"
                    f"**Band:** {f.get('band')}  |  **Effort:** {f.get('fix_effort')}  |  "
                    f"**Evidence confidence:** {f.get('evidence_confidence')}  |  "
                    f"**Claim confidence:** {f.get('claim_confidence')}\n\n"
                    f"**Severity basis:** {scoring}\n\n"
                    f"**Exploit path:** {f.get('exploit_path','n/a')}\n\n"
                    f"**Remediation:** {f.get('remediation','')}\n\n"
                    f"**Verification:** {f.get('verification','')}"
                ),
            },
            "properties": {
                "security-severity": str(security_severity(f)),
                "tags": ["security", f.get("category", ""),
                         f"asvs-{asvs.get('chapter','')}",
                         f.get("cwe") or "cwe-unverified", f.get("band", ""),
                         f"scoring-{basis}"],
            },
        })
        for e in f.get("evidence") or []:
            region = {"startLine": max(1, int(e.get("start_line") or 1))}
            if isinstance(e.get("end_line"), int):
                region["endLine"] = max(region["startLine"], e["end_line"])
            results.append({
                "ruleId": rid,
                "level": SARIF_LEVEL.get(f.get("band", "P3"), "note"),
                "message": {"text": f"{f.get('id')} {f.get('title','')} "
                                    f"[{f.get('band')}, claim confidence "
                                    f"{f.get('claim_confidence')}]"},
                "locations": [{"physicalLocation": {
                    "artifactLocation": {"uri": e.get("path", "")},
                    "region": region}}],
                "partialFingerprints": {"securityReviewFingerprint": rid},
            })

    sarif = {
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/"
                   "Schemata/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "claude-security-audit",
                "version": version,
                "informationUri": "https://owasp.org/Top10/2025/",
                "rules": rules,
            }},
            "results": results,
        }],
    }
    path.write_text(json.dumps(sarif, indent=2) + "\n", encoding="utf-8")


def main() -> int:
    ap = argparse.ArgumentParser(
        description="Validate findings.json and write the derived review outputs.")
    ap.add_argument("run_dir")
    ap.add_argument("--no-repo-check", action="store_true",
                    help="skip the checks that read the repository (evidence path exists, "
                         "line numbers in range, symbol present in the file). Use only "
                         "when validating a findings.json outside its own tree; the span "
                         "limit and the schema rules still apply.")
    args = ap.parse_args()

    run_dir = Path(args.run_dir).resolve()
    if not run_dir.is_dir():
        print(f"run directory {run_dir} does not exist", file=sys.stderr)
        return 2
    src = run_dir / "findings.json"
    if not src.exists():
        print(f"missing {src}", file=sys.stderr)
        return 2

    try:
        text = src.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        print(f"could not read {src}: {exc}", file=sys.stderr)
        return 2
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        print(f"findings.json: not valid JSON ({exc}). Fix findings.json and re-run; do "
              "not hand-write the derived files.", file=sys.stderr)
        return 1
    if not isinstance(data, dict):
        print("findings.json: the top level must be a JSON object with a 'findings' list",
              file=sys.stderr)
        return 1
    if not isinstance(data.get("findings"), list):
        print("findings.json: 'findings' must be a list", file=sys.stderr)
        return 1

    notes = apply_back_compat(data["findings"])

    # security-audit/<run>/ sits two levels below the repository root.
    repo_root: Path | None = None
    if not args.no_repo_check:
        candidate = run_dir.parent.parent
        if candidate.is_dir():
            repo_root = candidate
        else:
            notes.append(
                f"findings.json: WARNING: repository root {candidate} is not a directory, "
                "so evidence was not checked against the tree. Run from inside the "
                "repository, or pass --no-repo-check to make the omission explicit.")
    repo = RepoFiles(repo_root)
    prior = PriorRun(run_dir, data["findings"])

    errs = notes + validate(data, repo, prior)
    hard = [e for e in errs if "WARNING" not in e]
    for e in errs:
        print(e, file=sys.stderr)
    if hard:
        print(f"\n{len(hard)} schema error(s), {len(errs) - len(hard)} warning(s). Fix "
              "findings.json and re-run; do not hand-write the derived files.",
              file=sys.stderr)
        return 1

    findings = data["findings"]
    meta = {}
    mp = run_dir / "run-metadata.json"
    if mp.exists():
        try:
            meta = json.loads(mp.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            # The version only labels the SARIF tool driver; an unreadable metadata
            # file must not block the outputs, but it must not pass unremarked either.
            print(f"run-metadata.json: WARNING: could not be read ({exc}); the SARIF "
                  "records the skill version as 'unknown'.", file=sys.stderr)
        if not isinstance(meta, dict):
            meta = {}
    version = meta.get("skill_version", "unknown")

    written: list[str] = []
    for name, write in (
            ("findings.csv", lambda p: write_findings_csv(p, findings)),
            ("evidence.csv", lambda p: write_evidence_csv(p, findings)),
            ("findings.sarif", lambda p: write_sarif(p, findings, version))):
        try:
            write(run_dir / name)
        except OSError as exc:
            print(f"could not write {run_dir / name}: {exc}. Written before it: "
                  f"{', '.join(written) or 'none'}. The derived files are now "
                  "inconsistent; fix the cause and re-run.", file=sys.stderr)
            return 3
        written.append(name)

    bands: dict[str, int] = {}
    for f in findings:
        bands[f["band"]] = bands.get(f["band"], 0) + 1
    print(json.dumps({
        "findings": len(findings),
        "bands": {b: bands.get(b, 0) for b in ["P0", "P1", "P2", "P3"]},
        "evidence_locations": sum(len(f.get("evidence") or []) for f in findings),
        "withdrawn": len(data.get("withdrawn") or []),
        "evidence_verified_against_repo": repo.enabled,
        "remediations_checked_against_run": prior.name,
        "warnings": len(errs),
        "written": ["findings.csv", "evidence.csv", "findings.sarif"],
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
