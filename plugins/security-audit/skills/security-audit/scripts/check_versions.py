#!/usr/bin/env python3
"""Report which standards editions this skill is pinned to, and whether newer ones exist.

The skill pins specific editions -- OWASP Top 10, ASVS, LLM Top 10, MASVS, CVSS. Those
editions move. A review mapped to a superseded edition cites category labels and
requirement IDs that no longer exist, and the reader has no way to tell. Running this at
the START of a review means the operator learns the baseline is stale before trusting the
output rather than after acting on it.

The pinned baseline is parsed out of references/standards.md, not hardcoded here, so that
file stays the single place a maintainer edits. Every probe distinguishes three outcomes --
current, newer_available, could_not_check -- and a failed request is never reported as
"current". A refused connection and a 404 mean different things; conflating them would
turn this check into false assurance, which is worse than no check.

Baseline age is reported as an independent signal. A probe that could not run against a
baseline nobody has confirmed in six months is the genuinely risky state, and neither
signal alone reveals it.

Exit codes:
    0    check completed -- including when newer editions exist, so this never blocks a
         review. A network failure is not an error: every probe it stopped is reported
         could_not_check and the overall status is `unverified`. A --json path that
         cannot be written is reported on stderr and is not an error either
    1    --strict only: a newer edition was detected, or the baseline is stale (over 180
         days since Last verified, or its age could not be determined)
    70   internal error -- a defect in this script, not a finding about the repository
    130  interrupted

Usage:
    python3 check_versions.py
    python3 check_versions.py --json <run_dir>/tool-output/version-check.json
    python3 check_versions.py --offline
    python3 check_versions.py --strict
"""
from __future__ import annotations

import argparse
import json
import re
import shutil
import subprocess
import sys
import traceback
import time
import urllib.error
import urllib.request
from datetime import date, datetime, timezone
from pathlib import Path

SCRIPT = "check_versions.py"

SKILL_DIR = Path(__file__).resolve().parent.parent
STANDARDS_MD = SKILL_DIR / "references" / "standards.md"
VERSION_FILE = SKILL_DIR / "VERSION"

TIMEOUT = 10            # per request
BUDGET = 60             # all probes combined; a hanging network must not block a review
MAX_READ = 1_000_000
STALE_DAYS = 180
UA = {"User-Agent": "claude-security-audit-skill"}

CURRENT = "current"
NEWER = "newer_available"
UNKNOWN = "could_not_check"
NOT_PROBED = "not_probed"

# Used only if references/standards.md cannot be parsed. The output says so when this is
# in play, because these two can silently disagree.
FALLBACK_PINNED = {
    "owasp_top_10": "2025",
    "owasp_asvs": "5.0.0",
    "owasp_llm_top_10": "2026",
    "owasp_agentic_top_10": "2026",
    "owasp_masvs": "2.1.0",
    "cvss": "v4.0",
    "epss": "v4",
}

LABELS = {
    "owasp_top_10": "OWASP Top 10",
    "owasp_asvs": "OWASP ASVS",
    "owasp_llm_top_10": "OWASP LLM Top 10",
    "owasp_agentic_top_10": "OWASP Agentic Top 10 (ASI)",
    "owasp_masvs": "OWASP MASVS",
    "cvss": "CVSS",
    "epss": "EPSS",
}

# Order matters: "masvs" contains "asvs", and the LLM and Agentic rows both contain
# "top 10". Most specific needle first.
KEY_NEEDLES = [
    ("owasp_llm_top_10", "llm"),
    ("owasp_agentic_top_10", "agentic"),
    ("owasp_masvs", "masvs"),
    ("owasp_asvs", "asvs"),
    ("owasp_top_10", "top 10"),
    ("cvss", "cvss"),
    ("epss", "epss"),
]

# Standards with no cheap, reliable machine-readable edition signal. Reported as
# not_probed rather than folded into could_not_check, so a genuine probe failure stays
# visible instead of being drowned out by two rows that were never going to be checked.
MANUAL_ONLY = {
    "owasp_agentic_top_10": "https://genai.owasp.org/",
    "epss": "https://www.first.org/epss/",
}

LAST_VERIFIED = re.compile(r"Last verified:\s*(\d{4}-\d{2}-\d{2})")
SEP_ROW = re.compile(r"^\|[\s:|-]+\|\s*$")
BOLD = re.compile(r"\*\*(.+?)\*\*")
VERSION_TOKEN = re.compile(r"v?\d+(?:\.\d+)*")
SEMVER = re.compile(r"^v?(\d+)\.(\d+)(?:\.(\d+))?$")
PRERELEASE = re.compile(r"(?i)(alpha|beta|rc\d|-rc|pre|dev|snapshot)")


# --------------------------------------------------------------------------- baseline

def skill_version() -> str:
    # VERSION.txt is preferred: Windows Attachment Manager blocks extraction of
    # extensionless files from downloaded archives. Plain VERSION is still read
    # for installs made before 1.1.1.
    for candidate in (SKILL_DIR / "VERSION.txt", VERSION_FILE):
        if candidate.exists():
            return candidate.read_text(encoding="utf-8").strip()
    return "unknown"


def split_row(line: str) -> list[str]:
    s = line.strip()
    if not s.startswith("|"):
        return []
    return [c.strip() for c in s.strip("|").split("|")]


def classify(name: str) -> str | None:
    n = re.sub(r"[*`]", "", name).strip().lower()
    for key, needle in KEY_NEEDLES:
        if needle in n:
            return key
    return None


def extract_version(cell: str) -> str | None:
    """Prefer the bolded token: standards.md bolds the pinned version and leaves edition
    notes such as '(8th edition)' unbolded, so bold is the maintainer's own marker for
    which token is authoritative."""
    m = BOLD.search(cell)
    text = m.group(1) if m else cell
    token = VERSION_TOKEN.search(text)
    return token.group(0) if token else None


def parse_baseline(path: Path) -> tuple[dict[str, str], str | None, list[str]]:
    """Parse the pinned versions and the Last verified date out of standards.md.

    Only the first table whose header names a Standard and a Version column is read. The
    ASVS chapter table further down the file is also pipe-delimited, and reading it would
    silently pollute the baseline with chapter numbers.
    """
    problems: list[str] = []
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as exc:
        return {}, None, [f"could not read {path}: {exc}"]

    m = LAST_VERIFIED.search(text)
    last_verified = m.group(1) if m else None
    if not last_verified:
        problems.append(f"no 'Last verified: YYYY-MM-DD' line found in {path.name}; "
                        "baseline age cannot be established")

    lines = text.splitlines()
    start = None
    for i, line in enumerate(lines):
        cells = split_row(line)
        if len(cells) >= 2 and [c.lower() for c in cells[:2]] == ["standard", "version"]:
            start = i + 1
            break
    if start is None:
        problems.append(f"no version table (header 'Standard | Version') found in {path.name}")
        return {}, last_verified, problems

    pinned: dict[str, str] = {}
    for line in lines[start:]:
        if not line.strip().startswith("|"):
            break                       # end of the table
        if SEP_ROW.match(line):
            continue
        cells = split_row(line)
        if len(cells) < 2:
            continue
        key = classify(cells[0])
        version = extract_version(cells[1])
        if key and version and key not in pinned:
            pinned[key] = version

    missing = [LABELS[k] for k in FALLBACK_PINNED if k not in pinned]
    if pinned and missing:
        problems.append("version table yielded no pinned version for: " + ", ".join(missing))
    return pinned, last_verified, problems


def age_days(last_verified: str | None) -> int | None:
    if not last_verified:
        return None
    try:
        stamp = datetime.strptime(last_verified, "%Y-%m-%d").date()
    except ValueError:
        return None
    return (date.today() - stamp).days


# ------------------------------------------------------------------------------ probes

class Clock:
    """Overall probe budget. A network that hangs rather than refusing would otherwise
    turn a version check into a blocked review, so probes past the budget are reported as
    could_not_check instead of waited on."""

    def __init__(self, budget: int) -> None:
        self.budget = budget
        self.deadline = time.monotonic() + budget

    def expired(self) -> bool:
        return time.monotonic() >= self.deadline


def brief(exc: BaseException) -> str:
    return f"{type(exc).__name__}: {exc}"[:120]


def http_get(url: str, clock: Clock) -> tuple[int | None, bytes, str]:
    """Return (status, body, note).

    status is None only when no HTTP response was obtained at all -- that is a transport
    failure and says nothing about the resource. note carries the transport reason so the
    operator can tell a proxy block from a genuine 404. urllib first, then curl, which
    often succeeds where urllib is blocked by a corporate proxy.
    """
    if clock.expired():
        return None, b"", f"skipped: {clock.budget}s overall probe budget exhausted"

    tried: list[str] = []
    try:
        req = urllib.request.Request(url, headers=UA)
        with urllib.request.urlopen(req, timeout=TIMEOUT) as resp:
            return resp.status, resp.read(MAX_READ), ""
    except urllib.error.HTTPError as exc:            # a real response: 404, 403, 429...
        try:
            body = exc.read(MAX_READ)
        except OSError:
            body = b""
        return exc.code, body, ""
    except (urllib.error.URLError, OSError, ValueError) as exc:
        tried.append("urllib " + brief(exc))

    if not shutil.which("curl"):
        tried.append("curl not installed")
        return None, b"", "; ".join(tried)
    try:
        out = subprocess.run(
            ["curl", "-sSL", "-w", "\n%{http_code}", "--max-time", str(TIMEOUT), url],
            capture_output=True, timeout=TIMEOUT + 10)
        if out.returncode == 0:
            head, _, tail = out.stdout.rpartition(b"\n")
            code = tail.strip()
            if code.isdigit():
                return int(code), head, ""
            tried.append("curl returned no status code")
        else:
            err = out.stderr.decode("utf-8", "replace").strip().splitlines()
            tried.append(f"curl exit {out.returncode}"
                         + (f" ({err[-1][:80]})" if err else ""))
    except (OSError, subprocess.SubprocessError) as exc:
        tried.append("curl " + brief(exc))
    return None, b"", "; ".join(tried)


def describe(status: int | None, note: str) -> str:
    if status is None:
        return f"no response ({note})" if note else "no response"
    return str(status)


def summarize(seen: list[str], notes: list[str]) -> str:
    """Transport failures repeat verbatim across requests to the same host, so the reason
    is reported once rather than once per request. An operator reading this needs the
    reason, not five copies of it."""
    text = "; ".join(seen)
    unique = [n for i, n in enumerate(notes) if n and n not in notes[:i]]
    if unique:
        text += " -- " + "; ".join(unique)
    return text


def result(key: str, pinned: str, status: str, detected: str | None = None,
           detail: str = "", source: str = "", probed: bool = True) -> dict:
    return {
        "standard": key,
        "label": LABELS.get(key, key),
        "pinned": pinned,
        "detected": detected,
        "status": status,
        "probed": probed,
        "detail": detail,
        "source": source,
    }


def parse_semver(text: str) -> tuple[int, int, int] | None:
    """Pre-release tags are excluded deliberately: a release candidate is not a published
    edition, and reporting one as newer_available would send a maintainer to update the
    baseline to a version nobody should cite yet."""
    s = text.strip()
    if PRERELEASE.search(s):
        return None
    m = SEMVER.match(s)
    if not m:
        return None
    return int(m.group(1)), int(m.group(2)), int(m.group(3) or 0)


def probe_owasp_top10(pinned: str, clock: Clock) -> dict:
    """Editions live at owasp.org/Top10/<YYYY>/. Probe the next two years: a 200 is
    positive evidence a newer edition shipped, and two definitive 404s are positive
    evidence none has. Two years of lookahead covers the case of a baseline that missed a
    release cycle entirely."""
    key, src = "owasp_top_10", "https://owasp.org/Top10/"
    if not pinned.isdigit():
        return result(key, pinned, UNKNOWN, source=src,
                      detail=f"pinned value {pinned!r} is not a year, so the next edition "
                             "URL cannot be derived; check manually")
    year = int(pinned)
    seen: list[str] = []
    notes: list[str] = []
    newest, failures = None, False
    for candidate in (year + 1, year + 2):
        url = f"https://owasp.org/Top10/{candidate}/"
        status, _, note = http_get(url, clock)
        seen.append(f"{candidate}: {status if status is not None else 'no response'}")
        if status is None:
            failures = True
            notes.append(note)
        elif status == 200:
            newest = candidate
    joined = summarize(seen, notes)
    if newest:
        return result(key, pinned, NEWER, detected=str(newest), source=src,
                      detail=f"https://owasp.org/Top10/{newest}/ returns 200, so a "
                             f"{newest} edition is published ({joined})")
    if failures:
        return result(key, pinned, UNKNOWN, source=src,
                      detail=f"owasp.org did not answer ({joined}); the pinned edition was "
                             "neither confirmed nor superseded")
    return result(key, pinned, CURRENT, detected=pinned, source=src,
                  detail=f"no edition published for {year + 1} or {year + 2} ({joined})")


def probe_github_semver(key: str, pinned: str, repo: str, clock: Clock) -> dict:
    """Compare the pinned version against the highest release tag upstream. Unauthenticated
    GitHub API requests are rate limited per IP, so a 403 here is a failed check, not a
    negative result -- it must not read as confirmation."""
    src = f"https://api.github.com/repos/{repo}/tags"
    pin = parse_semver(pinned)
    if not pin:
        return result(key, pinned, UNKNOWN, source=src,
                      detail=f"pinned value {pinned!r} is not semver-shaped, so it cannot be "
                             "compared against upstream tags; check manually")
    seen: list[str] = []
    notes: list[str] = []
    for url in (f"{src}?per_page=100",
                f"https://api.github.com/repos/{repo}/releases?per_page=100"):
        endpoint = "tags" if "/tags" in url else "releases"
        status, body, note = http_get(url, clock)
        if status != 200 or not body:
            seen.append(f"{endpoint}: {status if status is not None else 'no response'}")
            notes.append(note)
            continue
        try:
            items = json.loads(body)
        except (json.JSONDecodeError, UnicodeDecodeError):
            seen.append(f"{endpoint}: response was not valid JSON")
            continue
        found: list[tuple[tuple[int, int, int], str]] = []
        for item in items if isinstance(items, list) else []:
            if not isinstance(item, dict):
                continue
            name = str(item.get("tag_name") or item.get("name") or "")
            parsed = parse_semver(name)
            if parsed:
                found.append((parsed, name))
        if not found:
            seen.append(f"{endpoint}: no released semver tags in the response")
            continue
        top, top_name = max(found)
        detected = ".".join(str(n) for n in top)
        if top > pin:
            return result(key, pinned, NEWER, detected=detected, source=url,
                          detail=f"upstream {endpoint} highest is {top_name}, above the "
                                 f"pinned {pinned}")
        return result(key, pinned, CURRENT, detected=detected, source=url,
                      detail=f"upstream {endpoint} highest is {top_name}")
    return result(key, pinned, UNKNOWN, source=src,
                  detail="the GitHub API did not return a usable answer ("
                         + summarize(seen, notes) + "). Unauthenticated requests are rate "
                         "limited per IP; this is a failed check, not evidence the pinned "
                         "version is current")


def probe_asvs(pinned: str, clock: Clock) -> dict:
    return probe_github_semver("owasp_asvs", pinned, "OWASP/ASVS", clock)


def probe_masvs(pinned: str, clock: Clock) -> dict:
    return probe_github_semver("owasp_masvs", pinned, "OWASP/masvs", clock)


def probe_llm_top10(pinned: str, clock: Clock) -> dict:
    """genai.owasp.org resource slugs are year-based but not stable, and the site answers
    some unknown paths with a 200 landing page. A 200 that actually mentions the next year
    is usable positive evidence. Everything else, including a clean 404, is inconclusive:
    the absence of one guessed slug is not the absence of an edition, so this reports
    could_not_check rather than inventing a negative."""
    key = "owasp_llm_top_10"
    if not pinned.isdigit():
        return result(key, pinned, UNKNOWN, source="https://genai.owasp.org/",
                      detail=f"pinned value {pinned!r} is not a year, so the next resource "
                             "slug cannot be derived; check manually")
    nxt = int(pinned) + 1
    url = f"https://genai.owasp.org/resource/owasp-genai-llm-top-10-{nxt}/"
    status, body, note = http_get(url, clock)
    page = body.decode("utf-8", "replace").lower() if body else ""
    soft_404 = any(s in page for s in
                   ("page not found", "nothing found", "404 error", "cannot be found"))

    if status == 200 and str(nxt) in page and not soft_404:
        return result(key, pinned, NEWER, detected=str(nxt), source=url,
                      detail=f"a {nxt} edition resource is published at {url}")
    if status is None:
        detail = f"genai.owasp.org did not answer ({describe(status, note)})"
    elif status == 200:
        detail = (f"the probe returned 200 but the page does not corroborate a {nxt} "
                  "edition; treated as inconclusive rather than as a new edition")
    else:
        detail = (f"the probe returned {status}, and the slug convention is not stable "
                  f"enough for a miss to mean {pinned} is still the current edition")
    return result(key, pinned, UNKNOWN, source=url,
                  detail=detail + ". Confirm manually at https://genai.owasp.org/")


def probe_cvss(pinned: str, clock: Clock) -> dict:
    """FIRST publishes each major version at first.org/cvss/v<major>-<minor>/. A 200 on the
    next major means the pinned specification has been superseded."""
    key = "cvss"
    m = re.match(r"v?(\d+)", pinned.strip())
    if not m:
        return result(key, pinned, UNKNOWN, source="https://www.first.org/cvss/",
                      detail=f"pinned value {pinned!r} has no major version to increment; "
                             "check manually")
    nxt = int(m.group(1)) + 1
    url = f"https://www.first.org/cvss/v{nxt}-0/"
    status, _, note = http_get(url, clock)
    if status == 200:
        return result(key, pinned, NEWER, detected=f"v{nxt}.0", source=url,
                      detail=f"{url} returns 200, so a v{nxt}.0 specification is published")
    if status is None:
        return result(key, pinned, UNKNOWN, source=url,
                      detail=f"first.org did not answer ({describe(status, note)}); the "
                             "pinned specification was neither confirmed nor superseded")
    return result(key, pinned, CURRENT, detected=pinned, source=url,
                  detail=f"no v{nxt}.0 specification published ({url} returned {status})")


PROBES = {
    "owasp_top_10": probe_owasp_top10,
    "owasp_asvs": probe_asvs,
    "owasp_masvs": probe_masvs,
    "owasp_llm_top_10": probe_llm_top10,
    "cvss": probe_cvss,
}


def run_probes(pinned: dict[str, str], offline: bool) -> list[dict]:
    """Sequential by design: this is a handful of requests, and thread overhead would buy
    nothing while making failures harder to attribute."""
    clock = Clock(BUDGET)
    rows: list[dict] = []
    for key, version in pinned.items():                 # standards.md order
        if key in MANUAL_ONLY:
            rows.append(result(key, version, NOT_PROBED, probed=False,
                               source=MANUAL_ONLY[key],
                               detail="no cheap machine-readable edition signal exists; "
                                      f"confirm manually at {MANUAL_ONLY[key]}"))
            continue
        probe = PROBES.get(key)
        if probe is None:
            rows.append(result(key, version, NOT_PROBED, probed=False,
                               detail="no probe is defined for this standard; confirm "
                                      "manually against the Sources list in "
                                      "references/standards.md"))
            continue
        if offline:
            rows.append(result(key, version, UNKNOWN, probed=False,
                               detail="--offline: no probe attempted"))
            continue
        rows.append(probe(version, clock))
    return rows


# ----------------------------------------------------------------------------- reports

def render_table(rows: list[dict]) -> str:
    headers = ("Standard", "Pinned", "Detected", "Status")
    data = [(r["label"], r["pinned"] or "-", r["detected"] or "-", r["status"])
            for r in rows]
    widths = [max([len(h)] + [len(row[i]) for row in data]) for i, h in enumerate(headers)]
    fmt = "  ".join(f"{{:<{w}}}" for w in widths)
    out = [fmt.format(*headers), fmt.format(*("-" * w for w in widths))]
    out += [fmt.format(*row).rstrip() for row in data]
    return "\n".join(out)


def stale_clause(days: int | None) -> str:
    """A full sentence in every branch. An unknown or impossible age is a different
    statement, not a missing number, and must not be papered over with a blank."""
    if days is None:
        return ("The baseline carries no usable 'Last verified' date, so its age cannot be "
                "established and it is treated as unverified")
    if days < 0:
        return ("The baseline's 'Last verified' date is in the future, so its age is "
                "unreliable and it is treated as unverified")
    if days > STALE_DAYS:
        return (f"The baseline was last verified {days} days ago, past the "
                f"{STALE_DAYS}-day threshold")
    return f"The baseline was last verified {days} days ago"


def build_verdict(overall: str, rows: list[dict], offline: bool,
                  days: int | None, stale: bool) -> tuple[str, str | None]:
    probed = [r for r in rows if r["probed"]]
    aged = stale_clause(days)

    if offline:
        verdict = ("Pinned baseline reported; no upstream probes were attempted "
                   f"(--offline). {aged}. These are the editions the skill is pinned to, "
                   "not a statement about what is currently published.")
        action = None
        if stale:
            action = (f"{aged}. Re-run without --offline, or confirm the editions manually "
                      "against the Sources list in references/standards.md, before relying "
                      "on the standards mapping in this review.")
        return verdict, action

    if overall == "updates_available":
        newer = [r["label"] for r in probed if r["status"] == NEWER]
        verdict = (f"{len(newer)} of {len(probed)} probed standards has a newer edition "
                   f"upstream ({', '.join(newer)}). The skill's pinned baseline is out of "
                   "date, so category labels and requirement IDs taken from it may be "
                   "superseded.")
        action = ("Update the version table in references/standards.md, along with any "
                  "category list that changed, bump VERSION.txt, then re-run this check. Until "
                  "that is done, state in the report which edition each mapping was made "
                  "against.")
        return verdict, action

    if overall == "current":
        verdict = (f"All {len(probed)} probed standards are the newest published editions. "
                   f"{aged}.")
        action = None
        if stale:
            action = (f"{aged}. The probes agree with the pinned versions, so update the "
                      "'Last verified' date in references/standards.md to today rather than "
                      "leaving the next run to re-derive it.")
        return verdict, action

    if not probed:
        return ("No standard in the baseline has an automated probe, so nothing was verified "
                "upstream. Confirm the editions manually against the Sources list in "
                "references/standards.md."), None

    failed = [r["label"] for r in probed if r["status"] == UNKNOWN]
    confirmed = [r for r in probed if r["status"] == CURRENT]
    if confirmed:
        # Leading with the confirmed count keeps a single inconclusive probe from reading
        # like a total failure, without letting it read as confirmation either.
        verdict = (f"{len(confirmed)} of {len(probed)} probed standards confirmed current; "
                   f"the check could not be completed for {len(failed)} "
                   f"({', '.join(failed)}). Those are unconfirmed in either direction, "
                   "which is not the same as current.")
    else:
        verdict = (f"The check could not be completed: {len(failed)} of {len(probed)} probes "
                   f"returned no usable answer ({', '.join(failed)}). This is NOT a finding "
                   "that the pinned editions are current -- nothing was confirmed in either "
                   "direction.")
    if stale:
        action = (f"{aged}. It also could not be re-confirmed now, and that combination is "
                  "the highest-risk state: treat the pinned editions as possibly superseded "
                  "and confirm them manually against the Sources list in "
                  "references/standards.md before relying on this review's standards "
                  "mapping.")
    else:
        action = (f"{aged}, within the {STALE_DAYS}-day threshold, so the pinned editions "
                  "are probably still right -- but that is inference, not verification. "
                  "Confirm manually against the Sources list in references/standards.md if "
                  "the standards mapping is load-bearing.")
    return verdict, action


def main() -> int:
    ap = argparse.ArgumentParser(
        description="Report the pinned standards baseline and whether newer editions exist.")
    ap.add_argument("--json", dest="json_path", default=None,
                    help="Write the machine-readable result to this path")
    ap.add_argument("--offline", action="store_true",
                    help="Report the pinned baseline and its age; attempt no probes")
    ap.add_argument("--strict", action="store_true",
                    help="Exit 1 if a newer edition was detected or the baseline is stale")
    ap.add_argument("--standards", default=None,
                    help="Override the standards.md path (testing)")
    args = ap.parse_args()

    path = Path(args.standards).resolve() if args.standards else STANDARDS_MD
    pinned, last_verified, problems = parse_baseline(path)
    warnings = list(problems)
    baseline_parsed = bool(pinned)
    if not baseline_parsed:
        pinned = dict(FALLBACK_PINNED)
        warnings.append(
            f"Could not parse a version table from {path}; using the fallback versions "
            "hardcoded in check_versions.py. The two can disagree, so treat the pinned "
            "column below as unconfirmed and repair standards.md.")

    days = age_days(last_verified)
    if days is not None and days < 0:
        warnings.append(f"'Last verified: {last_verified}' is in the future; the baseline "
                        "date is unreliable and is treated as unverified.")
        stale = True
    else:
        stale = days is None or days > STALE_DAYS

    rows = run_probes(pinned, args.offline)
    probed = [r for r in rows if r["probed"]]
    counts = {s: sum(1 for r in rows if r["status"] == s)
              for s in (CURRENT, NEWER, UNKNOWN, NOT_PROBED)}

    if any(r["status"] == NEWER for r in probed):
        overall = "updates_available"
    elif probed and all(r["status"] == CURRENT for r in probed):
        overall = "current"
    else:
        overall = "unverified"

    verdict, action = build_verdict(overall, rows, args.offline, days, stale)

    parse_note = "parsed" if baseline_parsed else "PARSE FAILED, using fallback"
    print(f"Standards baseline -- security-audit skill v{skill_version()}")
    print(f"Source: {path} ({parse_note})")
    age = f"{days} days ago" if days is not None else "age unknown"
    print(f"Last verified: {last_verified or 'not stated'} ({age}; flagged stale after "
          f"{STALE_DAYS} days){' -- STALE' if stale else ''}")
    print(f"Mode: {'offline, no probes attempted' if args.offline else 'online probes'}")
    print()
    print(render_table(rows))
    print()

    notes = [r for r in rows if r["status"] != CURRENT and r["detail"]]
    if notes:
        print("Notes:")
        for r in notes:
            print(f"  - {r['label']} [{r['status']}]: {r['detail']}")
        print()
    if warnings:
        print("Warnings:")
        for w in warnings:
            print(f"  - {w}")
        print()

    print(f"VERDICT ({overall}): {verdict}")
    if action:
        print(f"ACTION: {action}")

    payload = {
        "check": "standards-version-check",
        "generated": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "skill": "security-audit",
        "skill_version": skill_version(),
        "standards_file": str(path),
        "baseline_parsed": baseline_parsed,
        "baseline_source": "references/standards.md" if baseline_parsed
                           else "check_versions.py fallback",
        "last_verified": last_verified,
        "days_since_verified": days,
        "stale_threshold_days": STALE_DAYS,
        "baseline_stale": stale,
        "pinned": pinned,
        "mode": "offline" if args.offline else "online",
        "probe_budget_seconds": BUDGET,
        "request_timeout_seconds": TIMEOUT,
        "probes": rows,
        "counts": counts,
        "overall_status": overall,
        "verdict": verdict,
        "action_required": action,
        "warnings": warnings,
    }
    if args.json_path:
        dest = Path(args.json_path)
        try:
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
        except OSError as exc:
            # Non-fatal by design: a version check must never be the reason a review
            # stops. The failure is surfaced on stderr instead.
            print(f"could not write {dest}: {exc}", file=sys.stderr)

    if args.strict and (overall == "updates_available" or stale):
        return 1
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
