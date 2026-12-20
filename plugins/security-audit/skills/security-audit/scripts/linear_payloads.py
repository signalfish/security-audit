#!/usr/bin/env python3
"""Build ready-to-use Linear save_issue payloads from findings.json.

Writes linear-payloads.json: one save_issue argument object per in-scope finding,
a fingerprint -> finding-id dedupe index, a weaker secondary index for when the
fingerprint has drifted, the list_issues queries that locate an already-filed
issue, and a preflight block of assertions the orchestrator must check against the
workspace before it creates anything. This script sends nothing, and it cannot
reach the Linear MCP, so nothing it writes about the workspace is verified. Every
write to Linear is made by the orchestrator, after operator confirmation,
following the protocol in references/linear-integration.md.

Integration is opt-in. Without security-audit/config.yml carrying
linear.enabled: true this exits 0 having written no payload file, because a review
that files tickets by default cannot be run exploratively.

Only P0 and P1 are in scope by default. Filing P2 and P3 as tickets buries the
urgent work and trains people to ignore the label.

Usage:
    python3 linear_payloads.py <run_dir>
    python3 linear_payloads.py <run_dir> --bands P0,P1,P2 --include-waived
    python3 linear_payloads.py <run_dir> --config path/to/config.yml

Exit codes:
    0    payloads written, or integration disabled (message printed, no file)
    1    an input could not be used: findings.json is not valid JSON or has no list of
         findings, or the config file cannot be read or parsed. Nothing was written.
         Read leniently, an unreadable findings.json reported "0 findings would have
         been filed" -- a phase that found nothing, which is the one thing it must
         never be mistaken for
    2    findings.json missing (printed on stdout), or no valid band selected
    3    an output could not be written or removed (permissions, disk full); the
         message names the file
    70   internal error -- a defect in this script, not a finding about the repository
    130  interrupted
"""
from __future__ import annotations

import argparse
import json
import re
import textwrap
import sys
import traceback
from datetime import datetime, timezone
from pathlib import Path

SCRIPT = "linear_payloads.py"

BANDS = ["P0", "P1", "P2", "P3"]

# Linear priority: 0=None 1=Urgent 2=High 3=Medium 4=Low.
PRIORITY = {"P0": 1, "P1": 2, "P2": 3, "P3": 4}

EFFORT = {"S": "S (<1 day)", "M": "M (1-5 days)", "L": "L (>5 days)",
          "XL": "XL (architectural)"}

# The trailer is the whole dedupe mechanism: an HTML comment survives round-tripping
# through the Linear editor, is invisible in the rendered issue, and is matched by a
# plain full-text search on the fingerprint string.
#
# The marker is a CONSTANT and is deliberately not derived from the skill's name. The
# skill was renamed security-review -> security-audit between 1.2.0 and 2.2.0, which
# silently renamed the marker with it: the first run filed nine issues carrying
# <!-- security-review-fingerprint: ... -->, the second searched for
# <!-- security-audit-fingerprint: ... -->, matched none of them, and would have filed
# nine duplicates alongside their existing twins. It was caught only because a human
# happened to open one of the old issues. A skill's name is presentation and will change
# again; a dedupe key is a wire protocol and must not share a source with it.
TRAILER_MARKER = "audit-fingerprint"

# Every spelling the READER accepts. Issues filed under an older name keep matching
# forever -- there is no migration step, and there must never need to be one, because a
# missed match is a duplicate and duplicates are what end these integrations. Longest
# first: the historical spellings contain the stable one as a substring.
TRAILER_MARKERS = ("security-review-fingerprint", "security-audit-fingerprint",
                   TRAILER_MARKER)

# One HTML comment, four fields. The fingerprint alone was not enough: the slug segment
# is authored by the model and drifts between runs, so the same finding arrived as
# ...|third-party-registry-dependency-resolution in one run and
# ...|third-party-registry-resolution in the next. With the finding id and the run date
# beside it a human can reconcile by hand when the machine match misses, which is the
# only recovery available once the fingerprint has moved.
TRAILER = "<!-- {marker}: {fp} | finding={fid} | run={run} | key={key} -->"
TRAILER_FORMAT = TRAILER.format(marker=TRAILER_MARKER, fp="<fingerprint>",
                                fid="<finding-id>", run="<YYYY-MM-DD>",
                                key="<secondary-key>")

# Captures the fingerprint from any accepted marker and from both bodies -- the
# historical fingerprint-only trailer and the current four-field one. The fingerprint
# itself contains pipes, so the capture must end on whitespace or the comment close,
# never on a pipe.
TRAILER_PATTERN = (r"<!--\s*(?:" + "|".join(re.escape(m) for m in TRAILER_MARKERS)
                   + r")\s*:\s*(\S+?)(?=\s|-->)")

# Applied to the matched trailer to read the fields the old form does not carry. Each
# is optional by construction: absent means the issue predates the field. The key ends
# on whitespace and never on a pipe, for the same reason the fingerprint does -- it
# contains one.
TRAILER_FIELD_PATTERNS = {
    "finding_id": r"\|\s*finding=(\S+?)(?=\s|-->)",
    "run_date": r"\|\s*run=(\d{4}-\d{2}-\d{2})",
    "secondary_key": r"\|\s*key=(\S+?)(?=\s|-->)",
}

TITLE_LIMIT = 120
DEFAULT_LABEL_PREFIX = "security-audit"
CATEGORY_CODE = re.compile(r"^[a-z0-9][a-z0-9\-]*$")
COMMENT = re.compile(r"(?:^|\s)#.*$")
RUN_DATE = re.compile(r"^\d{4}-\d{2}-\d{2}$")


def scalar(v: str):
    """Coerce a YAML-ish scalar the same way yaml.safe_load would (PyYAML implements
    YAML 1.1, so yes/no are booleans), keeping both parsers in agreement."""
    v = v.strip()
    if len(v) >= 2 and v[0] == v[-1] and v[0] in "\"'":
        return v[1:-1]
    low = v.lower()
    if low in ("true", "yes", "on"):
        return True
    if low in ("false", "no", "off"):
        return False
    if low in ("null", "~", ""):
        return None
    try:
        return int(v)
    except ValueError:
        pass
    try:
        return float(v)
    except ValueError:
        return v


class InputUnusable(Exception):
    """An input file exists but cannot be used. Exit 1 with the reason."""


class WriteFailed(Exception):
    """An output could not be written or removed. Exit 3 with the path."""


def write_out(path: Path, text: str) -> None:
    try:
        path.write_text(text, encoding="utf-8")
    except OSError as exc:
        raise WriteFailed(f"could not write {path}: {exc}") from exc


def parse_config(path: Path) -> tuple[dict, bool]:
    """Return (config, found). Parsed without PyYAML if unavailable -- as with the
    waiver parser in compare_runs.py, the format is deliberately a shallow two-level
    map so the skill has no install step."""
    if not path.exists():
        return {}, False
    try:
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise InputUnusable(f"config {path} could not be read ({exc})") from exc
    try:
        import yaml  # type: ignore
    except ImportError:
        yaml = None
    if yaml is not None:
        try:
            doc = yaml.safe_load(text) or {}
        except yaml.YAMLError as exc:
            raise InputUnusable(f"config {path} is not valid YAML "
                                f"({' '.join(str(exc).split())})") from exc
        return (doc if isinstance(doc, dict) else {}), True

    doc: dict = {}
    section: dict | None = None
    for raw in text.splitlines():
        line = COMMENT.sub("", raw).rstrip()
        if not line.strip():
            continue
        m = re.match(r"^(\s*)([A-Za-z0-9_\-]+):\s*(.*)$", line)
        if not m:
            continue
        indent, key, val = len(m.group(1)), m.group(2), m.group(3)
        if indent == 0:
            if val.strip() == "":
                section = {}
                doc[key] = section
            else:
                doc[key] = scalar(val)
                section = None
        elif section is not None:
            section[key] = scalar(val)
    return doc, True


def as_bool(v) -> bool:
    if isinstance(v, bool):
        return v
    return str(v).strip().lower() in ("true", "yes", "on", "1")


def load_json(p: Path) -> dict:
    try:
        doc = json.loads(p.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return doc if isinstance(doc, dict) else {}


def collapse(v) -> str:
    return " ".join(str(v if v is not None else "").split())


def cell(v) -> str:
    """Table-cell safe: no newlines, no unescaped pipes."""
    return collapse(v).replace("|", r"\|") or "not recorded"


def truncate(text: str, limit: int) -> str:
    text = collapse(text)
    if len(text) <= limit:
        return text
    cut = text[:limit - 3].rstrip()
    space = cut.rfind(" ")
    if space > limit // 2:
        cut = cut[:space].rstrip()
    return cut + "..."


def wrap(text: str, indent: str = "") -> str:
    """Terminal-width prose for the preflight block. Unwrapped, the on-failure
    instructions run off the edge of a narrow terminal and get skimmed."""
    return textwrap.fill(collapse(text), width=78, initial_indent=indent,
                         subsequent_indent=indent + ("  " if indent else ""))


def category_code(f: dict) -> str:
    """Prefer the fingerprint's first segment -- it is the canonical category code and
    is already validated by findings_to_outputs.py -- and fall back to deriving one
    from the category label."""
    head = str(f.get("fingerprint") or "").split("|")[0].strip().lower()
    if CATEGORY_CODE.match(head):
        return head
    m = re.match(r"^([A-Za-z]+\d+)", collapse(f.get("category")))
    return m.group(1).lower() if m else "uncategorised"


def normalised_path(f: dict) -> str:
    """The fingerprint's second segment where it has one -- it is already the normalised
    repo-relative path -- else the first evidence path."""
    parts = [p.strip() for p in str(f.get("fingerprint") or "").split("|")]
    path = parts[1] if len(parts) >= 4 else ""
    if not path:
        for e in f.get("evidence") or []:
            path = collapse(e.get("path"))
            if path:
                break
    path = path.replace("\\", "/")
    while path.startswith("./"):
        path = path[2:]
    # Only a leading separator is stripped, never leading dots: .github/workflows/ci.yml
    # and github/workflows/ci.yml are different files.
    return path.lstrip("/").lower()


def secondary_key(f: dict) -> str:
    """A weaker match key built ONLY from mechanical components: the category code and
    the normalised path, both of which are validated against the repository by
    findings_to_outputs.py.

    The fingerprint's fourth segment is a weakness slug the model writes in prose, and it
    drifts: one run produced third-party-registry-dependency-resolution where the next
    produced third-party-registry-resolution for the identical finding, so the exact
    fingerprint missed and dedupe fell through to creating a second issue. The symbol
    segment drifts too, on any rename.

    This key survives both. It is NOT a substitute for the fingerprint: two findings in
    the same OWASP category against the same file collide on it by design, so a match
    here means "ask the human", never "update this issue".
    """
    return f"{category_code(f)}|{normalised_path(f)}"


def evidence_lines(f: dict) -> list[str]:
    out: list[str] = []
    for e in f.get("evidence") or []:
        path = collapse(e.get("path"))
        if not path:
            continue
        loc = path
        start, end = e.get("start_line"), e.get("end_line")
        if isinstance(start, int):
            loc = f"{path}:{start}"
            if isinstance(end, int) and end > start:
                loc = f"{path}:{start}-{end}"
        bits = [f"`{loc}`"]
        if e.get("symbol"):
            bits.append(f"`{collapse(e['symbol'])}`")
        if e.get("note"):
            bits.append(collapse(e["note"]))
        out.append("- " + " — ".join(bits))
    return out or ["- No evidence location recorded."]


def asvs_label(f: dict) -> str:
    a = f.get("asvs") or {}
    label = f"{collapse(a.get('chapter'))} {collapse(a.get('chapter_name'))}".strip()
    if not label:
        return "not mapped"
    if a.get("requirement_id") and a.get("id_verified"):
        return f"{label} {collapse(a['requirement_id'])}"
    return f"{label} (chapter-level only)"


def cwe_label(f: dict) -> str:
    cwe = collapse(f.get("cwe"))
    if not cwe:
        return "unverified"
    return cwe if f.get("cwe_verified") else f"{cwe} (unverified)"


def cvss_label(f: dict) -> str:
    c = f.get("cvss_v4") or {}
    vector = collapse(c.get("vector"))
    if not vector:
        # "not scored" alone reads as an oversight. Where the finding is banded on
        # something other than CVSS, say which basis and give its argument.
        basis = collapse(f.get("scoring_basis"))
        rationale = collapse(f.get("severity_rationale"))
        if basis and basis != "cvss":
            return f"not CVSS-scorable ({basis})" + (f" — {rationale}" if rationale else "")
        return "not scored"
    score = c.get("base_score")
    return f"{score} — `{vector}`" if score is not None else f"`{vector}`"


def confidence_cell(f: dict, kind: str) -> str:
    """Claim or evidence confidence, falling back to the pre-2.0 single field."""
    value = collapse(f.get(f"{kind}_confidence") or f.get("confidence"))
    reason = collapse(f.get(f"{kind}_confidence_reason") or f.get("confidence_reason"))
    return f"{value} — {reason}" if reason else value


def build_description(f: dict, meta: dict, run_date: str) -> str:
    ctx = f.get("context") or {}
    sha = ((meta.get("git") or {}).get("sha") or "")[:12] or "unknown"

    lines = [
        f"Security review finding **{collapse(f.get('id'))}**, band "
        f"**{collapse(f.get('band'))}**, from the review of `{sha}` on {run_date}.",
        "",
        "| Attribute | Value |",
        "|---|---|",
        f"| Category | {cell(f.get('category'))} |",
        f"| ASVS 5.0 | {cell(asvs_label(f))} |",
        f"| CWE | {cell(cwe_label(f))} |",
        f"| CVSS v4.0 | {cell(cvss_label(f))} |",
        f"| Claim confidence | {cell(confidence_cell(f, 'claim'))} |",
        f"| Evidence confidence | {cell(confidence_cell(f, 'evidence'))} |",
        f"| Fix effort | {cell(EFFORT.get(collapse(f.get('fix_effort')), f.get('fix_effort')))} |",
        f"| Reachability | {cell(ctx.get('reachability'))} |",
        f"| Exposure | {cell(ctx.get('exposure'))} |",
    ]
    for extra in f.get("extra_categories") or []:
        lines.append(f"| Also | {cell(extra)} |")
    if f.get("delta_status"):
        age = f" (first seen {collapse(f['first_seen'])})" if f.get("first_seen") else ""
        lines.append(f"| Review status | {cell(collapse(f['delta_status']) + age)} |")
    if f.get("waived"):
        w = f.get("waiver") or {}
        waived = "{} — waiver expires {}".format(w.get("id") or "waived",
                                                 w.get("expires_on") or "unknown")
        lines.append(f"| Waived | {cell(waived)} |")
    lines += ["", "## What is wrong", "", collapse(f.get("description")) or "Not recorded."]

    exploit = collapse(f.get("exploit_path"))
    if f.get("exploit_path_constructible") is False:
        exploit = (exploit + " " if exploit else "") + (
            "No exploit path could be constructed from the code, which is why this is "
            "recorded as a weakness rather than an exploitable vulnerability.")
    lines += ["", "## Exploit path", "", exploit or "Not recorded."]

    if f.get("preconditions"):
        lines += ["", "## Preconditions", "", collapse(f["preconditions"])]

    lines += [
        "", "## Impact", "", collapse(f.get("impact")) or "Not recorded.",
        "", "## Evidence", "",
    ] + evidence_lines(f) + [
        "", "## Remediation", "", collapse(f.get("remediation")) or "Not recorded.",
        "", "## Verification", "", collapse(f.get("verification")) or "Not recorded.",
        "", "## Priority justification", "",
        collapse(f.get("band_justification")) or "Not recorded.",
        "", "---", "",
        "Filed by the `security-audit` skill. Line numbers were accurate at "
        f"`{sha}` and drift with unrelated edits; the fingerprint below does not.",
        "",
        "Do not delete the comment on the last line. It is how the next review "
        "recognises this issue as the same finding instead of filing a duplicate. It "
        "carries the fingerprint, the finding id and the run date, so the link can be "
        "repaired by hand if the fingerprint itself ever changes.",
        "",
        TRAILER.format(marker=TRAILER_MARKER,
                       fp=collapse(f.get("fingerprint")) or "none",
                       fid=collapse(f.get("id")) or "unknown",
                       run=run_date,
                       key=secondary_key(f)),
    ]
    return "\n".join(lines)


def write_drafts(run_dir: Path, findings: list, wanted: list, include_waived: bool,
                 run_date: str, meta: dict) -> Path:
    """Tracker-agnostic issue drafts, written when the integration is off.

    Same titles, bodies and fingerprint trailers the payloads would carry, in a form
    that can be pasted into Linear, Jira, GitHub Issues or anything else. Keeping the
    trailer matters even for a hand-pasted issue: it is what lets a later enabled run
    recognise the issue as already filed instead of creating a duplicate.
    """
    out = run_dir / "issue-drafts.md"
    lines = [
        "# Issue drafts", "",
        f"Generated from the audit of {run_date}. **Nothing was sent anywhere.**",
        "",
        "Linear integration is off for this repository, so these are drafts rather "
        "than filed issues. Paste them into whichever tracker you use.", "",
        "Keep the HTML comment at the end of each body. It is what lets a later run "
        "with the integration enabled find this issue and update it rather than filing "
        "a second copy of the same finding, and it carries the finding id and run date "
        "so a human can make the same match by eye.", "",
        f"Its marker is the constant `{TRAILER_MARKER}`, which does not change when "
        "this skill is renamed. Readers also accept the older spellings "
        + ", ".join(f"`{m}`" for m in TRAILER_MARKERS if m != TRAILER_MARKER)
        + ".", "",
        "---", "",
    ]
    for f in findings:
        band = collapse(f.get("band"))
        if band not in wanted:
            continue
        if f.get("waived") and not include_waived:
            continue
        lines += [
            f"## [{band}] {collapse(f.get('title'))}", "",
            build_description(f, meta, run_date), "",
            "---", "",
        ]
    write_out(out, "\n".join(lines))
    return out


def build_preflight(team: str | None, project: str | None,
                    labels: list[tuple[str, str]], cfg_path: Path) -> dict:
    """Assertions the orchestrator must check against the workspace before the first
    save_issue call.

    Everything in a payload that names something in Linear -- the team, the project, each
    label -- comes from a config file nobody has validated against the workspace. The
    script has no MCP access and cannot validate it either, so a payload file naming a
    team that does not exist is byte-for-byte as convincing as one naming a team that
    does. That happened: config.yml named the team by a shortened form of its name, the
    workspace team's name was longer, nine payloads were written against the wrong name and the
    script printed a success line. The error would first have surfaced at save_issue,
    after operator confirmation, halfway through the loop.

    Naming the checks here moves that failure to before the first write, where it costs a
    config edit rather than a partly-filed backlog.
    """
    checks: list[dict] = []

    if team:
        checks.append({
            "id": "team",
            "assert": f'A team named exactly "{team}" exists in the workspace.',
            "tool": "list_teams",
            "arguments": {},
            "expect": team,
            "source": f"linear.team in {cfg_path}",
            "on_failure": "Stop before creating anything. Report the teams that do "
                          "exist, and ask the operator which one is meant. Fix "
                          "linear.team in the config and re-run this script -- do not "
                          "substitute a team name in the payloads by hand, because the "
                          "config is what the next run will read.",
        })
    else:
        checks.append({
            "id": "team",
            "assert": "linear.team is set in the config.",
            "tool": "list_teams",
            "arguments": {},
            "expect": None,
            "source": f"linear.team in {cfg_path}",
            "on_failure": "save_issue cannot create an issue without a team. Resolve "
                          "one with list_teams, add it to the config, re-run.",
        })

    if project:
        checks.append({
            "id": "project",
            "assert": f'A project named exactly "{project}" exists'
                      + (f' in team "{team}".' if team else "."),
            "tool": "list_projects",
            "arguments": {"team": team} if team else {},
            "expect": project,
            "source": f"linear.project in {cfg_path}",
            "on_failure": "Either correct linear.project or remove it -- the project is "
                          "optional, and filing against the team alone is better than "
                          "failing every save_issue on a name that does not resolve.",
        })

    for name, source in labels:
        checks.append({
            "id": f"label:{name}",
            "assert": f'An issue label named exactly "{name}" exists.',
            "tool": "list_issue_labels",
            "arguments": {"team": team} if team else {},
            "expect": name,
            "source": source,
            "on_failure": "Create it with create_issue_label, passing teamId where the "
                          "workspace scopes labels to teams. save_issue does not create "
                          "labels implicitly. If a label with a similar name already "
                          "exists -- the same scheme under this skill's previous name, "
                          "for instance -- ask the operator before adding a parallel "
                          "one, and prefer re-pointing linear.label_prefix at what the "
                          "workspace already uses.",
        })

    return {
        "must_pass_before_first_save_issue": True,
        "verified_by_this_script": False,
        "why": "Every name below came from the config file and none of it has been "
               "checked against Linear. This script has no MCP access. A payload file "
               "that names a team, project or label which does not exist looks exactly "
               "like one that names things which do, and the mismatch surfaces at "
               "save_issue time -- after the operator has approved the run.",
        "checks": checks,
    }


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("run_dir")
    ap.add_argument("--config", default=None,
                    help="Repo config (default: <run_dir>/../config.yml)")
    ap.add_argument("--bands", default="P0,P1",
                    help="Comma-separated bands to file (default: P0,P1)")
    ap.add_argument("--include-waived", action="store_true",
                    help="Also build payloads for waived findings (default: off)")
    ap.add_argument("--no-drafts", action="store_true",
                    help="When the integration is off, do not write issue-drafts.md")
    args = ap.parse_args()

    run_dir = Path(args.run_dir).resolve()
    src = run_dir / "findings.json"
    if not src.exists():
        print(f"missing {src}")
        return 2

    wanted = [b for b in (t.strip().upper() for t in args.bands.split(",")) if b in BANDS]
    unknown = [t.strip() for t in args.bands.split(",")
               if t.strip() and t.strip().upper() not in BANDS]
    if unknown:
        print(f"ignoring unrecognised band(s): {', '.join(unknown)}")
    if not wanted:
        print(f"no valid band selected from {args.bands!r} -- expected any of "
              f"{', '.join(BANDS)}")
        return 2

    cfg_path = Path(args.config).resolve() if args.config else run_dir.parent / "config.yml"
    cfg, cfg_found = parse_config(cfg_path)
    linear = cfg.get("linear") if isinstance(cfg.get("linear"), dict) else {}
    out_path = run_dir / "linear-payloads.json"

    try:
        data = json.loads(src.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise InputUnusable(f"{src} could not be read as JSON ({type(exc).__name__}: "
                            f"{exc})") from exc
    findings = data.get("findings") if isinstance(data, dict) else None
    if findings is None and isinstance(data, dict):
        findings = []
    if not isinstance(findings, list) or not all(isinstance(f, dict) for f in findings):
        raise InputUnusable(f"{src}: 'findings' must be a list of objects")
    meta = load_json(run_dir / "run-metadata.json")
    # The run directory is named YYYY-MM-DD. The date now travels inside the trailer and
    # is read back with a dated pattern, so anything not of that shape has to fall back
    # to today rather than be written into an issue body unparseable.
    run_date = "-".join(run_dir.name.split("-")[:3])
    if not RUN_DATE.match(run_date):
        run_date = datetime.now().strftime("%Y-%m-%d")

    if not cfg_found or not as_bool(linear.get("enabled")):
        why = (f"no config file at {cfg_path}" if not cfg_found
               else "linear.enabled is not true in " + str(cfg_path))
        # Remove a payload file left by an earlier enabled run so the orchestrator
        # cannot act on stale payloads for a repo where the integration is now off.
        stale = ""
        if out_path.exists():
            try:
                out_path.unlink()
            except OSError as exc:
                # Left in place, a stale payload file is one the orchestrator could
                # act on for a repository where the integration is now off.
                raise WriteFailed(f"could not remove stale {out_path}: {exc}") from exc
            stale = f" Removed stale {out_path.name}."

        # Being disabled is not a reason to produce nothing. On the first real run
        # the phase was skipped in silence and the operator then wrote the backlog
        # entries out by hand from the findings report. The drafts file is local,
        # writes to nothing external, and turns that transcription into a paste.
        n_scope = sum(1 for f in findings
                      if collapse(f.get("band")) in wanted
                      and not (f.get("waived") and not args.include_waived))
        drafts_note = ""
        if n_scope and not args.no_drafts:
            drafts = write_drafts(run_dir, findings, wanted, args.include_waived,
                                  run_date, meta)
            drafts_note = (f"\nWrote {drafts.name}: {n_scope} finding(s) in "
                           f"{'/'.join(wanted)} formatted as issues you can paste "
                           "into any tracker. Nothing was sent.")

        print(f"Linear integration is OFF ({why}).{stale}\n"
              f"{n_scope} finding(s) in {'/'.join(wanted)} would have been filed."
              f"{drafts_note}\n"
              "REPORT THIS TO THE OPERATOR -- a skipped phase that says nothing is "
              "indistinguishable from a phase that found nothing.\n"
              "To enable: commit security-audit/config.yml with linear.enabled: true "
              "and a linear.team. See references/linear-integration.md.")
        return 0

    team = collapse(linear.get("team")) or None
    project = collapse(linear.get("project")) or None
    prefix = collapse(linear.get("label_prefix")) or DEFAULT_LABEL_PREFIX
    # Repo-wide labels that every issue must carry regardless of this skill's own
    # scheme -- a routing or ownership label the project already relies on. Without
    # this the prefix-derived labels are the only ones applied, and an issue that a
    # saved view filters on that label would never appear in it.
    extra = linear.get("extra_labels")
    if isinstance(extra, str):
        extra = [t.strip() for t in extra.strip("[]").split(",")]
    extra_labels = [collapse(x) for x in (extra or []) if collapse(x)]

    payloads: list[dict] = []
    searches: list[dict] = []
    dedupe: dict[str, str] = {}
    secondary: dict[str, list[str]] = {}
    excluded: list[dict] = []
    by_band: dict[str, int] = {}
    label_sources: dict[str, str] = {}

    for f in findings:
        band = collapse(f.get("band"))
        fid = collapse(f.get("id"))
        fp = collapse(f.get("fingerprint"))
        key = secondary_key(f)
        if band not in wanted:
            excluded.append({"id": fid, "band": band, "reason": "band out of scope"})
            continue
        if f.get("waived") and not args.include_waived:
            excluded.append({"id": fid, "band": band, "reason": "waived"})
            continue

        payload: dict = {"title": truncate(f"[{band}] {collapse(f.get('title'))}",
                                          TITLE_LIMIT)}
        if team:
            payload["team"] = team
        if project:
            payload["project"] = project
        derived = [prefix, f"{prefix}/{band}", f"{prefix}/{category_code(f)}"]
        payload["labels"] = derived + [x for x in extra_labels
                                       if x not in (prefix, f"{prefix}/{band}")]
        payload["priority"] = PRIORITY[band]
        payload["description"] = build_description(f, meta, run_date)
        payload["_fingerprint"] = fp
        payload["_secondary_key"] = key
        payload["_finding_id"] = fid
        payloads.append(payload)

        for name in derived:
            label_sources.setdefault(name, f"linear.label_prefix ({prefix}) in "
                                           f"{cfg_path}")
        for name in extra_labels:
            label_sources.setdefault(name, f"linear.extra_labels in {cfg_path}")

        dedupe[fp] = fid
        secondary.setdefault(key, []).append(fid)
        by_band[band] = by_band.get(band, 0) + 1

        fields = ["id", "identifier", "title", "state", "url", "description"]
        # Search on the fingerprint alone. Filtering by label as well would miss an
        # issue whose labels a human has since edited, which would file a duplicate.
        query: dict = {"query": fp, "limit": 10, "fields": fields}
        if team:
            query["team"] = team
        query["_fingerprint"] = fp
        query["_finding_id"] = fid
        # Second, weaker query, to be run ONLY when the first returns no match. It is a
        # complete list_issues argument object with no underscore keys of its own.
        fallback: dict = {"query": key, "limit": 20, "fields": fields}
        if team:
            fallback["team"] = team
        query["_fallback"] = fallback
        query["_fallback_rule"] = ("Human confirmation required. A hit here shares only "
                                   "the category code and the file with this finding, "
                                   "which two different findings can legitimately do. "
                                   "Show it to the operator and ask whether it is the "
                                   "same weakness. Never update an issue on this match "
                                   "alone.")
        searches.append(query)

    doc = {
        "schema_version": "1.1",
        "generated": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "run_dir": str(run_dir),
        "run_date": run_date,
        "git_sha": (meta.get("git") or {}).get("sha"),
        "mode": meta.get("mode"),
        "skill_version": meta.get("skill_version"),
        "config_file": str(cfg_path),
        "linear": {"team": team, "project": project, "label_prefix": prefix},
        "bands_in_scope": wanted,
        "include_waived": bool(args.include_waived),
        "counts": {
            "payloads": len(payloads),
            "by_band": {b: by_band.get(b, 0) for b in BANDS},
            "findings_total": len(findings),
            "excluded_band": sum(1 for e in excluded if e["reason"] == "band out of scope"),
            "excluded_waived": sum(1 for e in excluded if e["reason"] == "waived"),
        },
        "protocol": {
            "sent": False,
            "strip_before_save_issue": ["_fingerprint", "_secondary_key", "_finding_id",
                                        "_fallback", "_fallback_rule"],
            "strip_rule": "Strip every key beginning with an underscore. They are "
                          "sidecar data for matching and are not save_issue parameters.",
            "trailer_marker": TRAILER_MARKER,
            "trailer_markers_accepted": list(TRAILER_MARKERS),
            "trailer_format": TRAILER_FORMAT,
            "trailer_pattern": TRAILER_PATTERN,
            "trailer_field_patterns": TRAILER_FIELD_PATTERNS,
            "trailer_rule": "Match on every marker in trailer_markers_accepted, not on "
                            "this skill's current name. The marker was derived from that "
                            "name until this version, and the rename from security-review "
                            "silently invalidated every trailer already in the tracker. "
                            "Issues filed under an older spelling are matched by the "
                            "same protocol and are migrated to the stable marker the "
                            "next time their description is refreshed.",
            "secondary_key_rule": "A weaker fallback, built only from the category code "
                                  "and the normalised path, for when the model-authored "
                                  "slug in the fingerprint has drifted between runs. "
                                  "Two findings sharing a category and a file collide "
                                  "on it, so a match here requires human confirmation "
                                  "and is NEVER grounds for an automatic update. Run it "
                                  "only after the exact fingerprint search misses.",
            "labels_replace_full_set": "save_issue replaces an issue's entire label "
                                       "set. When updating an existing issue, merge "
                                       "these labels with the ones already on it or "
                                       "omit labels entirely.",
            "reference": "references/linear-integration.md",
        },
        "preflight": build_preflight(team, project, list(label_sources.items()),
                                     cfg_path),
        # Every label the payloads actually reference, in the order they first appear.
        # Bands with no findings are not listed: creating a label nothing carries is
        # clutter, and the preflight is meant to assert exactly what will be used.
        "required_labels": list(label_sources),
        "payloads": payloads,
        "dedupe_index": dedupe,
        "secondary_index": secondary,
        "secondary_key_collisions": {k: v for k, v in secondary.items() if len(v) > 1},
        "search_queries": searches,
        "excluded": excluded,
        "warnings": [],
    }
    for k, ids in doc["secondary_key_collisions"].items():
        doc["warnings"].append(
            f"secondary key {k!r} covers {len(ids)} findings in this run "
            f"({', '.join(ids)}), so a fallback match on it is ambiguous even before "
            "any issue already in the tracker is considered. Confirm with the operator "
            "rather than updating anything on that key.")
    if not team:
        doc["warnings"].append(
            "linear.team is not set in the config. save_issue cannot create an issue "
            "without a team -- resolve one with list_teams and add it to the config "
            "before creating anything.")

    write_out(out_path, json.dumps(doc, indent=2) + "\n")

    print(json.dumps({k: doc[k] for k in
                      ("linear", "bands_in_scope", "include_waived", "counts",
                       "warnings")}, indent=2))
    print(f"\nWrote {out_path.name}: {len(payloads)} payload(s) "
          f"({', '.join(f'{b} {by_band.get(b, 0)}' for b in wanted)}).")

    # Printed rather than left in the JSON, because the failure this catches is one where
    # the file looks complete. An operator reading only stdout must still see that the
    # team and label names in it are unverified claims about the workspace.
    checks = doc["preflight"]["checks"]
    rule = "=" * 78
    print(f"\n{rule}\nPREFLIGHT -- {len(checks)} assertion(s) to verify BEFORE the first "
          f"save_issue\n{rule}")
    print(wrap(doc["preflight"]["why"]))
    seen: set[str] = set()
    for c in checks:
        args = f" {json.dumps(c['arguments'])}" if c["arguments"] else ""
        print(f"\n  [{c['id']}] {c['assert']}")
        print(f"    call: {c['tool']}{args}")
        print(f"    from: {c['source']}")
        # Every label check shares one remedy. Printing it once per label buries the
        # list of labels, which is the part that has to be read.
        if c["on_failure"] in seen:
            print("    fails: as above.")
        else:
            print(wrap(f"fails: {c['on_failure']}", indent="    "))
            seen.add(c["on_failure"])
    print(f"{rule}")

    print("\nNothing has been sent to Linear, and nothing in this file has been checked "
          "against the workspace. This script only builds payloads; the orchestrator "
          "must run the preflight above, confirm with the operator, then dedupe against "
          "existing issues by trailer before calling save_issue. See "
          "references/linear-integration.md.")
    for w in doc["warnings"]:
        print(f"WARNING: {w}")
    return 0


def _guarded_main() -> int:
    """Exit 130 on Ctrl-C and 70 on anything unexpected, never a bare traceback that an
    orchestrator might read as a result. SystemExit (argparse, explicit exits) passes."""
    try:
        return main()
    except InputUnusable as exc:
        print(f"{SCRIPT}: {exc}. Nothing was written.", file=sys.stderr)
        return 1
    except WriteFailed as exc:
        print(f"{SCRIPT}: {exc}.", file=sys.stderr)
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
