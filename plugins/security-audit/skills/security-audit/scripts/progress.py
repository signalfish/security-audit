#!/usr/bin/env python3
"""Record and report where a security-audit run has got to, in plain language.

A full run takes about 100 minutes (CHANGELOG 2.6.0, run 2), and until this script the
operator saw nothing between phases: a long silence during the control review reads the
same as a stalled session, and the only way to tell them apart was to ask. This script
gives the orchestrator one line to relay at every phase boundary, and a way to answer
"how far along is it?" without guessing.

It records; it never decides. Nothing in the audit reads progress.json to choose what to
do next, so a missing or damaged progress file can never change a result -- it can only
make the run quieter.

Three uses:

    progress.py <run_dir> --phase <id> --state start|done|skipped|failed [--note TEXT]
        Appends an event (UTC timestamp) to <run_dir>/progress.json, re-renders
        <run_dir>/progress.md, and prints ONE status line to relay to the user verbatim:
            Phase 6 of 12 — control review: started. Elapsed 18 min. Units 0 of 23 complete.

    progress.py <run_dir> --show
        Prints the same one-line status without recording anything. During the control
        review it reads plan.json and counts the units whose output file exists with
        real content (40 characters or more after stripping whitespace -- the rule
        plan_run.py uses for --resume), and names the current wave.

    progress.py <run_dir> --estimate
        Reads plan.json and prints a rough time and token range for the units still to
        run, with the measurement it is based on. Printed before the expensive phase so
        the operator can decide whether to start it now. No dollar figure: the price
        per token is not the skill's to know, and run 2's own dollar range was wide.

The phases, in order:
    preflight, init, inventory, prior-run-recheck, threat-model, control-review,
    findings, risk-and-delta, self-verification, summary, issue-sync, publish

The run directory does not exist until `init` has run, so the preflight phase is
recorded after the fact, once it does.

A damaged progress.json is moved aside to progress.json.corrupt-<timestamp> and a fresh
one is started; the status line says so. --show never moves anything.

Exit codes:
    0    recorded and/or reported
    2    bad arguments -- unknown phase id (the valid list is printed), --phase without
         --state, or the run directory does not exist
    3    --estimate only: plan.json is missing or unreadable, so there is nothing to
         estimate from. Run plan_run.py first
    4    the progress files could not be written (permissions, disk). The audit itself is
         unaffected; carry on and tell the user that progress is not being recorded
    70   internal error -- a defect in this script, not a finding about the repository
    130  interrupted
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import traceback
from datetime import datetime, timezone
from pathlib import Path

SCRIPT = "progress.py"

PROGRESS_JSON = "progress.json"
PROGRESS_MD = "progress.md"
PLAN_JSON = "plan.json"
SCHEMA_VERSION = 1

PHASES = (
    ("preflight", "preflight checks"),
    ("init", "run setup"),
    ("inventory", "inventory"),
    ("prior-run-recheck", "prior-run recheck"),
    ("threat-model", "threat model"),
    ("control-review", "control review"),
    ("findings", "findings"),
    ("risk-and-delta", "risk and delta"),
    ("self-verification", "self-verification"),
    ("summary", "summary"),
    ("issue-sync", "issue sync"),
    ("publish", "publish"),
)
PHASE_IDS = tuple(p for p, _ in PHASES)
PHASE_LABEL = dict(PHASES)
CONTROL_REVIEW = "control-review"

STATES = ("start", "done", "skipped", "failed")
TERMINAL = ("done", "skipped", "failed")
STATE_WORDS = {"start": "started", "done": "done", "skipped": "skipped",
               "failed": "failed"}

# The same rule as plan_run.py's _has_content: a subagent that failed partway can leave
# a whitespace-only stub, and counting that as complete would report work as done
# that was never done.
MIN_CONTENT = 40

# Measured in run 2 (CHANGELOG 2.6.0): every subagent reported its own token total.
#   opus    8 units / 1.72M  -> about 215k per unit
#   sonnet 10 units / 1.98M  -> about 198k per unit
#   haiku   7 units / 0.60M  -> about  86k per unit
# About 100 minutes of wall clock for 25 units at concurrency 2, i.e. 13 waves at
# roughly 8 minutes each.
TOKENS_PER_UNIT = {"opus": 215_000, "sonnet": 198_000, "haiku": 86_000}
UNKNOWN_TIER_RATE = "sonnet"
TOKEN_RANGE = (0.6, 1.6)
MINUTES_PER_WAVE = 8
MINUTES_PER_WAVE_RANGE = (5, 15)


class WriteFailure(Exception):
    """The progress files could not be written. Exit 4, never a traceback."""


# --------------------------------------------------------------------------- time

def now_utc() -> datetime:
    return datetime.now(timezone.utc)


def iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_iso(text) -> datetime | None:
    if not isinstance(text, str):
        return None
    try:
        dt = datetime.strptime(text, "%Y-%m-%dT%H:%M:%SZ")
    except ValueError:
        return None
    return dt.replace(tzinfo=timezone.utc)


def minutes_text(seconds: float) -> str:
    minutes = int(max(seconds, 0) // 60)
    if minutes < 1:
        return "under 1 min"
    if minutes < 60:
        return f"{minutes} min"
    hours, rest = divmod(minutes, 60)
    return f"{hours} h {rest} min" if rest else f"{hours} h"


# --------------------------------------------------------------------------- storage

def empty_log() -> dict:
    return {"schema_version": SCHEMA_VERSION, "events": []}


def valid_event(ev) -> bool:
    return (isinstance(ev, dict) and ev.get("phase") in PHASE_IDS
            and ev.get("state") in STATES and parse_iso(ev.get("at")) is not None)


def read_log(run_dir: Path) -> tuple[dict | None, str | None]:
    """Return (log, problem). log is None when the file exists but cannot be used."""
    path = run_dir / PROGRESS_JSON
    if not path.exists():
        return empty_log(), None
    try:
        doc = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        return None, f"{type(exc).__name__}: {exc}"
    if not isinstance(doc, dict) or not isinstance(doc.get("events"), list):
        return None, "not a progress log (no 'events' list)"
    # Individual damaged entries are dropped rather than condemning the whole file:
    # the rest of the record is still true.
    doc["events"] = [ev for ev in doc["events"] if valid_event(ev)]
    return doc, None


def set_aside(run_dir: Path) -> str:
    """Move a damaged progress.json out of the way. Returns the new name."""
    src = run_dir / PROGRESS_JSON
    stamp = now_utc().strftime("%Y%m%dT%H%M%SZ")
    dest = run_dir / f"{PROGRESS_JSON}.corrupt-{stamp}"
    n = 1
    while dest.exists():
        n += 1
        dest = run_dir / f"{PROGRESS_JSON}.corrupt-{stamp}-{n}"
    try:
        os.replace(src, dest)
    except OSError as exc:
        raise WriteFailure(f"could not move the damaged {src} aside: {exc}") from exc
    return dest.name


def write_atomic(path: Path, text: str) -> None:
    tmp = path.with_name(path.name + ".tmp")
    try:
        tmp.write_text(text, encoding="utf-8")
        os.replace(tmp, path)
    except OSError as exc:
        try:
            tmp.unlink()
        except OSError:
            pass
        raise WriteFailure(f"could not write {path}: {exc}") from exc


# --------------------------------------------------------------------------- state

def phase_table(events: list[dict]) -> dict[str, dict]:
    """Per phase: state, start, end, notes. The latest start opens a phase again, so a
    phase that failed and was retried shows the retry."""
    table = {p: {"state": None, "start": None, "end": None, "notes": []}
             for p in PHASE_IDS}
    for ev in events:
        row = table[ev["phase"]]
        at = parse_iso(ev["at"])
        if ev["state"] == "start":
            row.update(state="start", start=at, end=None)
        else:
            row.update(state=ev["state"], end=at)
        note = ev.get("note")
        if isinstance(note, str) and note.strip():
            row["notes"].append(note.strip())
    return table


def load_plan(run_dir: Path) -> tuple[dict | None, str | None]:
    path = run_dir / PLAN_JSON
    if not path.is_file():
        return None, f"{path} does not exist"
    try:
        doc = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        return None, f"{path} could not be read ({type(exc).__name__}: {exc})"
    if not isinstance(doc, dict):
        return None, f"{path} is not a plan (expected a JSON object)"
    return doc, None


def _units(seq) -> list[dict]:
    return [u for u in (seq if isinstance(seq, list) else [])
            if isinstance(u, dict) and isinstance(u.get("id"), str)]


def plan_units(plan: dict) -> list[dict]:
    """Every unit in the plan, complete or not. plan.json lists them all under `units`;
    `waves` holds only those that were pending when it was planned."""
    units = _units(plan.get("units"))
    if units:
        return units
    seen: dict[str, dict] = {}
    for wave in plan.get("waves") if isinstance(plan.get("waves"), list) else []:
        for u in _units(wave.get("units") if isinstance(wave, dict) else None):
            seen.setdefault(u["id"], u)
    return list(seen.values())


def plan_waves(plan: dict) -> list[list[dict]]:
    waves = plan.get("waves") if isinstance(plan.get("waves"), list) else []
    return [_units(w.get("units")) for w in waves if isinstance(w, dict)]


def unit_complete(run_dir: Path, unit: dict) -> bool:
    rel = unit.get("output_file")
    if not isinstance(rel, str) or not rel.strip():
        return False
    path = (run_dir / rel).resolve()
    try:
        path.relative_to(run_dir.resolve())
    except ValueError:
        return False  # a plan naming a file outside the run directory proves nothing
    try:
        return len(path.read_text(encoding="utf-8", errors="replace").strip()) >= MIN_CONTENT
    except OSError:
        return False


def unit_progress(run_dir: Path) -> str | None:
    """'Units 4 of 23 complete, wave 3 of 12.' or None when there is no usable plan."""
    plan, _problem = load_plan(run_dir)
    if plan is None:
        return None
    units = plan_units(plan)
    if not units:
        return None
    done_ids = {u["id"] for u in units if unit_complete(run_dir, u)}
    text = f"Units {len(done_ids)} of {len(units)} complete"
    waves = [w for w in plan_waves(plan) if w]
    if waves:
        current = next((i for i, w in enumerate(waves, start=1)
                        if any(u["id"] not in done_ids for u in w)), None)
        if current is None:
            text += f", all {len(waves)} waves done"
        else:
            text += f", wave {current} of {len(waves)}"
    return text + "."


def status_line(run_dir: Path, events: list[dict], at: datetime,
                just_recorded: bool = False) -> str:
    if not events:
        return "No phase has been recorded for this run yet."
    table = phase_table(events)
    last = events[-1]
    phase = last["phase"]
    row = table[phase]
    index = PHASE_IDS.index(phase) + 1
    word = "in progress" if row["state"] == "start" else STATE_WORDS[row["state"]]
    if just_recorded and last["state"] == "start":
        word = "started"
    note = last.get("note")
    note_text = f" ({note.strip()})" if isinstance(note, str) and note.strip() else ""

    first = min(parse_iso(e["at"]) for e in events)
    finished = phase == PHASE_IDS[-1] and row["state"] in TERMINAL
    end = parse_iso(last["at"]) if finished else at
    parts = [f"Phase {index} of {len(PHASE_IDS)} — {PHASE_LABEL[phase]}: {word}{note_text}."]
    parts.append(f"{'Finished in' if finished else 'Elapsed'} {minutes_text((end - first).total_seconds())}.")

    if phase == CONTROL_REVIEW:
        units = unit_progress(run_dir)
        if units:
            parts.append(units)
    if row["state"] in ("done", "skipped") and not finished:
        nxt = next((p for p in PHASE_IDS[index:] if table[p]["state"] is None), None)
        if nxt:
            parts.append(f"Next: {PHASE_LABEL[nxt]}.")
    return " ".join(parts)


def render_md(run_dir: Path, events: list[dict], at: datetime) -> str:
    table = phase_table(events)

    def cell(dt):
        return dt.strftime("%Y-%m-%d %H:%M") if dt else ""

    def esc(text: str) -> str:
        return " ".join(text.replace("|", "\\|").split())

    state_text = {None: "not started", "start": "in progress", "done": "done",
                  "skipped": "skipped", "failed": "FAILED"}
    lines = [
        "# Run progress",
        "",
        f"Run `{run_dir.name}`. Times are UTC. Updated {cell(at)}.",
        "",
        status_line(run_dir, events, at),
        "",
        "| # | Phase | State | Started | Ended | Duration | Notes |",
        "|---|---|---|---|---|---|---|",
    ]
    for i, (pid, label) in enumerate(PHASES, start=1):
        row = table[pid]
        duration = ""
        if row["start"] and row["end"]:
            duration = minutes_text((row["end"] - row["start"]).total_seconds())
        elif row["start"] and row["state"] == "start":
            duration = minutes_text((at - row["start"]).total_seconds()) + " so far"
        lines.append(f"| {i} | {label} | {state_text[row['state']]} | {cell(row['start'])} "
                     f"| {cell(row['end'])} | {duration} | "
                     f"{esc('; '.join(row['notes']))} |")
    lines += ["", "Written by `scripts/progress.py`. It records the run; nothing in the "
              "audit reads it to decide anything.", ""]
    return "\n".join(lines)


# --------------------------------------------------------------------------- estimate

def plural(n: int, word: str) -> str:
    return f"{n} {word}" + ("" if n == 1 else "s")


def tokens_text(n: float) -> str:
    if n >= 1_000_000:
        return f"{n / 1_000_000:.1f}M"
    return f"{int(round(n / 1000))}k"


def estimate(run_dir: Path) -> tuple[int, str]:
    plan, problem = load_plan(run_dir)
    if plan is None:
        return 3, (f"{SCRIPT}: cannot estimate: {problem}. Run plan_run.py first; "
                   "the estimate is computed from its plan.")
    units = plan_units(plan)
    pending = [u for u in units if not unit_complete(run_dir, u)]
    pending_ids = {u["id"] for u in pending}
    waves = [w for w in plan_waves(plan) if any(u["id"] in pending_ids for u in w)]
    n_waves = len(waves)
    if pending and not n_waves:
        # A plan without waves: fall back to the concurrency it records.
        conc = plan.get("concurrency")
        conc = conc if isinstance(conc, int) and conc > 0 else 2
        n_waves = -(-len(pending) // conc)

    by_tier: dict[str, int] = {}
    unknown = 0
    total = 0.0
    for u in pending:
        tier = u.get("tier")
        if tier not in TOKENS_PER_UNIT:
            unknown += 1
            tier_key = UNKNOWN_TIER_RATE
        else:
            tier_key = tier
        by_tier[tier_key] = by_tier.get(tier_key, 0) + 1
        total += TOKENS_PER_UNIT[tier_key]

    done = len(units) - len(pending)
    if not pending:
        return 0, (f"Rough estimate: nothing left to run -- all {len(units)} control-review "
                   "units in plan.json already have output.")

    lo, hi = total * TOKEN_RANGE[0], total * TOKEN_RANGE[1]
    t_mid = n_waves * MINUTES_PER_WAVE
    t_lo, t_hi = n_waves * MINUTES_PER_WAVE_RANGE[0], n_waves * MINUTES_PER_WAVE_RANGE[1]
    tiers = ", ".join(f"{by_tier[t]} {t}" for t in ("opus", "sonnet", "haiku") if t in by_tier)
    lines = [
        f"Rough estimate for the control review: about {minutes_text(t_mid * 60)} "
        f"(rough range {minutes_text(t_lo * 60)} to {minutes_text(t_hi * 60)}) and about "
        f"{tokens_text(total)} tokens (rough range {tokens_text(lo)} to {tokens_text(hi)}), "
        f"for {plural(len(pending), 'unit')} in {plural(n_waves, 'wave')}"
        + (f" ({done} already complete)" if done else "") + ".",
        f"Units still to run by model tier: {tiers}.",
        "This is a rough range, not a quote. Basis: one measured run (CHANGELOG 2.6.0, "
        "run 2) -- about 215k tokens per opus unit, 198k per sonnet unit and 86k per "
        "haiku unit, and about 100 minutes for 25 units at concurrency 2 (roughly 8 "
        "minutes per wave, 5 to 15 here). Repository size moves both numbers.",
    ]
    if unknown:
        lines.append(f"{unknown} unit(s) name no known tier and were counted at the "
                     f"{UNKNOWN_TIER_RATE} rate.")
    return 0, "\n".join(lines)


# --------------------------------------------------------------------------- main

def main() -> int:
    ap = argparse.ArgumentParser(
        description="Record and report a security-audit run's progress in plain language.",
        epilog="Phases, in order: " + ", ".join(PHASE_IDS))
    ap.add_argument("run_dir", help="the run directory init_review.py created")
    mode = ap.add_mutually_exclusive_group(required=True)
    mode.add_argument("--phase", help="record an event for this phase")
    mode.add_argument("--show", action="store_true",
                      help="print the current one-line status; record nothing")
    mode.add_argument("--estimate", action="store_true",
                      help="print a rough time and token range for the control review")
    ap.add_argument("--state", choices=STATES, help="with --phase: what happened")
    ap.add_argument("--note", default=None, help="with --phase: a short note")
    args = ap.parse_args()

    if args.phase is not None:
        if args.phase not in PHASE_IDS:
            print(f"{SCRIPT}: unknown phase {args.phase!r}. Valid phases, in order: "
                  f"{', '.join(PHASE_IDS)}", file=sys.stderr)
            return 2
        if args.state is None:
            print(f"{SCRIPT}: --phase needs --state ({'|'.join(STATES)})", file=sys.stderr)
            return 2
    elif args.state is not None or args.note is not None:
        print(f"{SCRIPT}: --state and --note go with --phase", file=sys.stderr)
        return 2

    run_dir = Path(args.run_dir)
    if not run_dir.is_dir():
        print(f"{SCRIPT}: run directory {run_dir} does not exist. It is created by "
              "init_review.py; pass the run_dir that script printed.", file=sys.stderr)
        return 2

    if args.estimate:
        code, text = estimate(run_dir)
        print(text, file=sys.stdout if code == 0 else sys.stderr)
        return code

    log, problem = read_log(run_dir)
    at = now_utc()

    if args.show:
        if log is None:
            print(f"Progress could not be read ({run_dir / PROGRESS_JSON} is damaged: "
                  f"{problem}); it will be set aside when the next phase is recorded.")
            return 0
        print(status_line(run_dir, log["events"], at))
        return 0

    try:
        prefix = ""
        if log is None:
            moved = set_aside(run_dir)
            prefix = (f"Progress file was damaged and has been set aside as {moved}; "
                      "starting a fresh record. ")
            log = empty_log()
        event = {"at": iso(at), "phase": args.phase, "state": args.state}
        if args.note and args.note.strip():
            event["note"] = " ".join(args.note.split())
        log["schema_version"] = SCHEMA_VERSION
        log["events"].append(event)
        write_atomic(run_dir / PROGRESS_JSON, json.dumps(log, indent=2) + "\n")
        write_atomic(run_dir / PROGRESS_MD, render_md(run_dir, log["events"], at))
    except WriteFailure as exc:
        print(f"{SCRIPT}: {exc}. Progress is not being recorded; the audit itself is "
              "unaffected.", file=sys.stderr)
        return 4
    print(prefix + status_line(run_dir, log["events"], at, just_recorded=True))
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
