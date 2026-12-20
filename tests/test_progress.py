"""progress.py -- what the operator is told during a run that takes about 100 minutes.

Before it, the user saw nothing between phases, and a long silence in the control
review reads exactly like a stalled session. The line it prints is relayed verbatim to
someone who may not be technical, so its wording and numbers are the contract.
"""
from __future__ import annotations

import unittest
from datetime import datetime, timedelta, timezone

from support import SkillTestCase, load_script, read_json, run_script, write_json

SCRIPT = "progress.py"


def unit(uid, tier):
    return {"id": uid, "tier": tier, "output_file": f"03-control-review/{uid}.md",
            "agent": "x", "weight": 1}


class ProgressTestCase(SkillTestCase):

    def setUp(self):
        super().setUp()
        self.run_dir = self.tmp / "security-audit" / "2026-12-08"
        self.run_dir.mkdir(parents=True)

    def progress(self, *args, expect=0):
        result = run_script(SCRIPT, self.run_dir, *args)
        self.assertEqual(result.returncode, expect,
                         f"STDOUT:\n{result.stdout}\nSTDERR:\n{result.stderr}")
        return result

    def record(self, phase, state, *extra):
        return self.progress("--phase", phase, "--state", state, *extra).stdout.strip()

    def write_plan(self, tiers=("opus", "sonnet", "haiku", "sonnet"), concurrency=2):
        units = [unit(f"U{i}", t) for i, t in enumerate(tiers, start=1)]
        waves = [units[i:i + concurrency] for i in range(0, len(units), concurrency)]
        write_json(self.run_dir / "plan.json", {
            "concurrency": concurrency, "units": units,
            "waves": [{"wave": n, "units": w} for n, w in enumerate(waves, start=1)],
            "complete": [], "totals": {"units": len(units), "waves": len(waves)}})
        return units

    def finish(self, uid, text="x" * 60):
        path = self.run_dir / "03-control-review" / f"{uid}.md"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")


class Recording(ProgressTestCase):

    def test_a_recorded_phase_prints_one_relayable_line(self):
        """The orchestrator relays stdout verbatim. More than one line, or a line that
        names the phase by its id rather than in words, is noise to a non-technical
        reader and gets paraphrased -- which is where numbers start drifting."""
        out = self.record("threat-model", "start")
        self.assertEqual(len(out.splitlines()), 1, out)
        self.assertTrue(out.startswith("Phase 5 of 12 — threat model: started."), out)
        self.assertIn("Elapsed", out)

    def test_events_are_appended_and_the_table_is_rendered(self):
        """progress.json is the record and progress.md the human view of it. An event
        that replaced the previous one, or a table that lagged the record, would show
        a resumed run as starting from scratch."""
        self.record("init", "done")
        self.record("inventory", "start")
        self.record("inventory", "done", "--note", "142 routes")
        events = read_json(self.run_dir / "progress.json")["events"]
        self.assertEqual([(e["phase"], e["state"]) for e in events],
                         [("init", "done"), ("inventory", "start"), ("inventory", "done")])
        self.assertTrue(all(e["at"].endswith("Z") for e in events))
        md = (self.run_dir / "progress.md").read_text(encoding="utf-8")
        self.assertIn("| 3 | inventory | done |", md)
        self.assertIn("142 routes", md)
        self.assertIn("| 4 | prior-run recheck | not started |", md)

    def test_a_finished_phase_names_the_next_one(self):
        """'done' alone leaves the user asking 'and now?'. Naming what comes next is
        the difference between a status and a progress report."""
        out = self.record("findings", "done")
        self.assertIn("Next: risk and delta.", out)

    def test_an_unknown_phase_is_refused_with_the_valid_list(self):
        """A typo in a phase id would otherwise record an event no table row shows,
        and the run would appear stuck on the previous phase."""
        result = self.progress("--phase", "control_review", "--state", "start", expect=2)
        self.assertIn("control-review", result.stderr)
        self.assertIn("preflight, init, inventory", result.stderr)
        self.assertFalse((self.run_dir / "progress.json").exists())

    def test_a_missing_run_directory_is_a_clear_refusal(self):
        """Creating the directory would make a run nobody initialised; a traceback
        would read to the orchestrator as a broken skill rather than a wrong path."""
        result = run_script(SCRIPT, self.tmp / "nope", "--show")
        self.assertEqual(result.returncode, 2)
        self.assertIn("does not exist", result.stderr)
        self.assertNotIn("Traceback", result.stderr)
        self.assertFalse((self.tmp / "nope").exists())

    def test_a_damaged_progress_file_is_set_aside_not_fatal(self):
        """A session killed mid-write can leave a truncated file. Progress reporting
        must never be the reason a 100-minute run stops, and the damaged file is kept
        for whoever wants to know what happened -- and the user is told."""
        (self.run_dir / "progress.json").write_text('{"events": [', encoding="utf-8")
        out = self.record("summary", "start")
        self.assertIn("set aside", out)
        self.assertIn("Phase 10 of 12 — summary: started.", out)
        aside = list(self.run_dir.glob("progress.json.corrupt-*"))
        self.assertEqual(len(aside), 1)
        self.assertEqual(aside[0].read_text(encoding="utf-8"), '{"events": [')
        self.assertEqual(len(read_json(self.run_dir / "progress.json")["events"]), 1)

    def test_show_never_moves_or_writes_anything(self):
        """--show is a question, not an action. Asking 'how far along?' must not change
        the record, even when the record is damaged."""
        (self.run_dir / "progress.json").write_text("garbage", encoding="utf-8")
        result = self.progress("--show")
        self.assertIn("damaged", result.stdout)
        self.assertEqual((self.run_dir / "progress.json").read_text(encoding="utf-8"),
                         "garbage")
        self.assertFalse(list(self.run_dir.glob("progress.json.corrupt-*")))
        self.assertFalse((self.run_dir / "progress.md").exists())


class ControlReviewStatus(ProgressTestCase):

    def test_units_and_the_current_wave_are_counted_from_disk(self):
        """The control review is most of the 100 minutes. 'In progress' for an hour
        is the silence this script exists to end; units done and the wave in flight
        are what a user can actually watch move."""
        self.write_plan()
        out = self.record("control-review", "start")
        self.assertIn("Units 0 of 4 complete, wave 1 of 2.", out)
        self.finish("U1")
        self.finish("U2")
        out = self.progress("--show").stdout.strip()
        self.assertIn("control review: in progress.", out)
        self.assertIn("Units 2 of 4 complete, wave 2 of 2.", out)

    def test_a_stub_output_is_not_a_completed_unit(self):
        """The same 40-character rule as plan_run.py --resume. A subagent that died
        partway leaves a whitespace or one-line stub; counting it would tell the user
        work was done that resume will then re-run."""
        self.write_plan()
        self.record("control-review", "start")
        self.finish("U1", "   \n  # V08\n   ")
        out = self.progress("--show").stdout
        self.assertIn("Units 0 of 4 complete", out)

    def test_show_before_anything_is_recorded(self):
        """A fresh run directory has no progress.json. That is a state to report, not
        an error to raise."""
        self.assertIn("No phase has been recorded", self.progress("--show").stdout)

    def test_elapsed_time_runs_from_the_first_recorded_event(self):
        """Elapsed is the number a user compares with the estimate they were given.
        Measured from the latest phase it would reset every few minutes and never
        approach the estimate."""
        earlier = (datetime.now(timezone.utc) - timedelta(minutes=47)).strftime(
            "%Y-%m-%dT%H:%M:%SZ")
        write_json(self.run_dir / "progress.json", {"schema_version": 1, "events": [
            {"at": earlier, "phase": "init", "state": "done"}]})
        out = self.record("inventory", "start")
        self.assertRegex(out, r"Elapsed 4[67] min\.")


class Estimate(ProgressTestCase):

    def test_the_estimate_is_a_labelled_range_with_its_basis(self):
        """A single number reads as a quote and is held against the run. The basis is
        one measured run, so the output must say 'rough', give a range, and say what
        it came from -- and give no dollar figure, which the skill cannot know."""
        self.write_plan(("opus",) * 2 + ("sonnet",) * 2)
        out = self.progress("--estimate").stdout
        self.assertIn("rough range", out.lower())
        self.assertIn("CHANGELOG 2.6.0", out)
        self.assertNotIn("$", out)
        # 2 x 215k + 2 x 198k = 826k; 2 waves x 8 min = 16 min.
        self.assertIn("about 826k tokens", out)
        self.assertIn("rough range 496k to 1.3M", out)
        self.assertIn("about 16 min", out)
        self.assertIn("for 4 units in 2 waves", out)

    def test_completed_units_are_not_estimated_again(self):
        """On a resumed run the estimate is for what is left. Counting finished units
        would overstate the remaining time by exactly the work already done."""
        self.write_plan(("opus", "opus", "haiku", "haiku"))
        self.finish("U1")
        self.finish("U2")
        out = self.progress("--estimate").stdout
        self.assertIn("about 172k tokens", out)
        self.assertIn("for 2 units in 1 wave", out)
        self.assertIn("2 already complete", out)

    def test_the_measured_rates_match_the_changelog(self):
        """The rates are run 2's per-tier totals divided by unit counts. If someone
        retunes them without a new measurement, the 'basis' line becomes false."""
        module = load_script(SCRIPT)
        self.assertAlmostEqual(module.TOKENS_PER_UNIT["opus"], 1_720_000 / 8, delta=1000)
        self.assertAlmostEqual(module.TOKENS_PER_UNIT["sonnet"], 1_980_000 / 10, delta=1000)
        self.assertAlmostEqual(module.TOKENS_PER_UNIT["haiku"], 600_000 / 7, delta=1000)

    def test_no_plan_is_a_clear_refusal(self):
        """Estimating from nothing would print zero, which reads as 'free and
        instant' to the person deciding whether to start the expensive phase."""
        result = self.progress("--estimate", expect=3)
        self.assertIn("plan_run.py", result.stderr)
        (self.run_dir / "plan.json").write_text("{not json", encoding="utf-8")
        result = self.progress("--estimate", expect=3)
        self.assertIn("could not be read", result.stderr)
        self.assertNotIn("Traceback", result.stderr)


if __name__ == "__main__":
    unittest.main()
