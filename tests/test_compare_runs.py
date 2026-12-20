"""compare_runs.py -- the delta, and the fixed count that has to earn itself.

On 2026-08-20 this script returned {new: 66, persisting: 0, regressed: 0, fixed: 25}
for a repository in which nothing had been fixed. The skill version had gone 1.2.0 to
2.2.0, the fingerprint conventions moved with it, and every finding from the earlier
run -- including its P0 -- looked resolved. Four live findings were one paragraph from
being published as remediated. The reviewer caught it by disbelieving the number,
which is not a control. These tests are the control.
"""
from __future__ import annotations

import shutil
import subprocess
import unittest

from support import (FIXTURES, PYYAML_AVAILABLE, SkillTestCase, load_script,
                     pyyaml_blocked, read_json, run_script, write_json)

SCRIPT = "compare_runs.py"
HAVE_GIT = shutil.which("git") is not None


def record(fid, fingerprint, band="P1", title=None, **extra):
    """A findings.json record as the delta reads it: id, band, title, fingerprint."""
    out = {"id": fid, "band": band, "fingerprint": fingerprint,
           "title": title or f"Finding {fid}"}
    out.update(extra)
    return out


class DeltaTestCase(SkillTestCase):

    def setUp(self):
        super().setUp()
        self.make_repo(with_tree=False)

    def write_pair(self, previous, current, prev_version="2.4.0", cur_version="2.4.0",
                   prev_sha="a" * 40, cur_sha="b" * 40, dirty=False):
        self.previous_run({"findings": previous},
                          metadata={"skill_version": prev_version,
                                    "git": {"sha": prev_sha, "dirty": False}})
        self.write_findings({"findings": current})
        self.write_metadata(skill_version=cur_version, repo_root=str(self.repo),
                            git={"sha": cur_sha, "dirty": dirty})

    def delta(self):
        return read_json(self.run_dir / "delta.json")


class Classification(DeltaTestCase):

    def test_fixed_persisting_regressed_and_new(self):
        """The four states, in one run, because they are computed together and a change
        to the matching loop moves findings between them. Regressed is separate from New
        on purpose: it usually means a fix was reverted or a pattern was reintroduced by
        copy-paste, and that is a different conversation from a new weakness."""
        self.write_pair(
            previous=[
                record("F-001", "a01|src/a.py|handler|missing-check"),
                record("F-002", "a02|src/b.py|loader|weak-default", delta_status="Fixed"),
                record("F-003", "a03|src/c.py|deps|unpinned-ci-action", band="P0"),
            ],
            current=[
                record("F-101", "a01|src/a.py|handler|missing-check"),
                record("F-102", "a02|src/b.py|loader|weak-default"),
                record("F-103", "a05|src/d.py|query|raw-sql-string-concat"),
            ])

        self.assertScriptOk(run_script(SCRIPT, self.run_dir))
        counts = self.delta()["counts"]
        self.assertEqual(counts["persisting"], 1)
        self.assertEqual(counts["regressed"], 1)
        self.assertEqual(counts["new"], 1)
        self.assertEqual(counts["fixed"], 1)
        self.assertEqual([f["id"] for f in self.delta()["regressed"]], ["F-102"])
        self.assertEqual([f["id"] for f in self.delta()["fixed"]], ["F-003"])

    def test_first_seen_is_carried_forward(self):
        """Age is what makes a persisting P0 visible as a fact about the process rather
        than as a fresh finding every month. A run that re-stamped first_seen would
        reset that clock silently on every comparison."""
        self.write_pair(
            previous=[record("F-001", "a01|src/a.py|handler|missing-check",
                             first_seen="2026-05-30")],
            current=[record("F-101", "a01|src/a.py|handler|missing-check")])

        run_script(SCRIPT, self.run_dir)
        annotated = read_json(self.run_dir / "findings.json")["findings"][0]
        self.assertEqual(annotated["first_seen"], "2026-05-30")
        self.assertEqual(annotated["delta_status"], "Persisting")

    def test_a_new_finding_is_dated_from_the_run_directory(self):
        """first_seen comes from the directory name, not from today, so re-processing an
        old run later does not forward-date its findings into the current month."""
        self.write_pair(previous=[],
                        current=[record("F-101", "a01|src/a.py|handler|missing-check")])

        run_script(SCRIPT, self.run_dir)
        annotated = read_json(self.run_dir / "findings.json")["findings"][0]
        self.assertEqual(annotated["first_seen"], self.RUN)
        self.assertEqual(annotated["delta_status"], "New")

    def test_no_previous_run_says_nothing_was_compared(self):
        """A zero fixed count with no baseline means 'nothing was compared', not
        'nothing was fixed'. The two read identically in a table, so the note has to
        travel with the number."""
        self.write_findings({"findings": [
            record("F-101", "a01|src/a.py|handler|missing-check")]})
        self.write_metadata(skill_version="2.4.0")

        self.assertScriptOk(run_script(SCRIPT, self.run_dir))
        delta = self.delta()
        self.assertFalse(delta["comparison_available"])
        self.assertIn("not 'nothing was fixed'", delta["counts"]["fixed_note"])
        self.assertFalse((self.run_dir / "prior-art.md").exists(),
                         "there is no previous run to carry forward")


class SuppressionAcrossVersions(DeltaTestCase):

    PREVIOUS = [record("F-001", "a01|src/a.py|handler|missing-check", band="P0"),
                record("F-002", "a02|src/b.py|loader|weak-default")]

    def test_no_fixed_count_when_the_skill_version_changed(self):
        """Rule 1. Fingerprints written under two conventions are not comparable, so a
        disappearance cannot be told from a rename. The count is withheld rather than
        qualified: a wrong number with a caveat attached is still read as a number."""
        self.write_pair(previous=self.PREVIOUS, current=[],
                        prev_version="1.2.0", cur_version="2.4.0")

        result = run_script(SCRIPT, self.run_dir)
        self.assertScriptOk(result)
        delta = self.delta()
        self.assertIsNone(delta["counts"]["fixed"])
        self.assertIsNone(delta["fixed"],
                          "an empty list would assert that nothing disappeared, which "
                          "is a different and false claim")
        self.assertIn("skill_version changed 1.2.0 -> 2.4.0",
                      delta["counts"]["fixed_suppressed_reason"])
        self.assertIn("NO FIXED COUNT", result.stdout)

    def test_unmatched_findings_are_still_listed(self):
        """Hiding them would trade a false 'fixed' for a silent loss. Reconciling by
        hand is the only route to the answer, so every unmatched finding keeps its
        fingerprint in delta.json and gets a line in delta.md."""
        self.write_pair(previous=self.PREVIOUS, current=[],
                        prev_version="1.2.0", cur_version="2.4.0")

        run_script(SCRIPT, self.run_dir)
        delta = self.delta()
        self.assertEqual([r["id"] for r in delta["unmatched_previous"]],
                         ["F-001", "F-002"])
        for row in delta["unmatched_previous"]:
            self.assertTrue(row["fingerprint"])
        markdown = (self.run_dir / "delta.md").read_text(encoding="utf-8")
        self.assertIn("Unmatched findings from", markdown)
        self.assertIn("a01|src/a.py|handler|missing-check", markdown)
        self.assertIn("reconcile by hand", markdown)

    def test_an_unknown_version_on_either_side_suppresses_the_count(self):
        """An unknown version is not evidence that the conventions matched; it is the
        absence of evidence that they did. Treating a missing stamp as 'probably the
        same' is how the 2026-08-20 run would have passed its own guard."""
        for label, prev_v, cur_v in (("previous missing", "", "2.4.0"),
                                     ("current unknown", "2.4.0", "unknown"),
                                     ("both missing", "", "")):
            with self.subTest(case=label):
                self.setUp()
                self.write_pair(previous=self.PREVIOUS, current=[],
                                prev_version=prev_v, cur_version=cur_v)
                run_script(SCRIPT, self.run_dir)
                counts = self.delta()["counts"]
                self.assertIsNone(counts["fixed"])
                self.assertIn("cannot be confirmed to match",
                              counts["fixed_suppressed_reason"])


@unittest.skipUnless(HAVE_GIT, "git is not installed")
class SupportingCommits(DeltaTestCase):
    """Rule 2 -- a fixed count with no supporting commits is challenged."""

    def git(self, *args):
        return subprocess.run(["git", *args], cwd=str(self.repo), check=True,
                              capture_output=True, text=True).stdout.strip()

    def init_repo(self):
        self.git("init", "-q", "-b", "main")
        self.git("config", "user.email", "tests@example.invalid")
        self.git("config", "user.name", "security-audit tests")
        (self.repo / "src").mkdir(exist_ok=True)
        (self.repo / "src" / "app.py").write_text("def handler():\n    return 1\n",
                                                  encoding="utf-8")
        self.git("add", "-A")
        self.git("commit", "-qm", "baseline")
        return self.git("rev-parse", "HEAD")

    def commit(self, rel, text, message):
        path = self.repo / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
        self.git("add", "-A")
        self.git("commit", "-qm", message)
        return self.git("rev-parse", "HEAD")

    def test_no_source_commit_between_runs_is_a_loud_warning(self):
        """The exact 2026-08-20 shape: a clean working tree whose only commits since the
        previous run were that run's own artefacts. Findings do not fix themselves, so a
        non-zero fixed count over a range that changed no code is fingerprint churn
        until each finding is confirmed in the code."""
        old_sha = self.init_repo()
        new_sha = self.commit("security-audit/2026-08-19/findings.json",
                              '{"findings": []}\n', "last run's output")
        self.write_pair(
            previous=[record("F-001", "a01|src/app.py|handler|missing-check", band="P0")],
            current=[], prev_sha=old_sha, cur_sha=new_sha)

        result = run_script(SCRIPT, self.run_dir)
        self.assertScriptOk(result)
        corroboration = self.delta()["fixed_corroboration"]
        self.assertEqual(corroboration["status"], "no-source-commits")
        self.assertEqual(corroboration["source_files_changed"], 0)
        self.assertIn("this skill's own output", corroboration["non_source_reasons"])
        self.assertIn("ALMOST CERTAINLY FINGERPRINT CHURN",
                      self.delta()["counts"]["fixed_note"])
        self.assertIn("WARNING: no source commit supports this count",
                      (self.run_dir / "delta.md").read_text(encoding="utf-8"))
        self.assertIn("Findings do not fix themselves", result.stdout)

    def test_a_source_commit_clears_the_warning(self):
        """The other side. A CI workflow, a Dockerfile, a lockfile or an IaC policy can
        each fix a finding, so the non-source list is deliberately short -- only this
        audit's own output and prose. A check that shouted on every real fix would be
        turned off."""
        old_sha = self.init_repo()
        new_sha = self.commit("src/app.py",
                              "def handler(user):\n    return authorise(user)\n",
                              "add the ownership check")
        self.write_pair(
            previous=[record("F-001", "a01|src/app.py|handler|missing-check")],
            current=[], prev_sha=old_sha, cur_sha=new_sha)

        run_script(SCRIPT, self.run_dir)
        corroboration = self.delta()["fixed_corroboration"]
        self.assertEqual(corroboration["status"], "ok")
        self.assertEqual(corroboration["source_files_changed"], 1)
        self.assertIn("src/app.py", corroboration["source_sample"])
        self.assertNotIn("FINGERPRINT CHURN", self.delta()["counts"]["fixed_note"])

    def test_the_check_degrades_when_git_is_unavailable(self):
        """'Could not be performed' is not 'passed', and must never be reported as
        though it were. A missing binary, a directory that is not a checkout, a shallow
        clone and a rebased-away commit all mean the same thing here."""
        old_sha = self.init_repo()
        new_sha = self.commit("src/app.py", "def handler():\n    return 2\n", "edit")
        self.write_pair(
            previous=[record("F-001", "a01|src/app.py|handler|missing-check")],
            current=[], prev_sha=old_sha, cur_sha=new_sha)

        empty_bin = self.tmp / "empty-bin"
        empty_bin.mkdir()
        result = run_script(SCRIPT, self.run_dir, env={"PATH": str(empty_bin)})

        self.assertScriptOk(result)
        corroboration = self.delta()["fixed_corroboration"]
        self.assertEqual(corroboration["status"], "unavailable")
        self.assertIn("could not be performed", corroboration["detail"])
        self.assertIn("could not be performed", self.delta()["counts"]["fixed_note"])
        self.assertIn("could not be performed",
                      (self.run_dir / "delta.md").read_text(encoding="utf-8"))

    def test_a_missing_sha_is_reported_as_uncorroborated(self):
        """No commit range means no check. The count then stands with 'confirm each
        finding in the code' attached, rather than with silence."""
        self.write_pair(
            previous=[record("F-001", "a01|src/app.py|handler|missing-check")],
            current=[], prev_sha="", cur_sha="c" * 40)

        run_script(SCRIPT, self.run_dir)
        corroboration = self.delta()["fixed_corroboration"]
        self.assertEqual(corroboration["status"], "unavailable")
        self.assertIn("did not record", corroboration["detail"])


class Waivers(DeltaTestCase):

    FINGERPRINTS = {
        "unexpired": "a02|infra/policy.sql|module|missing-column-grant",
        "expired": "a01|src/handlers.py|get_user|missing-object-ownership-check",
        "no_expiry": "a05|src/wide.py|wide_handler|raw-sql-string-concat",
    }

    def install_waivers(self):
        shutil.copyfile(FIXTURES / "waivers-mixed.yml",
                        self.repo / "security-audit" / "waivers.yml")

    def run_with_waivers(self):
        self.install_waivers()
        self.write_pair(previous=[], current=[
            record("F-101", self.FINGERPRINTS["unexpired"], band="P3"),
            record("F-102", self.FINGERPRINTS["expired"], band="P1"),
            record("F-103", self.FINGERPRINTS["no_expiry"], band="P2"),
        ])
        self.assertScriptOk(run_script(SCRIPT, self.run_dir))
        return {f["id"]: f for f in read_json(self.run_dir / "findings.json")["findings"]}

    def test_an_unexpired_waiver_suppresses_the_finding_from_the_bands(self):
        """A waiver suppresses, it does not delete: the finding stays in findings.json
        with waived: true, stays in the CSVs and stays in the coverage statement, so an
        auditor can see exactly what was accepted, by whom and until when."""
        findings = self.run_with_waivers()
        waived = findings["F-101"]
        self.assertTrue(waived["waived"])
        self.assertEqual(waived["waiver"]["id"], "W-001")
        self.assertEqual(waived["waiver"]["expires_on"], "2099-02-19")
        self.assertEqual(self.delta()["active_bands"]["P3"], 0,
                         "a waived finding is out of the bands")
        self.assertEqual(self.delta()["counts"]["waived"], 1)

    def test_an_expired_waiver_reinstates_the_finding_and_says_so(self):
        """Forcing a re-decision on a stated date is the entire point of the expiry. An
        expired waiver that kept suppressing would be exactly the accumulating pile of
        permanent suppressions the format exists to prevent."""
        findings = self.run_with_waivers()
        self.assertFalse(findings["F-102"]["waived"])
        self.assertEqual(self.delta()["active_bands"]["P1"], 1)
        problems = self.delta()["waiver_problems"]
        self.assertTrue(any("W-002 EXPIRED" in p for p in problems), problems)
        self.assertIn("W-002 EXPIRED",
                      (self.run_dir / "delta.md").read_text(encoding="utf-8"))

    def test_a_waiver_without_an_expiry_is_rejected(self):
        """A waiver with no expiry is not an accepted risk, it is a forgotten one.
        Rejecting it rather than defaulting to some horizon keeps the omission visible
        in the output instead of resolving it quietly."""
        findings = self.run_with_waivers()
        self.assertFalse(findings["F-103"]["waived"])
        self.assertTrue(any("W-003 has no expires_on -- REJECTED" in p
                            for p in self.delta()["waiver_problems"]))

    def test_the_builtin_parser_reads_the_waiver_file_as_pyyaml_does(self):
        """The skill has no install step, so the waiver file is parsed by a small
        built-in reader wherever PyYAML is absent -- which is most CI runners. Two
        parsers with two answers means a waiver that applies on the maintainer's laptop
        and not in CI, or the reverse, with nothing in the output to show it."""
        module = load_script(SCRIPT)
        path = FIXTURES / "waivers-mixed.yml"

        with pyyaml_blocked():
            fallback_active, fallback_problems = module.parse_waivers(path)
        if not PYYAML_AVAILABLE:
            self.skipTest("PyYAML is not installed, so there is nothing to compare "
                          "against; the fallback path is exercised by the tests above")
        native_active, native_problems = module.parse_waivers(path)

        self.assertEqual(sorted(fallback_active), sorted(native_active))
        self.assertEqual(fallback_problems, native_problems)
        for fingerprint, waiver in native_active.items():
            self.assertEqual(fallback_active[fingerprint]["_expires"], waiver["_expires"])
            self.assertEqual(fallback_active[fingerprint]["id"], waiver["id"])


class LikelyRenames(DeltaTestCase):

    def test_rename_pairs_are_emitted_for_confirmation_not_merged(self):
        """Rename a function and one weakness looks like one Fixed plus one New. The
        script refuses to resolve that itself: silently merging them would let a
        genuinely fixed finding and a genuinely new one cancel out, and both would
        vanish from the delta."""
        self.write_pair(
            previous=[record("F-001", "a03|old/path.py|handler|unpinned-ci-action")],
            current=[record("F-101", "a03|new/path.py|handler2|unpinned-ci-action")])

        result = run_script(SCRIPT, self.run_dir)
        self.assertScriptOk(result)
        delta = self.delta()
        pairs = delta["likely_renames"]
        self.assertEqual(len(pairs), 1)
        self.assertEqual(pairs[0]["fixed_id"], "F-001")
        self.assertEqual(pairs[0]["new_id"], "F-101")
        self.assertEqual(delta["counts"]["new"], 1)
        self.assertEqual(delta["counts"]["fixed"], 1,
                         "the pair is flagged, and both halves are still counted")
        self.assertIn("Do not pass through unexamined", pairs[0]["action"])
        self.assertIn("likely rename-pair(s) need confirmation", result.stdout)


class PriorArt(DeltaTestCase):

    PREVIOUS = record(
        "F-001", "a01|src/a.py|handler|missing-check", band="P0",
        title="Internal column readable by the public role",
        description="The column sits on a row the read policy correctly publishes.",
        impact="The column holds internal data never meant for the public site.",
        exploit_path="Select the column as the anon role.",
        remediation="Revoke the blanket column grant, then re-grant only the columns "
                    "the public site renders.",
        verification="Re-run the anon select and expect the column to be refused.",
        first_seen="2026-08-19",
        evidence=[{"path": "src/a.py", "start_line": 11, "end_line": 13,
                   "symbol": "handler", "note": "the policy that admits the row"}])

    def test_prior_art_carries_the_previous_record_in_full(self):
        """`sound_controls` and `withdrawn` record what a run CONCLUDED. Nothing carried
        forward what a run KNEW, so the 2026-08-20 run re-derived the previous P0 and
        replaced its remediation with a weaker instrument. The delta matched the
        fingerprint and said Persisting -- a classification is not what the previous run
        knew. Nothing here is summarised, because a summary is what delta.md already
        is."""
        self.write_pair(previous=[self.PREVIOUS],
                        current=[record("F-101", "a01|src/a.py|handler|missing-check")])

        run_script(SCRIPT, self.run_dir)
        text = (self.run_dir / "prior-art.md").read_text(encoding="utf-8")
        for field in ("description", "impact", "exploit_path", "remediation",
                      "verification"):
            with self.subTest(field=field):
                self.assertIn(self.PREVIOUS[field], text)
        self.assertIn("src/a.py:11-13", text)
        self.assertIn("Re-derived in this run", text)

        prior = self.delta()["prior_art"]["F-101"]
        self.assertEqual(prior["previous_id"], "F-001")
        self.assertEqual(prior["previous_remediation"], self.PREVIOUS["remediation"])
        self.assertEqual(prior["delta_status"], "Persisting")

    def test_prior_art_covers_findings_this_run_cannot_account_for(self):
        """Reconciling from a title and a fingerprint is how a live finding gets
        reported as remediated. An unmatched finding is fixed, renamed or missed, and
        only reading the code says which -- so its full record travels too."""
        self.write_pair(previous=[self.PREVIOUS],
                        current=[record("F-101", "a05|src/z.py|other|raw-sql-string-concat")])

        run_script(SCRIPT, self.run_dir)
        text = (self.run_dir / "prior-art.md").read_text(encoding="utf-8")
        self.assertIn("Not accounted for by this run", text)
        self.assertIn(self.PREVIOUS["remediation"], text)
        self.assertIn("no fingerprint match", text)
        self.assertEqual(self.delta()["prior_art_file"], "prior-art.md")

    def test_delta_md_points_at_prior_art_before_finalising(self):
        """Read it before writing this run's remediations, not after. A file nobody is
        told to open at the right moment is a file that gets read afterwards, which is
        exactly when it stops helping."""
        self.write_pair(previous=[self.PREVIOUS],
                        current=[record("F-101", "a01|src/a.py|handler|missing-check")])

        result = run_script(SCRIPT, self.run_dir)
        markdown = (self.run_dir / "delta.md").read_text(encoding="utf-8")
        self.assertIn("read `prior-art.md` before finalising this run", markdown)
        self.assertIn("BEFORE finalising", result.stdout)


class PartialScope(DeltaTestCase):
    """The fifth state. Incremental mode audits only the files changed since the previous
    run's SHA, which reopens the 2.4.0 failure through a different door: a finding that
    disappears from a run that never opened its file has not been fixed, it has not been
    assessed. Under the first two guards alone the delta would count it Fixed, having
    compared fingerprints as usual and noticed nothing -- exactly as it counted 25 live
    findings fixed on a clean tree a week earlier.
    """

    #: Cited only in a file the partial run does not audit.
    OUTSIDE = record(
        "F-001", "a01|src/untouched.py|handler|missing-check", band="P0",
        title="User detail handler returns any caller's record",
        first_seen="2026-05-30",
        remediation="Filter the fetch by the caller id resolved from the session.",
        evidence=[{"path": "src/untouched.py", "start_line": 11, "end_line": 13,
                   "symbol": "handler"}])
    #: Cited only in a file the partial run does audit.
    INSIDE = record(
        "F-002", "a02|src/changed.py|loader|weak-default", band="P2",
        evidence=[{"path": "src/changed.py", "start_line": 4, "end_line": 6,
                   "symbol": "loader"}])
    #: Cited in one of each.
    MIXED = record(
        "F-003", "a03|src/changed.py|mixer|missing-guard", band="P1",
        evidence=[{"path": "src/changed.py", "start_line": 20, "end_line": 22,
                   "symbol": "mixer"},
                  {"path": "src/untouched.py", "start_line": 40, "end_line": 41,
                   "symbol": "guard"}])

    AUDITED = ["src/changed.py"]

    def partial(self, previous, current=(), files=AUDITED, plan=None, mode="incremental"):
        """A previous run, a partial current run, and the scope record the planner wrote."""
        self.write_pair(previous=previous, current=list(current))
        self.write_metadata(skill_version="2.4.0", mode=mode, repo_root=str(self.repo),
                            git={"sha": "b" * 40, "dirty": False})
        if plan is None:
            plan = {"mode": mode, "changed_files": list(files),
                    "not_reassessed": {"units": [{"id": "V08", "chapter": "Authorization"}]}}
        if plan is not False:
            write_json(self.run_dir / "plan.json", plan)
        return run_script(SCRIPT, self.run_dir)

    def test_a_full_run_is_classified_exactly_as_before(self):
        """A scope rule that fired on a full audit would bury every genuine fix under a
        wall of NotReassessed, and the first person to see that turns the check off. Full
        scope is both the default and the fallback: no plan.json, no partial mode, nothing
        changes -- same states, same counts, same delta.md."""
        self.write_pair(previous=[self.OUTSIDE, self.INSIDE], current=[])

        result = run_script(SCRIPT, self.run_dir)
        self.assertScriptOk(result)
        delta = self.delta()
        self.assertEqual(delta["counts"]["fixed"], 2)
        self.assertEqual(delta["counts"]["not_reassessed"], 0)
        self.assertEqual(delta["not_reassessed"], [])
        self.assertFalse(delta["scope"]["partial"])
        self.assertNotIn("fixed_scope", delta["counts"],
                         "a full run's fixed count needs no scope label")
        markdown = (self.run_dir / "delta.md").read_text(encoding="utf-8")
        self.assertNotIn("PARTIAL AUDIT", markdown)
        self.assertIn("| New | Persisting | Regressed | Fixed | Waived |", markdown)

    def test_an_out_of_scope_disappearance_is_never_fixed(self):
        """The whole point. The previous run's P0 cites a file this run did not open, so
        its absence is a fact about what was read and not about the code. Calling it Fixed
        is the 2026-08-20 report again -- live findings published as remediated, with
        nobody left to look because the delta said they were done."""
        result = self.partial(previous=[self.OUTSIDE])

        self.assertScriptOk(result)
        delta = self.delta()
        self.assertEqual([r["id"] for r in delta["not_reassessed"]], ["F-001"])
        self.assertEqual(delta["fixed"], [], "nothing in scope disappeared")
        self.assertEqual(delta["counts"]["fixed"], 0)
        self.assertEqual(delta["counts"]["not_reassessed"], 1)
        self.assertNotIn("F-001", [r["id"] for r in delta["unmatched_previous"]])
        self.assertIn("NOT REASSESSED", result.stdout)

    def test_a_not_reassessed_finding_keeps_its_band_and_first_seen(self):
        """Nothing this run learned bears on it, so nothing about it may move. A run that
        re-dated it would restart the age clock that makes a P0 persisting across four runs
        visible as a fact about the process, and one that dropped its band would let a P0
        re-enter the next report as an unranked leftover."""
        self.partial(previous=[self.OUTSIDE])

        row = self.delta()["not_reassessed"][0]
        self.assertEqual(row["band"], "P0")
        self.assertEqual(row["first_seen"], "2026-05-30")
        self.assertEqual(row["fingerprint"], self.OUTSIDE["fingerprint"])
        self.assertIn("src/untouched.py", row["reason"])

    def test_an_in_scope_disappearance_is_still_fixed(self):
        """The other side, and the one that keeps the state honest. A rule that classified
        everything in a partial run as NotReassessed would make incremental mode useless
        and unfalsifiable at once: it could never report progress, so nobody would read
        its output at all."""
        result = self.partial(previous=[self.INSIDE])

        self.assertScriptOk(result)
        delta = self.delta()
        self.assertEqual([r["id"] for r in delta["fixed"]], ["F-002"])
        self.assertEqual(delta["counts"]["fixed"], 1)
        self.assertEqual(delta["counts"]["not_reassessed"], 0)

    def test_evidence_spanning_audited_and_unaudited_files_is_not_reassessed(self):
        """The documented all-or-nothing rule. A finding routinely cites two locations that
        only mean something together -- the sink and the guard that should protect it -- so
        a run that opened one of them has read half a sentence. Partial coverage of a
        finding's evidence cannot establish the finding's absence, and the tie-break is
        cost: a wrong NotReassessed costs one look at the code, a wrong Fixed publishes a
        live weakness as remediated."""
        self.partial(previous=[self.MIXED])

        delta = self.delta()
        self.assertEqual([r["id"] for r in delta["not_reassessed"]], ["F-003"])
        self.assertEqual(delta["counts"]["fixed"], 0)
        reason = delta["not_reassessed"][0]["reason"]
        self.assertIn("1 of the 2 file(s)", reason)
        self.assertIn("src/untouched.py", reason)
        self.assertNotIn("src/changed.py", reason.split(";")[0],
                         "the reason must name what was MISSED, not what was read")

    def test_a_previous_finding_citing_no_path_is_not_reassessed(self):
        """'Every cited path was audited' is vacuously true of a finding that cites none,
        and vacuous truth is exactly how an unchecked finding enters the count. A record
        with no evidence and no parseable fingerprint has nothing to show it was looked
        at, so it is held back rather than released."""
        self.partial(previous=[record("F-009", "", band="P1", evidence=[])])

        delta = self.delta()
        self.assertEqual([r["id"] for r in delta["not_reassessed"]], ["F-009"])
        self.assertIn("nothing to show it was reassessed",
                      delta["not_reassessed"][0]["reason"])

    def test_the_scope_caveat_is_inside_counts_and_opens_delta_md(self):
        """A partial run's `fixed` means 'fixed within the audited scope' -- a different
        measurement wearing the same name, which is how a trend line lies. The label lives
        INSIDE the counts object for the same reason the cross-version suppression does: a
        reader who copies the counts takes the caveat with it, and there is no shape of the
        output in which the number travels alone."""
        self.partial(previous=[self.OUTSIDE, self.INSIDE], current=[])

        counts = self.delta()["counts"]
        for key in ("fixed_scope", "fixed_note"):
            with self.subTest(key=key):
                self.assertIn("fixed within the audited scope", counts[key])
                self.assertIn("do not add, chart or trend the two together",
                              counts[key].lower())

        markdown = (self.run_dir / "delta.md").read_text(encoding="utf-8")
        head, _, rest = markdown.partition("| New |")
        self.assertIn("## Scope of this run — PARTIAL AUDIT", head,
                      "the scope has to be stated BEFORE the counts table, not after it")
        self.assertIn("src/changed.py", head, "say which files were audited")
        self.assertIn("were not reassessed", head, "say how many were not reassessed")
        self.assertIn("only became reachable because other code changed", head)
        self.assertIn("Fixed (audited scope only)", "| New |" + rest)

    def test_the_operator_is_told_two_incremental_runs_are_not_full_coverage(self):
        """The consequence nobody notices, because nothing looks wrong: run 2 skips a file
        because run 1 changed nothing in it, run 3 skips it for the same reason, and the P0
        underneath is never contradicted. Worse, the finding is absent from this run's
        findings.json, so the NEXT comparison cannot see it at all -- one partial run parks
        it and the one after loses it from the chain."""
        result = self.partial(previous=[self.OUTSIDE])

        markdown = (self.run_dir / "delta.md").read_text(encoding="utf-8")
        self.assertIn("Two incremental runs in a row do not compound into full coverage",
                      markdown)
        self.assertIn("Run a full audit periodically", markdown)
        self.assertTrue(any("do not compound into full coverage" in c
                            for c in self.delta()["caveats"]))
        self.assertIn("do not compound into full coverage", result.stdout)

    def test_prior_art_carries_the_not_reassessed_records(self):
        """They are precisely the records a reader must not assume are gone. prior-art.md
        exists because a classification is not what the previous run knew, and a finding
        nobody reassessed still owes its remediation in full -- omitting it here is how it
        drops out of the next run's reading as well as this one's."""
        self.partial(previous=[self.OUTSIDE])

        text = (self.run_dir / "prior-art.md").read_text(encoding="utf-8")
        self.assertIn("Not reassessed by this run — 1 finding(s)", text)
        self.assertIn("NOT REASSESSED", text)
        self.assertIn(self.OUTSIDE["remediation"], text)
        self.assertIn("src/untouched.py:11-13", text)

    def test_a_partial_run_with_an_unreadable_scope_reassesses_nothing(self):
        """Knowing a run was partial and not knowing what it covered is not grounds for
        concluding anything about what it did not cover. Falling back to full scope here is
        the reading that publishes unopened files as clean, so the fallback goes the other
        way and says loudly that the scope record is broken."""
        result = self.partial(previous=[self.OUTSIDE, self.INSIDE],
                              plan={"mode": "incremental"})

        self.assertScriptOk(result)
        delta = self.delta()
        self.assertEqual(sorted(r["id"] for r in delta["not_reassessed"]),
                         ["F-001", "F-002"])
        self.assertEqual(delta["counts"]["fixed"], 0)
        self.assertIn("could not be read", delta["scope"]["detail"])
        self.assertIn("**the audited file set could not be read**",
                      (self.run_dir / "delta.md").read_text(encoding="utf-8"))

    def test_the_audited_set_is_read_from_changed_files_txt_when_the_plan_has_none(self):
        """The scope record is written by other scripts and this one does not get to
        dictate its shape. Reading only one spelling of it would send every previous
        finding to NotReassessed on a run that recorded its scope perfectly well
        elsewhere -- safe, but noisy enough that somebody switches the check off."""
        (self.run_dir / "changed-files.txt").write_text("src/changed.py\n",
                                                        encoding="utf-8")
        self.partial(previous=[self.OUTSIDE, self.INSIDE],
                     plan={"mode": "incremental"})

        delta = self.delta()
        self.assertEqual(delta["scope"]["source"], "changed-files.txt")
        self.assertEqual([r["id"] for r in delta["fixed"]], ["F-002"])
        self.assertEqual([r["id"] for r in delta["not_reassessed"]], ["F-001"])

    def test_a_partial_mode_on_either_document_is_enough(self):
        """run-metadata.json and plan.json are written by two different scripts, and one
        saying 'full' is not a rebuttal of the other saying 'incremental' -- it is a
        discrepancy. Resolving it toward full scope is the reading that counts unopened
        files as clean, so the partial signal wins."""
        for label, meta_mode, plan_mode in (("plan only", "full", "incremental"),
                                            ("metadata only", "diff", "full")):
            with self.subTest(case=label):
                self.setUp()
                self.partial(previous=[self.OUTSIDE], mode=meta_mode,
                             plan={"mode": plan_mode, "changed_files": self.AUDITED})
                self.assertTrue(self.delta()["scope"]["partial"])
                self.assertEqual(self.delta()["counts"]["not_reassessed"], 1)

    def test_a_finding_still_present_is_unaffected_by_scope(self):
        """Presence needs no coverage argument. A finding this run re-derived is Persisting
        whatever else went unread, and a scope rule that touched the matched states would
        break the first_seen lineage that makes an ageing P0 visible."""
        self.partial(previous=[self.OUTSIDE],
                     current=[record("F-101", self.OUTSIDE["fingerprint"])])

        delta = self.delta()
        self.assertEqual(delta["counts"]["persisting"], 1)
        self.assertEqual(delta["counts"]["not_reassessed"], 0)
        annotated = read_json(self.run_dir / "findings.json")["findings"][0]
        self.assertEqual(annotated["delta_status"], "Persisting")
        self.assertEqual(annotated["first_seen"], "2026-05-30")


class BadArguments(DeltaTestCase):

    def test_missing_findings_json_exits_two(self):
        """Exit 2 is 'wrong directory'. It has to stay distinct from a completed
        comparison, which always exits 0 -- the delta never fails a run."""
        result = run_script(SCRIPT, self.run_dir)
        self.assertEqual(result.returncode, 2)
        self.assertIn("missing", result.stdout)


if __name__ == "__main__":
    unittest.main()
