"""init_review.py -- the run directory, the baseline it compares against, and the two
files every dispatch depends on.

The environment-limits half exists because the second real run paid for its absence:
three units independently hit an absent node_modules/, each recorded it as a one-off
caveat in its own words, and none of the three reached the coverage report -- so a
reader could not tell a control that is missing from one that could not be seen.
"""
from __future__ import annotations

import json
import shutil
import subprocess
import unittest
from datetime import datetime
from pathlib import Path

from support import SkillTestCase, load_script, run_script

SCRIPT = "init_review.py"

HAS_GIT = shutil.which("git") is not None


class InitTestCase(SkillTestCase):

    def setUp(self):
        super().setUp()
        self.root = self.tmp / "repo"
        self.root.mkdir()

    def init(self, *args, expect=0):
        result = run_script(SCRIPT, "--mode", "full", "--root", self.root, *args)
        self.assertEqual(result.returncode, expect,
                         f"STDOUT:\n{result.stdout}\nSTDERR:\n{result.stderr}")
        self.last_result = result
        return json.loads(result.stdout) if expect == 0 else None

    def existing_run(self, name):
        path = self.root / "security-audit" / name
        path.mkdir(parents=True)
        (path / "findings.json").write_text('{"findings": []}\n', encoding="utf-8")
        return path


class RunDirectory(InitTestCase):

    def test_the_run_directory_is_named_for_today(self):
        """Everything downstream derives the run's date from this name -- first_seen in
        the delta, the run= field in the Linear trailer, the ordering that picks the
        previous run. A directory named anything else silently breaks all three."""
        out = self.init()
        today = datetime.now().strftime("%Y-%m-%d")
        self.assertEqual(out["run_dir"],
                         str(self.root / "security-audit" / today))
        self.assertTrue((self.root / "security-audit" / today / "tool-output").is_dir())

    def test_a_second_run_on_the_same_day_is_suffixed(self):
        """Two reviews in one day are ordinary -- a re-run after fixing something is the
        obvious case. Reusing the directory would overwrite the first run's findings,
        and the delta would then compare a run against itself."""
        first = self.init()["run_dir"]
        second = self.init()["run_dir"]
        third = self.init()["run_dir"]

        today = datetime.now().strftime("%Y-%m-%d")
        self.assertEqual(first, str(self.root / "security-audit" / today))
        self.assertEqual(second, first + "-2")
        self.assertEqual(third, first + "-3")

    def test_the_previous_run_is_the_latest_strictly_earlier_one(self):
        """The baseline the delta and the prior-art check both use. They derive it the
        same way in three scripts, and two answers to 'which run came before this one'
        would put the delta and the validator on different previous runs -- surfacing as
        a contradiction the reader has to resolve."""
        for name in ("2000-01-01", "2000-01-02", "2000-01-02-2"):
            self.existing_run(name)

        out = self.init()
        self.assertEqual(out["previous_run_dir"],
                         str(self.root / "security-audit" / "2000-01-02-2"),
                         "a same-day suffix sorts after the unsuffixed run")

    def test_a_future_dated_directory_is_not_the_baseline(self):
        """A stale future-dated folder -- a machine with a wrong clock, or a directory
        made by hand -- must not be mistaken for the previous run. Comparing against a
        run that has not happened reports every current finding as fixed."""
        self.existing_run("2000-01-02")
        self.existing_run("2999-12-31")

        out = self.init()
        self.assertEqual(out["previous_run_dir"],
                         str(self.root / "security-audit" / "2000-01-02"))

    def test_the_first_ever_run_has_no_previous(self):
        """A null baseline has to be reported as null so the delta can say 'nothing was
        compared' rather than 'nothing was fixed'."""
        out = self.init()
        self.assertIsNone(out["previous_run_dir"])

    def test_run_metadata_records_what_the_delta_needs(self):
        """The delta suppresses its fixed count when the skill versions differ or either
        is unknown, and corroborates it against the commit range. Both come from this
        file: a run that does not stamp them makes the guard fire on every comparison."""
        out = self.init()
        meta = json.loads(
            (Path(out["run_dir"]) / "run-metadata.json").read_text(encoding="utf-8"))
        self.assertEqual(meta["skill_version"], out["skill_version"])
        self.assertNotEqual(meta["skill_version"], "unknown",
                            "VERSION.txt is missing from the skill directory")
        self.assertEqual(meta["repo_root"], str(self.root))
        self.assertIn("sha", meta["git"])
        self.assertIn("dirty", meta["git"])
        self.assertEqual(meta["standards"]["owasp_asvs"], "5.0.0")

    def test_the_pre_2_1_output_directory_is_reported_not_migrated(self):
        """Runs before v2.1 wrote to security-review/. Renaming the output directory
        orphans the baseline silently: the delta finds no previous run and reports every
        finding as New, which reads as a clean sheet rather than as lost history. Moving
        a directory in somebody's repository is not this script's decision."""
        (self.root / "security-review" / "2000-01-01").mkdir(parents=True)

        out = self.init()
        self.assertIn("git mv security-review security-audit", out["legacy_dir_warning"])
        self.assertIn("every finding", out["legacy_dir_warning"])
        self.assertIn("security-review", self.last_result.stderr)
        self.assertTrue((self.root / "security-review").is_dir(),
                        "the legacy directory must be left exactly where it was")

    def test_a_mistyped_root_is_a_bad_argument(self):
        """Creating security-audit/ under a mistyped path would look like a successful
        run whose previous-run history had vanished."""
        result = run_script(SCRIPT, "--mode", "full", "--root",
                            str(self.tmp / "not-a-directory"))
        self.assertEqual(result.returncode, 2)
        self.assertIn("is not a directory", result.stderr)


class EnvironmentLimits(InitTestCase):

    def limits_text(self, out):
        return (Path(out["run_dir"]) /
                "environment-limits.md").read_text(encoding="utf-8")

    def test_an_uninstalled_node_modules_is_named_once_with_an_id(self):
        """Three units in run 2 described the same absent node_modules/ in three
        different sentences and none reached the coverage report. The condition is
        detectable before dispatch from the manifests in the repository, so it is
        detected once, given an id, and quoted verbatim wherever it bounds an answer."""
        (self.root / "package.json").write_text('{"name": "app"}\n', encoding="utf-8")

        out = self.init()
        ids = [limit["id"] for limit in out["environment_limits"]]
        self.assertIn("ENV-node-modules", ids)

        text = self.limits_text(out)
        self.assertIn("ENV-node-modules", text)
        self.assertIn("package.json", text)
        self.assertIn("npm install", text)
        self.assertIn("unknown contract, not a missing one", text,
                      "a limit bounds what could be READ and never licenses an absence "
                      "claim")

    def test_vendor_is_not_reported_without_a_go_or_php_manifest(self):
        """A repository with no Go and no PHP manifest is not missing vendor/. Crying
        wolf here is what turns the file into something units skim: every tree is
        reported only when a manifest in this repository implies it."""
        (self.root / "package.json").write_text('{"name": "app"}\n', encoding="utf-8")

        out = self.init()
        ids = [limit["id"] for limit in out["environment_limits"]]
        self.assertNotIn("ENV-vendor", ids)
        self.assertNotIn("ENV-cargo-target", ids)
        self.assertNotIn("ENV-python-env", ids)
        self.assertNotIn("vendor/", self.limits_text(out))

    def test_a_package_json_with_no_build_script_implies_no_build_output(self):
        """A package.json says a JavaScript project; it does not say anything is ever
        built. Without this check every library repository in existence would be
        reported as missing its dist/."""
        (self.root / "package.json").write_text('{"name": "lib"}\n', encoding="utf-8")
        out = self.init()
        self.assertNotIn("ENV-build-output",
                         [limit["id"] for limit in out["environment_limits"]])

        self.setUp()
        (self.root / "package.json").write_text(
            '{"name": "app", "scripts": {"build": "vite build"}}\n', encoding="utf-8")
        out = self.init()
        self.assertIn("ENV-build-output",
                      [limit["id"] for limit in out["environment_limits"]])

    def test_the_file_is_written_even_when_nothing_is_missing(self):
        """It is in every unit's depends_on_files, and a path that is sometimes absent
        gets handled sometimes. A clean environment is a positive statement the coverage
        report can make rather than a silence it has to interpret."""
        out = self.init()
        self.assertEqual(out["environment_limits"], [])
        text = self.limits_text(out)
        self.assertIn("None detected", text)
        self.assertIn("says so positively", text)

    def test_a_monorepo_reports_the_workspaces_that_are_missing_a_tree(self):
        """Reported per manifest location, so a monorepo with three of four workspaces
        installed is described as exactly that rather than as installed or absent. A
        root-only check would call the whole repository uninstalled."""
        for name in ("api", "web"):
            (self.root / "packages" / name).mkdir(parents=True)
            (self.root / "packages" / name / "package.json").write_text(
                '{"name": "%s"}\n' % name, encoding="utf-8")
        (self.root / "packages" / "api" / "node_modules").mkdir()

        out = self.init()
        limit = next(l for l in out["environment_limits"] if l["id"] == "ENV-node-modules")
        self.assertEqual(limit["status"], "partial")
        self.assertEqual(limit["absent_at"], ["packages/web"])


class ResolvedQuestions(InitTestCase):

    def test_the_file_is_seeded_with_an_entry_shape_and_a_worked_example(self):
        """Seeded empty in the second real run, it stayed empty until a human wrote it
        up after wave 2 -- by which point the units that needed the facts had run. A
        heading over a blank page reads as 'nothing goes here'; a required entry shape
        and one worked example read as an instruction."""
        out = self.init()
        self.assertTrue(out["resolved_questions_seeded"])
        text = (Path(out["run_dir"]) /
                "resolved-questions.md").read_text(encoding="utf-8")

        self.assertIn("Required entry shape", text)
        self.assertIn("RQ-nn", text)
        self.assertIn("RQ-00", text)
        self.assertIn("must never be cited", text,
                      "the worked example is fictional on purpose, so no unit can cite "
                      "it as a fact about the repository")
        for field in ("Question", "Answer", "Evidence", "Scope limits",
                      "Established by", "Date"):
            with self.subTest(field=field):
                self.assertIn(field, text)

    def test_an_existing_file_is_never_overwritten(self):
        """By the time anything re-seeds this file it can already hold what the earlier
        waves settled. Both init_review.py and plan_run.py can write it, and neither may
        overwrite: the facts in it are what the remaining units are told not to
        re-litigate."""
        settled = "# Resolved cross-unit questions\n\n### RQ-01 - the gate checks role\n"
        target = self.tmp / "resolved-questions.md"
        target.write_text(settled, encoding="utf-8")

        for script in (SCRIPT, "plan_run.py"):
            with self.subTest(script=script):
                module = load_script(script)
                self.assertFalse(module.seed_resolved_questions(target))
                self.assertEqual(target.read_text(encoding="utf-8"), settled)

    def test_a_waivers_file_is_seeded_once_at_the_repository_level(self):
        """waivers.yml lives beside the run directories, not inside one, because it
        persists across runs. Re-seeding it per run would silently discard every
        accepted risk."""
        out = self.init()
        waivers = self.root / "security-audit" / "waivers.yml"
        self.assertEqual(out["waivers_file"], str(waivers))
        self.assertIn("expires_on is MANDATORY", waivers.read_text(encoding="utf-8"))

        waivers.write_text("version: 1\nwaivers: []\n# edited by hand\n", encoding="utf-8")
        self.init()
        self.assertIn("# edited by hand", waivers.read_text(encoding="utf-8"))


@unittest.skipUnless(HAS_GIT, "since-last-audit resolves its base from a git checkout")
class IncrementalMode(InitTestCase):
    """`--mode since-last-audit`: the base is the previous run's recorded SHA.

    Neither existing mode answers the question a repeat user asks. `diff` compares two
    refs, so a clean tree yields an empty changeset; `full` charges for a complete
    re-audit. The base here is a fact the previous run wrote down, so the changeset is
    exactly what has happened to the repository since the last audit looked at it.
    """

    def git(self, *args):
        return subprocess.run(["git", *args], cwd=self.root,
                              capture_output=True, text=True)

    def repo_with_commit(self) -> str:
        """A one-commit checkout. Returns the SHA."""
        self.git("init", "-q", ".")
        self.git("config", "user.email", "tests@example.com")
        self.git("config", "user.name", "tests")
        self.git("config", "commit.gpgsign", "false")
        (self.root / "src").mkdir(exist_ok=True)
        (self.root / "src" / "app.py").write_text("x = 1\n", encoding="utf-8")
        self.git("add", "-A")
        self.git("commit", "-qm", "one")
        return self.git("rev-parse", "HEAD").stdout.strip()

    def previous_run(self, sha, name="2000-01-01"):
        path = self.root / "security-audit" / name
        path.mkdir(parents=True)
        (path / "run-metadata.json").write_text(json.dumps({
            "skill": "security-audit", "skill_version": "2.5.0", "mode": "full",
            "git": {"sha": sha, "branch": "main", "dirty": False},
        }), encoding="utf-8")
        return path

    def incremental(self, *args, expect=0):
        result = run_script(SCRIPT, "--mode", "since-last-audit", "--root", self.root,
                            *args)
        self.assertEqual(result.returncode, expect,
                         f"STDOUT:\n{result.stdout}\nSTDERR:\n{result.stderr}")
        self.last_result = result
        return json.loads(result.stdout) if expect == 0 else None

    def test_the_base_is_the_sha_the_previous_run_recorded(self):
        """Not origin/main, not HEAD~1, not a guess. The previous run wrote down what
        it looked at; anything else measures a different period while still being
        labelled 'since the last audit', and unit selection is driven off it."""
        sha = self.repo_with_commit()
        self.previous_run(sha)

        out = self.incremental()
        self.assertEqual(out["base_sha"], sha)
        self.assertEqual(out["base_ref"], sha)
        self.assertIn("run-metadata.json", out["base_ref_source"])
        meta = json.loads((Path(out["run_dir"]) /
                           "run-metadata.json").read_text(encoding="utf-8"))
        self.assertEqual(meta["incremental"]["base_sha"], sha)

    def test_the_first_ever_run_cannot_be_incremental(self):
        """There is no baseline to measure from, and falling back to a full changeset
        or an empty one both produce a run labelled incremental that is not. Exit 4,
        name --mode full, and create nothing: a half-built run directory left behind
        would be picked up as the next run's baseline."""
        self.repo_with_commit()
        self.incremental(expect=4)

        self.assertIn("no previous run", self.last_result.stderr)
        self.assertIn("--mode full", self.last_result.stderr)
        self.assertFalse((self.root / "security-audit").exists(),
                         "a refused run must leave nothing behind")

    def test_a_previous_run_that_recorded_no_sha_is_refused(self):
        """A previous run made outside a git checkout, or by a version that did not
        stamp one. There is nothing to measure from, and an empty base yields an empty
        changeset -- which reads as 'nothing changed'."""
        self.repo_with_commit()
        path = self.root / "security-audit" / "2000-01-01"
        path.mkdir(parents=True)
        (path / "run-metadata.json").write_text(
            json.dumps({"skill_version": "2.5.0", "git": {"sha": None}}),
            encoding="utf-8")

        self.incremental(expect=4)
        self.assertIn("no git.sha", self.last_result.stderr)
        self.assertIn("--mode full", self.last_result.stderr)

    def test_a_previous_run_with_no_metadata_at_all_is_refused(self):
        """The directory exists and looks like a baseline, so the failure has to be
        explicit. Silently treating it as 'no previous run' would produce the same
        wrong changeset one message earlier."""
        self.repo_with_commit()
        (self.root / "security-audit" / "2000-01-01").mkdir(parents=True)

        self.incremental(expect=4)
        self.assertIn("no run-metadata.json", self.last_result.stderr)

    def test_a_sha_this_checkout_cannot_resolve_is_refused(self):
        """A rewritten history, a shallow clone, or a different repository. `git diff`
        against an unknown commit fails, the changed set comes back EMPTY, and an
        empty changed set reads as 'nothing changed' rather than as 'the base is
        unknown'. Those are opposite claims and only one of them is safe."""
        self.repo_with_commit()
        self.previous_run("dead" * 10)

        self.incremental(expect=4)
        self.assertIn("could not be resolved as a commit", self.last_result.stderr)
        self.assertIn("nothing changed", self.last_result.stderr)

    def test_the_changed_set_covers_commits_and_the_working_tree(self):
        """Three sources, because one command answers none of it alone: commits since
        the base, uncommitted edits to tracked files, and a brand-new untracked file --
        which is the most likely thing to have been added between two audits and the
        one `git diff` never reports."""
        sha = self.repo_with_commit()
        self.previous_run(sha)
        (self.root / "src" / "committed.py").write_text("y = 2\n", encoding="utf-8")
        self.git("add", "-A")
        self.git("commit", "-qm", "two")
        (self.root / "src" / "app.py").write_text("x = 2\n", encoding="utf-8")
        (self.root / "src" / "untracked.py").write_text("z = 3\n", encoding="utf-8")

        out = self.incremental()
        self.assertEqual(sorted(out["changed_files"]),
                         ["src/app.py", "src/committed.py", "src/untracked.py"])
        self.assertTrue(out["working_tree_dirty"])
        self.assertEqual(
            (Path(out["changed_files_file"]).read_text(encoding="utf-8")).splitlines(),
            sorted(out["changed_files"]))

    def test_the_audits_own_output_is_stripped_from_the_changed_set(self):
        """This audit writes into security-audit/ on every run by construction, so a
        file under it can never be evidence that the CODE changed. On a repository
        that commits its audits, leaving them in would dispatch every unit and make
        the mode `full` at full price -- and the previous run's own markdown would be
        the reason."""
        sha = self.repo_with_commit()
        self.previous_run(sha)
        (self.root / "security-audit" / "2000-01-01" / "04-findings.md").write_text(
            "last run\n", encoding="utf-8")
        (self.root / "security-review").mkdir()
        (self.root / "security-review" / "old.md").write_text("older\n",
                                                              encoding="utf-8")
        (self.root / "src" / "app.py").write_text("x = 9\n", encoding="utf-8")

        out = self.incremental()
        self.assertEqual(out["changed_files"], ["src/app.py"])
        self.assertGreaterEqual(out["changed_files_audit_output_excluded"], 2)
        for path in out["changed_files"]:
            self.assertFalse(path.startswith(("security-audit/", "security-review/")))

    def test_the_changed_file_list_is_written_even_when_it_is_empty(self):
        """"Nothing changed since the last audit" and "nobody computed the changed
        set" select opposite plans: the first dispatches nothing and says so, the
        second cannot be planned at all. plan_run.py tells them apart by whether this
        file exists, so an empty run has to write an empty one."""
        sha = self.repo_with_commit()
        self.previous_run(sha)

        out = self.incremental()
        self.assertEqual(out["changed_files"], [])
        listed = Path(out["changed_files_file"])
        self.assertTrue(listed.is_file())
        self.assertEqual(listed.read_text(encoding="utf-8"), "")

    def test_a_base_ref_cannot_be_supplied_to_this_mode(self):
        """Honouring it would produce a run labelled 'since the last audit' that
        measured from somewhere else, and the label is what the coverage report and
        the delta both read. diff mode already does exactly this, and the message says
        so."""
        self.repo_with_commit()
        self.previous_run("HEAD")

        self.incremental("--base-ref", "origin/main", expect=2)
        self.assertIn("--mode diff --base-ref origin/main", self.last_result.stderr)

    def test_the_limitation_of_the_mode_is_printed_not_implied(self):
        """A run that examines only what changed cannot see a vulnerability in
        unchanged code that became reachable because other code changed. That is a
        property of the mode, so it travels with every artefact the mode produces
        rather than being remembered by whoever chose it."""
        sha = self.repo_with_commit()
        self.previous_run(sha)

        out = self.incremental()
        self.assertIn("did NOT change", out["incremental_limitation"])
        meta = json.loads((Path(out["run_dir"]) /
                           "run-metadata.json").read_text(encoding="utf-8"))
        self.assertIn("not_reassessed", meta["incremental"]["limitation"])

        self.setUp()
        self.repo_with_commit()
        self.assertIsNone(self.init()["incremental_limitation"],
                          "a full run must not carry the incremental caveat")


if __name__ == "__main__":
    unittest.main()


@unittest.skipUnless(HAS_GIT, "the preflight is matched to the checkout's commit")
class PreflightHandoff(InitTestCase):
    """`--preflight PATH`: the preflight already taken is copied in, not taken again.

    SKILL.md ran preflight.py twice -- once to decide, once after the run directory
    existed only to save its JSON -- and the second run repeated a git fetch, every
    scanner's version command and the network checks. Copying the first result is
    only sound if it is a preflight of THIS run, so that is checked before anything
    is created.
    """

    def git(self, *args):
        return subprocess.run(["git", *args], cwd=self.root,
                              capture_output=True, text=True)

    def commit(self, text="x = 1\n") -> str:
        if not (self.root / ".git").exists():
            self.git("init", "-q", ".")
            self.git("config", "user.email", "tests@example.com")
            self.git("config", "user.name", "tests")
            self.git("config", "commit.gpgsign", "false")
        (self.root / "app.py").write_text(text, encoding="utf-8")
        self.git("add", "-A")
        self.git("commit", "-qm", "c")
        return self.git("rev-parse", "HEAD").stdout.strip()

    def preflight(self, sha, status="ready", raw=None):
        path = self.tmp / "preflight-out.json"
        if raw is not None:
            path.write_text(raw, encoding="utf-8")
        else:
            path.write_text(json.dumps({
                "status": status, "stops": [], "warnings": [],
                "repository": {"root": str(self.root), "sha": sha, "is_git": True},
            }), encoding="utf-8")
        return path

    def assertNothingCreated(self):
        self.assertFalse((self.root / "security-audit").exists(),
                         "a refused preflight still created the run directory")

    def test_a_ready_preflight_at_this_commit_is_copied_into_the_run(self):
        """The whole point: the run keeps the preflight that decided it, without paying
        for a second git fetch and a second round of scanner and network probes."""
        sha = self.commit()
        src = self.preflight(sha)
        out = self.init("--preflight", src)
        dest = Path(out["run_dir"]) / "preflight.json"
        self.assertEqual(out["preflight_file"], str(dest))
        self.assertEqual(dest.read_bytes(), src.read_bytes())
        self.assertIn(str(dest), self.last_result.stderr)

    def test_a_preflight_taken_at_another_commit_is_refused(self):
        """The code changed after the checks passed -- the stale-checkout check in
        particular no longer describes what is about to be audited. Carrying it into
        the run would certify a commit preflight never saw."""
        old = self.commit()
        self.commit("x = 2\n")
        self.init("--preflight", self.preflight(old), expect=5)
        self.assertIn("code changed after preflight", self.last_result.stderr)
        self.assertNothingCreated()

    def test_a_preflight_that_said_stop_cannot_start_a_run(self):
        """Hard stop 2: exit 3 from preflight means the run does not start. A run
        directory created from a 'stop' result would be exactly the working-around the
        skill forbids."""
        sha = self.commit()
        self.init("--preflight", self.preflight(sha, status="stop"), expect=5)
        self.assertIn("not 'ready'", self.last_result.stderr)
        self.assertNothingCreated()

    def test_a_missing_or_unparseable_preflight_is_refused_cleanly(self):
        """A truncated file (preflight interrupted mid-write) or a mistyped path must
        be a named refusal, not a traceback -- and must leave no half-built run
        directory for the next run to adopt as its baseline."""
        sha = self.commit()
        self.init("--preflight", self.tmp / "nope.json", expect=5)
        self.assertIn("does not exist", self.last_result.stderr)
        self.init("--preflight", self.preflight(sha, raw='{"status": "re'), expect=5)
        self.assertIn("not valid JSON", self.last_result.stderr)
        self.assertNotIn("Traceback", self.last_result.stderr)
        self.assertNothingCreated()

    def test_without_the_flag_no_preflight_file_is_claimed(self):
        """The output must not imply a preflight was kept when none was passed."""
        out = self.init()
        self.assertIsNone(out["preflight_file"])
        self.assertFalse((Path(out["run_dir"]) / "preflight.json").exists())
