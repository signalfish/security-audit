"""plan_run.py -- the dispatch plan.

The plan is computed rather than improvised because improvising it lost work: in the
first run the ASVS catalogue path reached the chapter briefs and not the threat model
or the specialists, six units independently derived the same session cookie, and the
wave packing paid the heaviest unit's cost twice. In the second run the artefact map
was correct and the schedule made it useless.
"""
from __future__ import annotations

import json
import shutil
import unittest

from support import (FIXTURES, SkillTestCase, load_script, read_json, run_script,
                     write_json)

SCRIPT = "plan_run.py"

#: Units gated behind a feature flag, and the flag that admits each. V09-tokens was
#: here until the four lowest-yield sonnet chapters were collapsed into
#: SPEC-key-material, which is deliberately ungated -- see CollapsedUnits below.
FLAGGED_UNITS = {
    "V03-web-frontend": ["--has-frontend"],
    "V04-api": ["--has-api"],
    "V05-file-handling": ["--has-files"],
    "V10-oauth-oidc": ["--has-oauth", "--has-oauth-interactive"],
    "V17-webrtc": ["--has-webrtc"],
    "LLM-review": ["--has-llm"],
    "MAS-review": ["--has-mobile"],
}

ALL_FLAGS = ["--has-api", "--has-frontend", "--has-files", "--has-jwt", "--has-llm",
             "--has-mobile", "--has-oauth", "--has-oauth-interactive", "--has-webrtc"]

REPO_FILES = {
    "src/app.ts": "export const handler = () => 1;\n",
    "node_modules/left-pad/index.js": "module.exports = 1;\n",
    "dist/bundle.js": "console.log(1);\n",
    "bun.lock": "lockfileVersion: 1\n",
    "legacy/old.py": "print('old')\n",
    "extras/deep/data.py": "DATA = 1\n",
    "public/logo.png": "not really a png\n",
    "security-audit/2026-08-19/03-control-review/V08-authorization.md": "last run\n",
}


class PlanTestCase(SkillTestCase):

    def setUp(self):
        super().setUp()
        self.make_repo(with_tree=False, extra_files=REPO_FILES)

    def plan(self, *args, expect=0):
        result = run_script(SCRIPT, self.run_dir, "--repo-root", self.repo, *args)
        self.assertEqual(result.returncode, expect,
                         f"STDOUT:\n{result.stdout}\nSTDERR:\n{result.stderr}")
        self.last_result = result
        return read_json(self.run_dir / "plan.json") if expect == 0 else None

    def units_by_id(self, plan):
        return {u["id"]: u for u in plan["units"]}

    def install_tools(self, fixture, environment="here"):
        """Install a probe fixture as this machine's own result. The fixtures carry no
        environment block, and the planner refuses a probe it cannot place (2.7.0), so
        the block a real detect_tools.sh run would write here is stamped in."""
        doc = read_json(FIXTURES / fixture)
        if environment == "here":
            doc["environment"] = load_script(SCRIPT).current_environment()
        elif environment is not None:
            doc["environment"] = environment
        (self.run_dir / "tools-detected.json").write_text(json.dumps(doc),
                                                          encoding="utf-8")


class Waves(PlanTestCase):

    def test_no_wave_exceeds_the_concurrency_cap(self):
        """The cap exists because of environment limits, not model capability:
        exceeding it fails the run, and a failed run is restarted from the beginning.
        A packer that overfilled one wave would cost the whole review, not one unit."""
        for concurrency in (1, 2, 3, 5):
            with self.subTest(concurrency=concurrency):
                self.setUp()
                plan = self.plan("--concurrency", concurrency, *ALL_FLAGS)
                self.assertEqual(plan["concurrency"], concurrency)
                for wave in plan["waves"]:
                    self.assertLessEqual(len(wave["units"]), concurrency,
                                         f"wave {wave['wave']} is over the cap")

    def test_every_dependency_lands_in_a_strictly_earlier_wave(self):
        """Both kinds of edge, because both bind the scheduler. A hard dependency means
        the unit cannot work without that file; a soft one is the artefact map's
        ordering. In run 2 V14 and V07 shared a wave, V14 found no file at the path the
        map gave it, and re-derived the session cookie -- the exact duplication
        ownership exists to remove, reintroduced by the scheduler."""
        for concurrency in (1, 2, 4):
            with self.subTest(concurrency=concurrency):
                self.setUp()
                plan = self.plan("--concurrency", concurrency, *ALL_FLAGS)
                units = self.units_by_id(plan)
                for unit in plan["units"]:
                    if unit["status"] != "pending":
                        continue
                    for dep in unit["depends_on"] + unit["soft_depends_on"]:
                        self.assertLess(
                            units[dep]["wave"], unit["wave"],
                            f"{unit['id']} is dispatched with or before {dep}")

    def test_every_pending_unit_is_scheduled_exactly_once(self):
        """A unit dropped from the waves is a chapter nobody reviews, and the coverage
        report would still list it as in scope. A unit scheduled twice is paid for
        twice and its second output overwrites the first."""
        plan = self.plan("--concurrency", 3, *ALL_FLAGS)
        scheduled = [u["id"] for wave in plan["waves"] for u in wave["units"]]
        pending = [u["id"] for u in plan["units"] if u["status"] == "pending"]
        self.assertEqual(sorted(scheduled), sorted(pending))
        self.assertEqual(len(scheduled), len(set(scheduled)))
        self.assertEqual(plan["totals"]["pending"], len(pending))

    def test_waves_are_packed_by_descending_weight(self):
        """A wave costs what its slowest unit costs, so a level's wall clock is the sum
        of the per-wave maxima. Filling waves in declaration order put 78KB, 72KB and
        70KB units in one wave and 20KB, 44KB and 45KB units in another in the first
        run, paying the heavy maximum twice while a light wave sat on unused headroom."""
        plan = self.plan("--concurrency", 3, *ALL_FLAGS)
        for wave in plan["waves"]:
            weights = [u["weight"] for u in wave["units"]]
            self.assertEqual(weights, sorted(weights, reverse=True),
                             f"wave {wave['wave']} is not packed heaviest-first")
        self.assertEqual(
            plan["totals"]["expected_wall_clock_weight"],
            sum(max(u["weight"] for u in wave["units"]) for wave in plan["waves"]),
            "expected_wall_clock_weight must be the sum of the per-wave maxima -- it is "
            "the only reason `weight` exists")

    def test_the_work_unit_table_is_self_consistent(self):
        """validate_table() catches duplicate ids, unknown dependencies, colliding
        output files, an artefact with no citers key and a confirm weight that is not
        below its enumerate weight. It runs before anything else so a table-authoring
        mistake surfaces here rather than as a chapter silently dropped mid-run."""
        module = load_script(SCRIPT)
        self.assertEqual(module.validate_table(), [])

    def test_concurrency_below_one_is_a_bad_argument(self):
        """Exit 2, not a plan with zero waves. A concurrency of 0 would produce an empty
        dispatch that looks like a completed review."""
        self.plan("--concurrency", 0, expect=2)
        self.assertIn("--concurrency must be at least 1", self.last_result.stdout)


class FeatureFlags(PlanTestCase):

    def test_no_flags_excludes_exactly_the_flagged_units(self):
        """Exclusions are reported with a reason so a missing chapter is visible in the
        plan rather than silently absent. A reader of 06-coverage-and-limitations.md
        needs to know V05 did not run because the codebase handles no files, not
        because nobody noticed."""
        plan = self.plan()
        excluded = {e["id"]: e["reason"] for e in plan["excluded"]}
        self.assertEqual(set(excluded), set(FLAGGED_UNITS))
        for unit, flags in FLAGGED_UNITS.items():
            for flag in flags:
                self.assertIn(flag, excluded[unit])

    def test_a_flag_adds_exactly_its_own_unit(self):
        """One flag, one unit. A flag that pulled in a second chapter would spend a
        wave's budget on ground nobody asked for, and the plan is meant to be the same
        for the same repository twice."""
        baseline = {u["id"] for u in self.plan()["units"]}
        for unit, flags in FLAGGED_UNITS.items():
            with self.subTest(unit=unit):
                self.setUp()
                included = {u["id"] for u in self.plan(*flags)["units"]}
                self.assertEqual(included - baseline, {unit})
                self.assertEqual(baseline - included, set())

    def test_v10_needs_the_interactive_flag_not_just_oauth(self):
        """In the first run a single has_oauth flag fired on a service-account
        client_credentials grant -- no user, no redirect, no consent -- and dispatched a
        full V10 chapter that spent its whole budget establishing that none of V10
        applies. The broad flag still means something to V09 and V06, so it was kept and
        V10 was gated on the narrower signal."""
        plan = self.plan("--has-oauth")
        self.assertNotIn("V10-oauth-oidc", self.units_by_id(plan))
        self.assertTrue(any("--has-oauth-interactive" in n for n in plan["notes"]),
                        "the plan has to say why V10 is absent, or its absence reads as "
                        "an oversight")

        self.setUp()
        plan = self.plan("--has-oauth", "--has-oauth-interactive")
        self.assertIn("V10-oauth-oidc", self.units_by_id(plan))

    def test_diff_mode_drops_the_inventory_and_the_threat_model(self):
        """In diff mode the inventory and threat model come from the previous run, so
        their units are excluded and dependencies on them are dropped rather than left
        unsatisfiable. No atlas is produced either -- naming one as though this run had
        written it is how a consumer ends up reading a file that does not exist."""
        plan = self.plan("--mode", "diff")
        excluded = {e["id"]: e["reason"] for e in plan["excluded"]}
        full_only = {uid for uid, reason in excluded.items()
                     if reason == "not run in diff mode"}
        self.assertIn("TM-threat-model", full_only)
        self.assertTrue(all(uid.startswith("INV-") for uid in full_only - {"TM-threat-model"}))
        for unit in plan["units"]:
            for dep in unit["depends_on"]:
                self.assertNotIn(dep, excluded)
        self.assertIsNone(plan["atlas"]["path"])


class ToolingModes(PlanTestCase):

    CONFIRM_CAPABLE = {"INV-sinks", "SPEC-key-material", "SPEC-supply-chain",
                       "V13-configuration"}

    def enumerate_weight(self, unit_id):
        """The weight in the table, before any confirm-mode substitution."""
        return {u["id"]: u["weight"] for u in load_script(SCRIPT).UNITS}[unit_id]

    def test_no_tools_detected_means_every_unit_enumerates(self):
        """Enumerate mode is the floor of the design and not a degraded path -- the
        first full run had zero of seven scanners installed and produced 25 valid
        findings. A missing, unparseable or failed detection all resolve the same way,
        because the safe direction has to be the default."""
        plan = self.plan(*ALL_FLAGS)
        modes = {u["id"]: u["tooling_mode"] for u in plan["units"]}
        self.assertEqual(set(modes.values()), {"enumerate"})
        self.assertEqual(plan["tooling"]["confirm_mode_units"], [])
        self.assertIn("No tools-detected.json", plan["tooling"]["problem"])
        self.assertTrue(any("enumerate mode" in n for n in plan["notes"]))

    def test_present_scanners_flip_their_units_to_confirm(self):
        """Confirm mode narrows what a unit READS. It never narrows what it may
        CONCLUDE, so every confirm brief still names the classes its tool misses --
        semgrep does not see SQL assembled across three statements, and osv-scanner has
        no opinion on whether a reported CVE is reachable."""
        self.install_tools("tools-detected-full.json")
        plan = self.plan(*ALL_FLAGS)
        units = self.units_by_id(plan)

        self.assertEqual(set(plan["tooling"]["confirm_mode_units"]), self.CONFIRM_CAPABLE)
        for uid in self.CONFIRM_CAPABLE:
            with self.subTest(unit=uid):
                self.assertEqual(units[uid]["tooling_mode"], "confirm")
                self.assertIn("TOOLING MODE: confirm", units[uid]["brief"])
        self.assertIn("semgrep.json", units["INV-sinks"]["brief"])
        self.assertLess(units["INV-sinks"]["weight"],
                        self.enumerate_weight("INV-sinks"),
                        "confirming a scanner's output is less work than enumerating "
                        "from nothing, and the weights drive wave packing")
        self.assertIn("REACHABILITY", units["SPEC-supply-chain"]["brief"])

    def test_a_scanner_never_deletes_a_chapter_from_a_collapsed_unit(self):
        """SPEC-key-material carries four chapters, and the secrets variant it
        inherited from the old SPEC-secrets unit REPLACED the whole brief in confirm
        mode. Left as a confirm_brief through the collapse, installing gitleaks would
        have silently dropped V9, V11 and V12 from the run -- a scanner's presence
        narrowing the review, which is the exact failure the tooling design exists to
        prevent, arriving through the collapse rather than through the scanner."""
        self.install_tools("tools-detected-full.json")
        brief = self.units_by_id(self.plan(*ALL_FLAGS))["SPEC-key-material"]["brief"]

        self.assertIn("ROTATION STATUS", brief, "the confirm text has to be applied")
        for chapter in ("V11 CRYPTOGRAPHY", "V9 SELF-CONTAINED TOKENS",
                        "V12 SECURE COMMUNICATION"):
            with self.subTest(chapter=chapter):
                self.assertIn(chapter, brief,
                              "confirm mode must APPEND to this unit, never replace it")

    def test_a_partial_toolset_flips_only_the_matching_unit(self):
        """A scanner covers one unit's ground, not the review's. The unit with no
        scanner must also say so in its output: a supply-chain chapter that is quiet
        because nothing scanned is not the same claim as one that is quiet because
        nothing is wrong."""
        self.install_tools("tools-detected-partial.json")
        plan = self.plan(*ALL_FLAGS)
        units = self.units_by_id(plan)

        self.assertEqual(plan["tooling"]["confirm_mode_units"], ["INV-sinks"])
        self.assertEqual(units["SPEC-key-material"]["tooling_mode"], "enumerate")
        self.assertIn("PATTERN-BASED, NOT ENTROPY-BASED",
                      units["SPEC-key-material"]["brief"])
        self.assertIn("NO vulnerability data exists",
                      units["SPEC-supply-chain"]["brief"])

    def test_a_tool_that_produced_no_artifact_counts_as_absent(self):
        """detect_tools.sh records a non-zero exit as ok when the artifact is non-empty,
        because a scanner that found something exits non-zero. "failed" means no
        artifact, which is indistinguishable from absent for a unit that would have to
        read one."""
        self.install_tools("tools-detected-partial.json")
        plan = self.plan(*ALL_FLAGS)
        self.assertIn("gitleaks", plan["tooling"]["failed"])
        self.assertNotIn("gitleaks", plan["tooling"]["present"])
        self.assertIn("gitleaks", plan["tooling"]["problem"])

    def test_an_ecosystem_auditor_replaces_the_absent_note(self):
        """Caught running detect_tools.sh against a repo with a package.json and npm
        installed but no osv-scanner and no trivy. A per-ecosystem auditor does not earn
        confirm mode -- it sees one language's manifest, not the graph -- but it does
        produce real CVE data, so the plain 'no vulnerability data exists' note would
        have been a false statement in the report."""
        self.install_tools("tools-detected-related-only.json")
        plan = self.plan(*ALL_FLAGS)
        brief = self.units_by_id(plan)["SPEC-supply-chain"]["brief"]

        self.assertEqual(plan["tooling"]["confirm_mode_units"], [])
        self.assertIn("No whole-graph CVE scanner ran", brief)
        self.assertIn("npm-audit.json", brief)
        self.assertNotIn("NO vulnerability data exists", brief)


class ReadScope(PlanTestCase):

    def by_pattern(self, plan):
        return {row["pattern"]: row["files"]
                for row in plan["read_scope"]["impact"]["by_pattern"]}

    def test_default_exclusions_remove_the_expected_paths(self):
        """The audit's own output leads the list because it is the largest single waste
        measured: 48 files and 1.9MB of the previous run's markdown after one run,
        roughly 475k tokens of prose ABOUT the codebase rather than the codebase, and it
        grows by another run's worth every time."""
        plan = self.plan()
        counts = self.by_pattern(plan)
        for pattern in ("security-audit/", "node_modules/", "dist/", "bun.lock"):
            with self.subTest(pattern=pattern):
                self.assertEqual(counts.get(pattern), 1)
        self.assertEqual(sum(counts.values()),
                         plan["read_scope"]["impact"]["files_excluded"])
        self.assertGreater(plan["read_scope"]["impact"]["bytes_excluded"], 0)

    def test_media_is_excluded_but_svg_is_not(self):
        """SVG is XML, it renders in a browser context, and stored XSS through an
        uploaded or committed SVG is a live class this review looks for. Everything else
        under public/ is opaque to a reader and costs its full size in tokens."""
        (self.repo / "public" / "icon.svg").write_text("<svg/>\n", encoding="utf-8")
        plan = self.plan()
        excluded_patterns = list(self.by_pattern(plan))
        media = [p for p in excluded_patterns if p.startswith("public/")]
        self.assertEqual(len(media), 1, "public/logo.png should be excluded")
        self.assertEqual(self.by_pattern(plan)[media[0]], 1,
                         "only the png, never the svg")

    def test_this_runs_own_directory_is_exempt(self):
        """This run's directory sits inside security-audit/ and therefore inside the
        first default pattern. shared-context.md, resolved-questions.md, the atlas and
        every path in a unit's depends_on_files live there: a unit told both to read
        them and not to open security-audit/ has been handed two instructions and will
        pick one."""
        decoy = self.run_dir / "01-inventory" / "INV-files.md"
        decoy.parent.mkdir(parents=True, exist_ok=True)
        decoy.write_text("this run's own output\n", encoding="utf-8")

        plan = self.plan()
        impact = plan["read_scope"]["impact"]
        self.assertEqual(impact["current_run_exempt"], f"security-audit/{self.RUN}/")
        self.assertEqual(self.by_pattern(plan)["security-audit/"], 1,
                         "only the PREVIOUS run's file is excluded")
        self.assertIn("exempt", plan["read_scope"]["exempt"]["note"].lower())

    def test_lockfiles_are_marked_as_remaining_in_analysis_scope(self):
        """A unit that concluded 'no lockfile present' because this list told it not to
        open one would be a serious regression. The reason travels into plan.json, the
        shared context and the CLI output for exactly that reason."""
        plan = self.plan()
        entries = {e["pattern"]: e for e in plan["read_scope"]["exclude_paths"]}
        self.assertIn("IN ANALYSIS SCOPE", entries["bun.lock"]["reason"])
        self.assertIn("SPEC-supply-chain still assesses it", entries["bun.lock"]["reason"])
        self.assertIn("does not narrow what is under review", plan["read_scope"]["rule"])
        self.assertIn("REMAIN IN ANALYSIS SCOPE", self.last_result.stdout)

        context = (self.run_dir / "shared-context.md").read_text(encoding="utf-8")
        self.assertIn("Read scope -- what not to open", context)
        self.assertIn("bun.lock", context)

    def test_operator_exclusions_are_added_and_labelled(self):
        """Every entry carries its source -- default, config or cli -- because an
        exclusion nobody can attribute is an exclusion nobody can argue with, and this
        list is the obvious way to introduce a false negative."""
        plan = self.plan("--exclude", "legacy/", "--exclude", "extras/**")
        entries = {e["pattern"]: e for e in plan["read_scope"]["exclude_paths"]}
        self.assertEqual(entries["legacy/"]["source"], "cli")
        self.assertEqual(entries["extras/**"]["source"], "cli")
        counts = self.by_pattern(plan)
        self.assertEqual(counts.get("legacy/"), 1)
        self.assertEqual(counts.get("extras/**"), 1,
                         "'**/' has to match at depth zero as well as deeper, which is "
                         "how the first version of this list quietly excluded nothing")

    def test_no_default_excludes_turns_the_list_off_loudly(self):
        """Only pass this when auditing the audit. With the defaults off, units may open
        the previous run's output, the lockfiles and node_modules -- so the plan says so
        rather than leaving the reader to infer it from a smaller table."""
        plan = self.plan("--no-default-excludes")
        self.assertFalse(plan["read_scope"]["defaults_applied"])
        self.assertEqual(plan["read_scope"]["exclude_paths"], [])
        self.assertEqual(plan["read_scope"]["impact"]["files_excluded"], 0)
        self.assertTrue(any("--no-default-excludes is set" in n for n in plan["notes"]))

    def test_config_exclusions_are_read_from_the_repository_config(self):
        """scope.exclude_paths is repository policy and outlives any one run. It is read
        from the same config.yml the Linear phase reads, with the same two parsers."""
        (self.repo / "security-audit" / "config.yml").write_text(
            "version: 1\nscope:\n  exclude_paths: [legacy/, extras/]\n", encoding="utf-8")
        plan = self.plan()
        entries = {e["pattern"]: e for e in plan["read_scope"]["exclude_paths"]}
        self.assertEqual(entries["legacy/"]["source"], "config")
        self.assertIn("repository policy", entries["legacy/"]["reason"])


class ArtefactOrdering(PlanTestCase):

    def edges(self, plan, status):
        return {(e["citer"], e["owner"], e["artefact"])
                for e in plan["soft_dependencies"][status]}

    def test_a_citer_is_ordered_behind_the_unit_that_owns_what_it_cites(self):
        """Ownership without ordering does not work. V08 owns the anon-reachable
        surface and V14 is told to classify it field by field -- and in run 2 the two
        were packed into the same wave. The owner's output file also has to reach the
        citer's depends_on_files, because a dispatch that omits a dependency path is a
        defective dispatch."""
        plan = self.plan("--concurrency", 3, *ALL_FLAGS)
        units = self.units_by_id(plan)

        self.assertIn(("V14-data-protection", "V08-authorization", "anon-reachable-surface"),
                      self.edges(plan, "applied"))
        self.assertIn("V08-authorization", units["V14-data-protection"]["soft_depends_on"])
        self.assertLess(units["V08-authorization"]["wave"],
                        units["V14-data-protection"]["wave"])
        self.assertIn("03-control-review/V08-authorization.md",
                      units["V14-data-protection"]["depends_on_files"])

    def test_redundant_edges_are_recorded_rather_than_dropped(self):
        """Most migration-ledger edges land here, and that is the correct answer rather
        than a no-op: a citer that stops being a hard dependent should not silently stop
        being ordered. The distinction is visible in plan.json so the next reader can
        tell 'already ordered' from 'never ordered'."""
        plan = self.plan(*ALL_FLAGS)
        units = self.units_by_id(plan)
        redundant = self.edges(plan, "redundant")
        self.assertIn(("V08-authorization", "INV-migrations", "database-object-history"),
                      redundant)

        def waits_for(start, target):
            seen, stack = set(), [start]
            while stack:
                uid = stack.pop()
                if uid == target:
                    return True
                if uid in seen:
                    continue
                seen.add(uid)
                stack.extend(units[uid]["depends_on"] + units[uid]["soft_depends_on"])
            return False

        for citer, owner, artefact in redundant:
            with self.subTest(artefact=artefact, citer=citer):
                self.assertTrue(
                    waits_for(citer, owner),
                    f"{citer} was recorded as already waiting for {owner}, and does not")
                self.assertLess(units[owner]["wave"], units[citer]["wave"])

    def test_a_cycle_is_broken_deterministically_and_the_citer_is_told(self):
        """V01 owns outbound-http and LLM-review owns prompt-assembly, and each is a
        citer of the other's artefact: they cannot both go second. Edges are considered
        in artefact declaration order so the same edge is refused every run, and the
        refused citer's brief tells it to derive the artefact itself and say that it
        did -- consolidation then has two accounts to reconcile and knows it."""
        plan = self.plan("--has-llm", *ALL_FLAGS)
        broken = plan["soft_dependencies"]["broken"]
        self.assertEqual(len(broken), 1)
        self.assertEqual(broken[0]["citer"], "V01-injection-taint")
        self.assertEqual(broken[0]["owner"], "LLM-review")
        self.assertEqual(broken[0]["artefact"], "prompt-assembly")

        brief = self.units_by_id(plan)["V01-injection-taint"]["brief"]
        self.assertIn("ARTEFACT ORDER", brief)
        self.assertIn("derive prompt-assembly yourself", brief)
        self.assertTrue(any("could not be ordered without" in n for n in plan["notes"]))

    def test_an_artefact_whose_owners_are_all_excluded_is_visibly_unowned(self):
        """An unowned artefact has to be visible rather than silently assumed to be
        somebody's job. With no --has-llm and no --has-files the map still lists every
        artefact, and whoever needs one derives it once and says so."""
        plan = self.plan()
        artefacts = {a["artefact"]: a for a in plan["artefact_ownership"]}
        self.assertEqual(artefacts["prompt-assembly"]["owner"], "V01-injection-taint",
                         "owners is a preference order, so the fallback owner takes it")
        self.assertIn("upload-handler", artefacts)
        for artefact in artefacts.values():
            if artefact["owner"] is None:
                self.assertIn("derives it once", artefact["note"])


class Resume(PlanTestCase):

    def write_output(self, relative, text):
        path = self.run_dir / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")

    def test_resume_skips_units_that_already_have_output(self):
        """Resume is a supported mode, not a degraded one: an interrupted run is
        resumed rather than restarted, and a restarted review pays for every unit
        again."""
        self.write_output("01-inventory/INV-files.md",
                          "# INV-files\n\nA real inventory, long enough to count as "
                          "substantive content by any measure.\n")
        plan = self.plan("--resume")
        units = self.units_by_id(plan)

        self.assertEqual(plan["complete"], ["INV-files"])
        self.assertEqual(units["INV-files"]["status"], "complete")
        self.assertIsNone(units["INV-files"]["wave"])
        self.assertNotIn("INV-files",
                         [u["id"] for w in plan["waves"] for u in w["units"]])
        self.assertEqual(plan["totals"]["complete"], 1)

    def test_a_whitespace_only_output_file_is_not_complete(self):
        """A subagent that failed partway can leave a whitespace-only stub. Treating a
        non-empty file as complete would silently drop a work unit from the review, and
        the coverage report would still count the chapter as walked."""
        self.write_output("01-inventory/INV-deps.md", "   \n\t\n \n")
        plan = self.plan("--resume")

        self.assertEqual(plan["complete"], [])
        self.assertEqual(self.units_by_id(plan)["INV-deps"]["status"], "pending")

    def test_resume_without_any_output_plans_the_whole_run(self):
        """--resume on a fresh directory has to be identical to a first run. If it were
        not, the safe habit of always passing it would quietly change the plan."""
        fresh = {u["id"] for u in self.plan()["units"] if u["status"] == "pending"}
        self.setUp()
        resumed = {u["id"] for u in self.plan("--resume")["units"]
                   if u["status"] == "pending"}
        self.assertEqual(fresh, resumed)


class SeededFiles(PlanTestCase):

    def test_the_planner_seeds_the_files_every_dispatch_depends_on(self):
        """resolved-questions.md and environment-limits.md are in every unit's
        depends_on_files. init_review.py owns both; the planner seeds them when that
        script did not, because a path that is sometimes absent gets handled sometimes.
        The stub says the detection did not run -- 'nothing was detected' and 'nothing
        detected anything' are different claims."""
        plan = self.plan()
        for name in ("resolved-questions.md", "environment-limits.md"):
            with self.subTest(file=name):
                self.assertTrue((self.run_dir / name).is_file())
                for unit in plan["units"]:
                    self.assertIn(name, unit["depends_on_files"])

        limits = (self.run_dir / "environment-limits.md").read_text(encoding="utf-8")
        self.assertIn("Not detected for this run", limits)
        self.assertIn("never as *clean*", limits)
        self.assertFalse(plan["environment_limits"]["detected"])

    def test_seeded_files_are_never_overwritten(self):
        """By the time the planner runs on a resumed review, resolved-questions.md can
        already hold everything the earlier waves settled. Overwriting it would delete
        the facts the remaining units are about to be told not to re-litigate."""
        settled = ("# Resolved cross-unit questions\n\n### RQ-01 - the shared gate "
                   "checks the role\n\n- **Evidence:** src/auth/gate.py:41-68\n")
        (self.run_dir / "resolved-questions.md").write_text(settled, encoding="utf-8")
        (self.run_dir / "environment-limits.md").write_text(
            "# Environment limits\n\n## ENV-node-modules\n", encoding="utf-8")

        plan = self.plan()
        self.assertEqual((self.run_dir / "resolved-questions.md").read_text(encoding="utf-8"),
                         settled)
        self.assertIn("ENV-node-modules",
                      (self.run_dir / "environment-limits.md").read_text(encoding="utf-8"))
        self.assertTrue(plan["environment_limits"]["detected"])

    def test_the_seeded_template_is_a_shape_rather_than_a_blank_page(self):
        """Seeded empty in run 2, the file stayed empty until a human wrote it up after
        wave 2 -- by which point the units that needed the facts had run. A heading over
        a blank page reads as 'nothing goes here'; a required entry shape reads as an
        instruction."""
        self.plan()
        text = (self.run_dir / "resolved-questions.md").read_text(encoding="utf-8")
        self.assertIn("Required entry shape", text)
        self.assertIn("RQ-nn", text)
        for field in ("Question", "Answer", "Evidence", "Scope limits",
                      "Established by"):
            self.assertIn(field, text)

    def test_the_orchestrator_step_between_the_waves_is_computed(self):
        """The one orchestrator step that sits BETWEEN waves rather than inside one. A
        fact the inventory settled is worth nothing to the threat model or the chapter
        walk if it is written up afterwards, and the step is computed rather than
        remembered because in run 2 it was remembered late."""
        plan = self.plan(*ALL_FLAGS)
        steps = plan["orchestrator_steps"]
        self.assertEqual(len(steps), 1)
        self.assertEqual(steps[0]["before"], "TM-threat-model")

        units = self.units_by_id(plan)
        last_inventory = max(u["wave"] for u in plan["units"]
                             if u["phase"] == "inventory")
        self.assertEqual(steps[0]["after_wave"], last_inventory)
        self.assertGreater(units["TM-threat-model"]["wave"], last_inventory)
        self.assertIn("AFTER THIS WAVE", self.last_result.stdout)


class SharedContext(PlanTestCase):

    def test_every_unit_receives_the_shared_context_and_its_dependency_paths(self):
        """In the first run the ASVS catalogue path was hand-injected into the chapter
        briefs and reached neither the threat model nor the specialists: 25 of the run's
        65 unverified-ID markers came from that one omission, with the catalogue cached
        on disk the whole time. Listing dependencies per unit rather than per phase is
        the fix."""
        plan = self.plan(*ALL_FLAGS)
        for unit in plan["units"]:
            with self.subTest(unit=unit["id"]):
                self.assertEqual(unit["depends_on_files"][0], "shared-context.md")
                for dep in unit["depends_on"]:
                    self.assertIn(self.units_by_id(plan)[dep]["output_file"],
                                  unit["depends_on_files"])
        self.assertTrue((self.run_dir / "shared-context.md").is_file())

    def test_the_shared_context_carries_the_sections_a_unit_cannot_start_without(self):
        """Anything every unit needs is computed once and named in one file. The
        sections below are the ones whose absence has cost a run: the catalogue rule,
        the evidence rule, the read scope, the tooling mode, the atlas, the migration
        ledger, the corrected facts, the environment limits and the artefact map."""
        self.plan(*ALL_FLAGS)
        text = (self.run_dir / "shared-context.md").read_text(encoding="utf-8")
        for heading in ("## 1. Catalogues", "## 2. Evidence rule",
                        "## 3. Read scope", "## 4. Tooling mode", "## 5. Code atlas",
                        "## 6. Migration ledger", "## 7. Corrected facts",
                        "## 8. Environment limits", "## 9. Artefact ownership",
                        "## 10. Scope notes", "## 11. Reporting contract"):
            with self.subTest(heading=heading):
                self.assertIn(heading, text)
        self.assertIn("V15-secure-coding-architecture", text,
                      "the retired unit has to be named as retired, or its absence "
                      "reads as an oversight")


class IncrementalTestCase(PlanTestCase):
    """A run directory laid out as init_review.py --mode since-last-audit leaves it."""

    BASE_SHA = "0123456789abcdef0123456789abcdef01234567"

    def changed(self, *paths, sha=BASE_SHA, write_list=True):
        """Write the changed set and the metadata the planner reads it alongside."""
        if write_list:
            (self.run_dir / "changed-files.txt").write_text(
                "".join(f"{p}\n" for p in paths), encoding="utf-8")
        write_json(self.run_dir / "run-metadata.json", {
            "skill": "security-audit", "skill_version": "2.5.0",
            "mode": "since-last-audit", "base_ref": sha,
            "base_ref_source": f"previous run ({self.PREVIOUS_RUN}) "
                               "run-metadata.json git.sha",
            "previous_run": self.PREVIOUS_RUN,
            "changed_file_count": len(paths),
            "incremental": {"base_sha": sha, "changed_file_count": len(paths)},
        })

    def incremental(self, *args, expect=0):
        return self.plan("--mode", "since-last-audit", *args, expect=expect)


class IncrementalMode(IncrementalTestCase):

    def test_units_are_selected_from_the_files_that_changed(self):
        """`full` re-audits everything and `diff` compares two refs, so neither answers
        the question a repeat user actually asks -- on a clean tree `diff` yields an
        empty changeset while `full` charges for a complete re-audit. Selection here is
        driven by what changed since the previous run's recorded SHA, and a unit whose
        ground nothing touched is skipped with that reason recorded."""
        self.changed("src/app.ts")
        plan = self.incremental("--has-api")
        dispatched = {u["id"] for u in plan["units"]}

        self.assertIn("V01-injection-taint", dispatched)
        self.assertIn("V08-authorization", dispatched)
        self.assertNotIn("SPEC-supply-chain", dispatched,
                         "a source edit does not change the dependency set")
        reasons = {e["id"]: e for e in plan["excluded"]}
        self.assertEqual(reasons["SPEC-supply-chain"]["reason_code"],
                         "unchanged-ground")
        self.assertIn("dependency", reasons["SPEC-supply-chain"]["reason"])

    def test_a_dependency_only_change_dispatches_the_supply_chain_and_not_the_flows(self):
        """The saving has to be real or the mode is `full` wearing a different name. A
        lockfile bump is a supply-chain question and not an authentication one, so the
        class of the changed file decides -- and a manifest is deliberately not also
        `source`, which is the line that stops one lockfile dispatching everything."""
        self.changed("package.json", "bun.lock")
        plan = self.incremental("--has-api")
        dispatched = {u["id"] for u in plan["units"]}

        self.assertIn("SPEC-supply-chain", dispatched)
        self.assertIn("V13-configuration", dispatched)
        for unit in ("V06-authentication", "V07-session-management",
                     "V01-injection-taint"):
            with self.subTest(unit=unit):
                self.assertNotIn(unit, dispatched)

    def test_a_migration_only_change_dispatches_the_database_units(self):
        """A change confined to migration files is a change to database objects, and
        nothing else can be concluded from it without the application code that calls
        them -- which did not change. The four units declaring the class are exactly
        the ones whose ground is the database."""
        self.changed("supabase/migrations/20260820_add_column.sql")
        dispatched = {u["id"] for u in self.incremental("--has-api")["units"]}

        for unit in ("V04-api", "V08-authorization", "V13-configuration",
                     "V14-data-protection"):
            with self.subTest(unit=unit):
                self.assertIn(unit, dispatched)
        self.assertNotIn("V16-logging-errors", dispatched)

    def test_the_audits_own_output_never_dispatches_a_unit(self):
        """security-audit/ changes on every run by construction, so a file under it is
        never evidence that the CODE changed. On a repository that commits its audits,
        counting them would dispatch every unit and make this mode `full` at full
        price. init_review.py strips them; this strips them again, because a
        hand-edited changed-files.txt must not be able to reintroduce them."""
        self.changed("security-audit/2026-08-19/04-findings.md",
                     "security-review/2026-08-01/00-summary.md",
                     "docs/notes.md")
        plan = self.incremental("--has-api")

        self.assertEqual(plan["incremental"]["changed_files"], ["docs/notes.md"])
        self.assertEqual(plan["incremental"]["audit_output_excluded"], 2)
        self.assertEqual(plan["units"], [],
                         "the only surviving change is prose, which selects nothing")
        self.assertIn("never be evidence that the code changed",
                      plan["incremental"]["audit_output_rule"])

    def test_a_changed_set_that_selects_nothing_says_so_loudly(self):
        """Dispatching nothing is a legitimate outcome and a dangerous one to report
        quietly: the run examined nothing, so the previous run's findings stand
        untested and the delta must not call any of them fixed."""
        self.changed()
        plan = self.incremental("--has-api")

        self.assertEqual(plan["units"], [])
        self.assertIn("NO UNIT WAS DISPATCHED", self.last_result.stdout)
        self.assertTrue(any("NOTHING HAS CHANGED" in n for n in plan["notes"]))
        self.assertTrue(any("not report anything as fixed" in n.lower()
                            for n in plan["notes"]))

    def test_a_changed_set_that_was_never_computed_is_refused(self):
        """"Nothing changed since the last audit" and "nobody computed the changed set"
        are opposite claims. The first dispatches nothing and says so; the second
        cannot be planned at all, because selecting from an assumed-empty set produces
        a plan that looks like a review of a repository nobody had changed."""
        self.changed("src/app.ts", write_list=False)
        self.incremental("--has-api", expect=2)

        self.assertIn("changed-files.txt", self.last_result.stdout)
        self.assertIn("--mode full", self.last_result.stdout)
        self.assertFalse((self.run_dir / "plan.json").exists(),
                         "a refused plan must not leave one behind")

    def test_the_inventory_and_the_threat_model_are_reused_not_rebuilt(self):
        """As in diff mode, and the reuse has to be STATED: a unit that silently gets
        no inventory reads none, and an atlas built before the changes has wrong line
        numbers for exactly the files under review."""
        self.changed("src/app.ts")
        plan = self.incremental("--has-api")
        excluded = {e["id"]: e for e in plan["excluded"]}

        for unit in ("INV-routes", "INV-migrations", "TM-threat-model"):
            with self.subTest(unit=unit):
                self.assertEqual(excluded[unit]["reason_code"], "not-in-mode")
        self.assertIsNone(plan["atlas"]["path"])
        self.assertIn("02-threat-model.md", plan["incremental"]["reuse"])
        self.assertIn("line numbers are wrong", plan["incremental"]["reuse"])

    def test_the_base_sha_and_the_changed_count_are_recorded_everywhere(self):
        """A run that cannot say what it measured from cannot be audited later. The
        SHA, its source and the count go into plan.json and onto the CLI, because the
        operator reads one of the two and never both."""
        self.changed("src/app.ts", "src/other.ts")
        plan = self.incremental("--has-api")
        inc = plan["incremental"]

        self.assertEqual(inc["base_sha"], self.BASE_SHA)
        self.assertIn("run-metadata.json", inc["base_sha_source"])
        self.assertEqual(inc["changed_file_count"], 2)
        self.assertEqual(inc["previous_run"], self.PREVIOUS_RUN)
        self.assertIn(self.BASE_SHA, self.last_result.stdout)
        self.assertIn("changed files: 2", self.last_result.stdout)

    def test_every_unit_is_recorded_as_dispatched_or_not_with_a_reason(self):
        """The coverage report has to state exactly what was re-examined and what was
        not. Both halves are computed here rather than reconstructed later from the
        wave list, which cannot distinguish "did not apply" from "nobody looked"."""
        self.changed("src/app.ts")
        plan = self.incremental("--has-api")
        inc = plan["incremental"]

        listed = {u["id"] for u in inc["dispatched"]} | {
            e["id"] for e in inc["not_dispatched"]}
        self.assertEqual(len(listed), len(load_script(SCRIPT).UNITS),
                         "every unit in the table is on exactly one of the two lists")
        for entry in inc["not_dispatched"]:
            with self.subTest(unit=entry["id"]):
                self.assertTrue(entry["reason"])
                self.assertIn(entry["reason_code"],
                              {"not-in-mode", "feature-absent", "unchanged-ground"})
        for entry in inc["dispatched"]:
            with self.subTest(unit=entry["id"]):
                self.assertTrue(entry["matched_classes"],
                                "a dispatched unit must name the changed class that "
                                "selected it")

    def test_the_reachability_limitation_is_stated_not_buried(self):
        """The real limitation of the mode: a vulnerability in code that did not change
        but became reachable because other code did sits in a unit that was never
        dispatched. Stated in plan.json, in the notes, on the CLI and in the shared
        context -- a limitation only a reference file mentions does not qualify a
        result somebody has already read."""
        self.changed("src/app.ts")
        plan = self.incremental("--has-api")

        for text in (plan["incremental"]["limitation"],
                     plan["not_reassessed"]["limitation"]):
            self.assertIn("MISS A FINDING IN CODE THAT DID NOT CHANGE", text)
        self.assertTrue(any("became reachable" in n.lower() for n in plan["notes"]))
        self.assertIn("LIMITATION:", self.last_result.stdout)
        self.assertIn("became REACHABLE because other code changed",
                      (self.run_dir / "shared-context.md").read_text(encoding="utf-8"),
                      "every unit reads the shared context, and a unit that does not "
                      "know the run is incremental will describe its coverage as if "
                      "it were not")


class NonDispatchingPaths(IncrementalTestCase):
    """Tooling, editor and VCS configuration dispatches nothing.

    Measured: a run whose whole changed set was one migration, one CI workflow,
    .gitattributes, CLAUDE.md and .claude/settings.json dispatched ELEVEN units, six of
    them opus. Four of the six -- injection taint, business logic, authentication,
    session management -- were pulled in solely because .gitattributes and a settings
    file matched no class pattern and fell through to the `source` default. Roughly
    $2-4 of opus reasoning applied to a line-ending policy.

    The source default is correct and stays: an unrecognised .ts must dispatch the
    reasoning chapters. The fix is naming the paths that cannot change what the running
    application does, and checking that list first.
    """

    def test_editor_and_vcs_config_dispatches_nothing(self):
        """.gitattributes and .claude/settings.json cannot alter application
        behaviour, so no chapter has anything to review in them."""
        self.changed(".gitattributes", ".claude/settings.json", ".prettierrc",
                     "CLAUDE.md")
        plan = self.incremental()
        self.assertEqual(plan["units"], [],
                         "a changed set of pure tooling config must dispatch nothing")

    def test_the_source_default_still_applies_to_unrecognised_code(self):
        """The counter-case, and the reason the non-dispatching list is explicit rather
        than a widened default. A file type the patterns do not know must still be
        treated as source -- erring the other way silently drops real code."""
        self.changed("src/lib/handler.unknownext")
        plan = self.incremental()
        self.assertTrue(plan["units"],
                        "an unrecognised file under src/ must still dispatch")

    def test_three_lookalikes_carry_a_real_class(self):
        """Each of these looks like tooling preference and is not. Registry config is
        the supply chain; .gitignore is how a secret becomes committed; a disabled lint
        rule is a control that stopped running. Putting any of them in the
        non-dispatching list would be the expensive kind of tidy."""
        for path, expected in ((".npmrc", "dependency"),
                               (".gitignore", "ci-config"),
                               ("eslint.config.js", "ci-config")):
            with self.subTest(path=path):
                self.changed(path)
                plan = self.incremental()
                self.assertIn(expected, plan["incremental"]["changed_file_classes"],
                              f"{path} must carry the {expected} class")
                self.assertTrue(plan["units"], f"{path} must dispatch something")


class NotReassessed(IncrementalTestCase):
    """The list compare_runs.py consumes to classify a finding as not-reassessed.

    A unit that was not dispatched has not established anything, and a finding whose
    ground nobody examined is not fixed, not persisting and not regressed. Reporting
    it as any of those asserts a check nobody made -- the same false-reassurance
    failure that made the delta refuse a fixed count across skill versions.
    """

    def test_every_undispatched_unit_is_listed_with_its_reason_and_its_ground(self):
        """A count is not enough. "V17 was skipped" and "V17 was skipped because
        nothing in the changed set touches WebRTC" are different statements to a
        reader deciding whether to trust the delta."""
        self.changed("src/app.ts")
        plan = self.incremental("--has-api")
        entries = {u["id"]: u for u in plan["not_reassessed"]["units"]}

        self.assertIn("SPEC-supply-chain", entries)
        self.assertEqual(entries["SPEC-supply-chain"]["categories"], ["A03:2025"])
        self.assertEqual(entries["SPEC-supply-chain"]["reason_code"],
                         "unchanged-ground")
        self.assertEqual(entries["V17-webrtc"]["asvs_chapters"], ["V17"])
        self.assertEqual(entries["V17-webrtc"]["reason_code"], "feature-absent")
        for entry in entries.values():
            with self.subTest(unit=entry["id"]):
                self.assertTrue(entry["reason"])
                self.assertTrue(entry["output_file"])
        self.assertIn("NOT RE-ASSESSED", self.last_result.stdout)

    def test_the_aggregate_subtracts_ground_a_dispatched_unit_covers(self):
        """A skipped unit's own chapter is not evidence that nobody looked. V01 and
        LLM-review overlap on injection: classifying an injection finding as
        unexamined because LLM-review was gated out would be a false alarm every run,
        and a delta that cries wolf gets ignored on the run that matters."""
        self.changed("src/app.ts")
        plan = self.incremental("--has-api")
        aggregate = plan["not_reassessed"]["asvs_chapters"]

        self.assertNotIn("V1", aggregate, "V01-injection-taint ran")
        self.assertNotIn("V8", aggregate, "V08-authorization ran")
        self.assertIn("V17", aggregate)
        self.assertIn("A03:2025", plan["not_reassessed"]["categories"])
        self.assertIn("LLM:2026", plan["not_reassessed"]["standards"])

    def test_the_key_is_present_on_a_full_run_but_claims_no_gap(self):
        """A key that is sometimes absent gets handled sometimes, so it is written in
        every mode -- but a full run walks everything that applies, and `units` has to
        be EMPTY there. A consumer reads a non-empty `units` as evidence the run was
        partial, and a full run misreported as partial puts every previous finding
        into NotReassessed: a wall of unchecked findings on a run that checked all of
        them, which is the failure this whole block exists to prevent, inverted."""
        plan = self.plan()  # full mode, no flags: seven chapters do not apply
        self.assertEqual(plan["not_reassessed"]["mode"], "full")
        self.assertIsNone(plan["not_reassessed"]["limitation"],
                          "the reachability limitation belongs to the incremental "
                          "mode and must not be claimed of a full run")
        self.assertEqual(plan["not_reassessed"]["units"], [])
        self.assertEqual(plan["not_reassessed"]["asvs_chapters"], [])

    def test_a_chapter_a_flag_gated_out_is_reported_as_inapplicable_not_absent(self):
        """"This repository has no WebRTC" and "nobody looked at the WebRTC" are
        different claims and the coverage report needs both spellings. The second is a
        gap; the first is not, and reporting it as one trains a reader to skip the
        section. The note keeps the sharp edge visible: a flag nobody set looks
        exactly like a chapter that does not apply, so a previous finding in one of
        them disappears looking fixed."""
        plan = self.plan()
        block = plan["not_reassessed"]
        inapplicable = {u["id"]: u for u in block["not_applicable"]}

        self.assertEqual(set(inapplicable), set(FLAGGED_UNITS))
        self.assertEqual(inapplicable["V17-webrtc"]["chapter"], "V17")
        for entry in inapplicable.values():
            with self.subTest(unit=entry["id"]):
                self.assertEqual(entry["reason_code"], "feature-absent")
        self.assertIn("looking fixed", block["not_applicable_note"])

        self.setUp()
        plan = self.plan(*ALL_FLAGS)
        self.assertEqual(plan["not_reassessed"]["not_applicable"], [],
                         "with every flag set, every chapter applies")

    def test_a_resumed_unit_counts_as_examined(self):
        """Its output exists on disk from an earlier session of the same run, so its
        ground WAS examined -- by that session, which is what resume means. Listing it
        as not-reassessed would tell the delta to distrust a chapter that was
        written."""
        module = load_script(SCRIPT)
        included = [u for u in module.UNITS if u["id"] == "V16-logging-errors"]
        excluded = [{"id": "V17-webrtc",
                     "reason": "no changed file touches this unit's ground",
                     "reason_code": "unchanged-ground"}]

        listed = module.build_not_reassessed("since-last-audit", included, excluded, [])
        self.assertEqual([u["id"] for u in listed["units"]], ["V17-webrtc"])
        self.assertEqual(listed["asvs_chapters"], ["V17"])

        resumed = module.build_not_reassessed("since-last-audit", included, excluded,
                                              ["V17-webrtc"])
        self.assertEqual(resumed["units"], [])
        self.assertEqual(resumed["asvs_chapters"], [])

    def test_the_rule_travels_with_the_list(self):
        """A caveat a reader has to go and find does not qualify a number they have
        already copied. The consumer instruction is inline in plan.json and on the
        CLI, in the same place as the list it governs."""
        self.changed("src/app.ts")
        plan = self.incremental("--has-api")
        rule = plan["not_reassessed"]["rule"]

        self.assertIn("established nothing", rule)
        self.assertIn("not fixed", rule)
        self.assertIn("aggregates", rule)
        self.assertIn(rule, self.last_result.stdout)


class TierMap(PlanTestCase):
    """The tier map is backed by one run's measured per-unit token counts.

    Six of seven haiku inventory units contained material errors, and every one was
    interpretive rather than a transcription slip: an invented function name, a table
    whose own column contradicted its stated total, a registry conclusion drawn
    backwards, an absence claim on a guarded endpoint. The correction burden, not the
    token bill, is what haiku costs.
    """

    def tiers(self, plan):
        return {u["id"]: u["tier"] for u in plan["units"]}

    def test_the_interpretive_inventory_units_run_at_sonnet(self):
        """Each of these has to JUDGE WHAT CODE DOES rather than list where it is.
        INV-sinks' error would have become a false finding; INV-routes' propagates
        into five chapters; INV-deps feeds the opus supply-chain unit that produced
        the run's two highest-value findings; INV-config has to tell an absent
        workflow directory from an absent CI system."""
        tiers = self.tiers(self.plan(*ALL_FLAGS))
        for unit in ("INV-routes", "INV-sinks", "INV-deps", "INV-config"):
            with self.subTest(unit=unit):
                self.assertEqual(tiers[unit], "sonnet")

    def test_pure_enumeration_stays_at_haiku(self):
        """The test is what the unit is ASKED to do, not whether it once erred.
        INV-migrations' single error was a judgement its own brief forbids -- it
        volunteered "constant-time" about plain SQL equality -- and a unit that breaks
        its brief is fixed by tightening the brief, not by paying four times as much
        for the same transcription."""
        plan = self.plan(*ALL_FLAGS)
        tiers = self.tiers(plan)
        for unit in ("INV-files", "INV-secrets", "INV-migrations"):
            with self.subTest(unit=unit):
                self.assertEqual(tiers[unit], "haiku")
        self.assertIn("no judgements",
                      self.units_by_id(plan)["INV-migrations"]["brief"])

    def test_the_cross_boundary_units_stay_at_opus(self):
        """Cost per finding was near-identical between opus and sonnet, so there is no
        saving to be had by moving these down -- and opus captured seven of the run's
        nine P1s on fewer tokens. Downgrading them is where a cheaper review becomes a
        wrong one."""
        tiers = self.tiers(self.plan(*ALL_FLAGS))
        for unit in ("V01-injection-taint", "V02-validation-business-logic",
                     "V06-authentication", "V07-session-management",
                     "V08-authorization", "SPEC-supply-chain", "TM-threat-model",
                     "LLM-review"):
            with self.subTest(unit=unit):
                self.assertEqual(tiers[unit], "opus")

    def test_a_retiered_units_weight_moves_with_it(self):
        """`weight` is a duration proxy and it drives wave packing, so a unit that now
        reasons about what it lists rather than transcribing it must not still be
        packed as the cheaper unit it was. A stale weight mis-packs the wave that
        carries it and the run pays the maximum twice."""
        weights = {u["id"]: u["weight"] for u in load_script(SCRIPT).UNITS}
        self.assertGreater(weights["INV-routes"], 48)
        self.assertGreater(weights["INV-sinks"], 42)


class CollapsedUnits(PlanTestCase):
    """V9, V11, V12 and the candidate-secret pass cost ~$2.20 between them in the
    measured run and produced four findings, none above P3. They are collapsed into
    SPEC-key-material because they are one subject read four times -- where a secret
    comes from, what algorithm consumes it, what a token does with it, and what
    protects it in transit -- not because they were the cheap ones.
    """

    COLLAPSED = ("V09-tokens", "V11-cryptography", "V12-secure-communication",
                 "SPEC-secrets")

    def test_the_collapsed_unit_carries_all_four_chapters(self):
        """A collapse that quietly covered three of four chapters would be a dropped
        chapter wearing the word "merged". The brief names each, and the unit declares
        all four grounds so a run that skips it reports every one of them."""
        plan = self.plan(*ALL_FLAGS)
        unit = self.units_by_id(plan)["SPEC-key-material"]

        self.assertEqual(unit["covers"], ["V9", "V11", "V12", "A04:2025"])
        for chapter in ("SECRET LOADING", "V11 CRYPTOGRAPHY",
                        "V9 SELF-CONTAINED TOKENS", "V12 SECURE COMMUNICATION"):
            with self.subTest(chapter=chapter):
                self.assertIn(chapter, unit["brief"])

    def test_nothing_gated_by_a_feature_flag_was_lost_in_the_collapse(self):
        """The trap in any collapse. V09-tokens was gated on --has-jwt and the other
        three were ungated, so a naive merge inherits the gate and silently drops
        cryptography, secure communication and the secrets pass on every repository
        with no JWT. The merged unit is ungated and carries the V9 half
        unconditionally, with the V10 lesson applied inside the brief instead."""
        plan = self.plan()  # no flags at all
        unit = self.units_by_id(plan).get("SPEC-key-material")

        self.assertIsNotNone(unit, "the merged unit must not inherit V09's gate")
        self.assertEqual(unit["applies_when"], [])
        self.assertIn("V9 SELF-CONTAINED TOKENS", unit["brief"])
        self.assertIn("three lines", unit["brief"],
                      "an inapplicable chapter is answered in three lines, not by "
                      "spending the unit's budget proving it does not apply")
        self.assertNotIn("V9", plan["not_reassessed"]["asvs_chapters"])
        self.assertNotIn("V11", plan["not_reassessed"]["asvs_chapters"])

    def test_the_collapsed_ids_are_reported_as_moved_not_missing(self):
        """A reader who cannot find V11 in the output has no way to tell a chapter
        that moved from a chapter nobody walked. Both go in the shared context, beside
        the retired V15, for the same reason."""
        module = load_script(SCRIPT)
        self.assertEqual(set(module.COLLAPSED_INTO), set(self.COLLAPSED))

        self.plan(*ALL_FLAGS)
        context = (self.run_dir / "shared-context.md").read_text(encoding="utf-8")
        for unit in self.COLLAPSED:
            with self.subTest(unit=unit):
                self.assertIn(unit, context)
                self.assertNotIn(unit, {u["id"] for u in module.UNITS})
        self.assertIn("SPEC-key-material", context)

    def test_the_high_value_units_were_not_collapsed(self):
        """The rule the grouping had to obey: nothing that produced a P1 or better,
        and never SPEC-supply-chain, whose exhaustive per-package enumeration produced
        two of the highest-value findings in the run and is the one thing in that
        chapter that does not decompose."""
        units = self.units_by_id(self.plan(*ALL_FLAGS))
        self.assertIn("SPEC-supply-chain", units)
        self.assertEqual(units["SPEC-supply-chain"]["tier"], "opus")
        self.assertIn("V10-oauth-oidc", units,
                      "V10 is the same size and was deliberately left alone")

    def test_the_merged_weight_is_below_the_sum_it_replaced(self):
        """149 across four units was four payments of the same setup cost -- finding
        the same env wiring, the same TLS configuration, the same crypto call sites.
        One unit pays it once. A merged weight equal to the sum would be four reviews
        in one context window, which is not what was measured or what is claimed."""
        weights = {u["id"]: u["weight"] for u in load_script(SCRIPT).UNITS}
        self.assertLess(weights["SPEC-key-material"], 38 + 37 + 43 + 31)
        self.assertGreater(weights["SPEC-key-material"], 43,
                           "and above the largest of the four, because it does all "
                           "four chapters and not a sampled version of them")


class ProbeProvenance(PlanTestCase):

    def test_a_probe_written_in_another_shell_is_refused(self):
        """2026-10-15: a run started in Git Bash on Windows recorded zero of seven
        scanners; a later session in WSL, with all seven on PATH, resumed from that
        file and planned every unit in enumerate mode. The planner now refuses a probe
        result that names a different shell, machine or home directory."""
        here = load_script(SCRIPT).current_environment()
        elsewhere = dict(here, kind="git-bash", home="/c/Users/someone")
        self.install_tools("tools-detected-full.json", environment=elsewhere)
        self.plan(*ALL_FLAGS, expect=5)
        self.assertIn("written somewhere else", self.last_result.stderr)
        self.assertIn("detect_tools.sh", self.last_result.stderr)

    def test_a_probe_from_before_provenance_was_recorded_is_refused(self):
        """The 2026-10-15 file was written by 2.6.1, which recorded no environment.
        A file that cannot be placed is treated as written elsewhere, because the
        failure it guards against is indistinguishable from a legitimate old file."""
        self.install_tools("tools-detected-full.json", environment=None)
        self.plan(*ALL_FLAGS, expect=5)
        self.assertIn("older than 2.7.0", self.last_result.stderr)

    def test_a_probe_from_this_shell_is_accepted(self):
        """The refusal must not fire on the normal path, or every run stops."""
        self.install_tools("tools-detected-full.json")
        plan = self.plan(*ALL_FLAGS)
        self.assertTrue(plan["tooling"]["confirm_mode_units"])



def profile_doc(*flags, stacks=()):
    """A detect_stack.py profile raising `flags` (names without --has-), each with one
    evidence item."""
    features = {}
    for flag in load_script(SCRIPT).FEATURE_FLAGS:
        on = flag[4:] in flags
        features[flag] = {"detected": on,
                          "evidence": [f"src/x.py:1: {flag} signal"] if on else []}
    return {"schema_version": "1.0", "features": features,
            "stacks": [{"name": s, "evidence": ["m"]} for s in stacks]}


class StackProfile(PlanTestCase):

    def write_profile(self, doc, name="stack-profile.json"):
        path = self.run_dir / name
        if isinstance(doc, str):
            path.write_text(doc, encoding="utf-8")
        else:
            write_json(path, doc)
        return path

    def test_a_profile_adds_a_flag_nobody_set(self):
        """The failure the profile exists for: an orchestrator that forgot --has-webrtc
        dropped V17 as not applicable, indistinguishable from a repository with no
        WebRTC. The default profile path is read without being named."""
        self.write_profile(profile_doc("webrtc"))
        plan = self.plan()
        self.assertIn("V17-webrtc", self.units_by_id(plan))
        self.assertEqual(plan["feature_sources"], {"has_webrtc": "profile"})
        self.assertEqual(plan["profile_file"], str(self.run_dir / "stack-profile.json"))
        self.assertEqual(plan["profile_evidence"]["has_webrtc"],
                         ["src/x.py:1: has_webrtc signal"])
        self.assertIn("webrtc (profile)", self.last_result.stdout)
        self.assertIn("added webrtc: src/x.py:1:", self.last_result.stdout)

    def test_a_profile_never_removes_a_cli_flag(self):
        """Union, never override. The detector has blind spots; a flag the
        orchestrator set from its own reading of the code must survive a profile that
        did not see it, or the profile becomes a new way to lose a chapter."""
        self.write_profile(profile_doc("api"))
        plan = self.plan("--has-llm", "--has-api")
        self.assertTrue(plan["context"]["features"]["has_llm"])
        self.assertIn("LLM-review", self.units_by_id(plan))
        self.assertEqual(plan["feature_sources"],
                         {"has_llm": "cli", "has_api": "both"})
        out = self.last_result.stdout
        self.assertIn("api (cli+profile)", out)
        self.assertIn("llm (cli)", out)
        self.assertIn("NOT detected by the profile: llm", out)

    def test_stacks_are_unioned_with_provenance(self):
        """The stack list reaches every unit's shared context; one the CLI named must
        not be replaced by the profile's, and a duplicate must not appear twice."""
        self.write_profile(profile_doc(stacks=("python", "django")))
        plan = self.plan("--stack", "Python", "--stack", "react")
        self.assertEqual(plan["context"]["stacks"], ["Python", "react", "django"])
        self.assertEqual(plan["stack_sources"],
                         {"Python": "both", "react": "cli", "django": "profile"})

    def test_an_explicit_profile_path_is_used(self):
        """--profile lets the orchestrator point at a profile written elsewhere; a
        path it named and the planner ignored would be silent loss again."""
        path = self.tmp / "elsewhere.json"
        write_json(path, profile_doc("files"))
        plan = self.plan("--profile", path)
        self.assertIn("V05-file-handling", self.units_by_id(plan))
        self.assertEqual(plan["profile_file"], str(path.resolve()))

    def test_a_malformed_profile_warns_and_plans_from_the_cli(self):
        """The profile is written into a directory the run shares with untrusted
        tooling output. A broken one must cost its additions, not the plan -- and must
        say so, or the plan looks like it had the profile's help."""
        for bad in ("{not json", json.dumps(["a list"]), json.dumps({"stacks": []})):
            with self.subTest(bad=bad):
                self.setUp()
                self.write_profile(bad)
                plan = self.plan("--has-api")
                self.assertIn("warning: stack profile", self.last_result.stderr)
                self.assertEqual(plan["feature_sources"], {"has_api": "cli"})
                self.assertTrue(any("stack profile" in n and "CLI feature flags only"
                                    in n for n in plan["notes"]))
                self.assertIn("NOT USED", self.last_result.stdout)

    def test_a_missing_explicit_profile_warns(self):
        """A path the orchestrator named that does not exist is a mistake worth a
        warning, not a crash and not a silent fallback."""
        plan = self.plan("--profile", self.tmp / "absent.json", "--has-api")
        self.assertIn("could not be read", self.last_result.stderr)
        self.assertEqual(plan["feature_sources"], {"has_api": "cli"})

    def test_no_profile_is_recorded_as_such(self):
        """Without a profile every flag is the orchestrator's word alone; the plan
        must say so, because an unset flag in that case may be one nobody checked."""
        plan = self.plan("--has-api")
        self.assertIsNone(plan["profile_file"])
        self.assertEqual(plan["feature_sources"], {"has_api": "cli"})
        self.assertTrue(any("No stack profile" in n for n in plan["notes"]))
        self.assertIn("stack profile: none", self.last_result.stdout)

    def test_a_real_detector_profile_round_trips(self):
        """The two scripts are written to one contract; this pins it end to end, so a
        key renamed in either breaks here rather than in a run."""
        (self.repo / "src" / "bot.py").write_text("from openai import OpenAI\n",
                                                  encoding="utf-8")
        result = run_script("detect_stack.py", "--root", self.repo, "--json-out",
                            self.run_dir / "stack-profile.json")
        self.assertScriptOk(result)
        plan = self.plan()
        self.assertEqual(plan["feature_sources"].get("has_llm"), "profile")
        self.assertIn("LLM-review", self.units_by_id(plan))


class NothingToScan(PlanTestCase):

    def test_ok_nothing_to_scan_is_neither_present_nor_failed(self):
        """osv-scanner on a repository with no lockfile ran correctly and had nothing
        to read. Reported as 'ran and produced no artifact', it sent operators looking
        for a fault; counted as present, it would put a unit in confirm mode against
        output that does not exist."""
        doc = read_json(FIXTURES / "tools-detected-partial.json")
        doc["detected"].append({"tool": "osv-scanner", "status": "ok-nothing-to-scan",
                                "artifact": ""})
        doc["absent"] = [t for t in doc["absent"] if t != "osv-scanner"]
        doc["environment"] = load_script(SCRIPT).current_environment()
        write_json(self.run_dir / "tools-detected.json", doc)
        plan = self.plan(*ALL_FLAGS)
        tooling = plan["tooling"]
        self.assertEqual(tooling["nothing_to_scan"], ["osv-scanner"])
        self.assertNotIn("osv-scanner", tooling["present"])
        self.assertNotIn("osv-scanner", tooling["failed"])
        self.assertNotIn("osv-scanner", tooling["problem"])
        self.assertIn("gitleaks", tooling["problem"])
        self.assertTrue(any("nothing in their remit" in n for n in plan["notes"]))


class ErrorWrapper(PlanTestCase):

    def _cli_with_main(self, replacement):
        import contextlib
        import io
        mod = load_script(SCRIPT)
        original = mod.main
        mod.main = replacement
        err = io.StringIO()
        try:
            with contextlib.redirect_stderr(err):
                code = mod.cli()
        finally:
            mod.main = original
        return code, err.getvalue()

    def test_an_unexpected_exception_exits_70_with_the_defect_message(self):
        """A bare traceback from the planner reads like any tool's complaint, and an
        orchestrator that sees it improvises a plan -- the thing this script exists
        to prevent. The message tells it to stop and report a defect instead."""
        def boom():
            raise KeyError("units")
        code, err = self._cli_with_main(boom)
        self.assertEqual(code, 70)
        self.assertIn("plan_run.py: INTERNAL ERROR (KeyError: 'units'). This is a "
                      "defect in the security-audit skill, not a finding about the "
                      "repository. Stop the run and report this message verbatim.", err)
        self.assertIn("Traceback", err)

    def test_interrupt_exits_130_and_points_at_resume(self):
        """An interrupted plan is recoverable; the operator needs the resume flag, not
        a defect report."""
        def interrupted():
            raise KeyboardInterrupt
        code, err = self._cli_with_main(interrupted)
        self.assertEqual(code, 130)
        self.assertIn("plan_run.py: interrupted", err)
        self.assertIn("--resume", err)

    def test_system_exit_passes_through(self):
        """argparse exits 2 for bad arguments through SystemExit; caught, a typo would
        become exit 70 and a false defect report."""
        result = run_script(SCRIPT, self.run_dir, "--no-such-flag")
        self.assertEqual(result.returncode, 2)
        self.assertNotIn("INTERNAL ERROR", result.stderr)


if __name__ == "__main__":
    unittest.main()
