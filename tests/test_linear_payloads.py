"""linear_payloads.py -- the tracker payloads and the dedupe protocol.

Run 1, as `security-review`, filed nine issues carrying
`<!-- security-review-fingerprint: ... -->`. Run 2, as `security-audit`, searched for
`<!-- security-audit-fingerprint: ... -->`, matched none of them, and would have filed
nine duplicates alongside their existing twins. It was caught because a reviewer
happened to open one of the old issues. The same run wrote nine payloads against a
team name that does not exist in the workspace and printed a success line.
"""
from __future__ import annotations

import json
import re
import shutil
import unittest

from support import (FIXTURES, PYYAML_AVAILABLE, SKILL_DIR, SkillTestCase,
                     load_script, pyyaml_blocked, pyyaml_blocked_env, read_json,
                     run_script, write_json)

SCRIPT = "linear_payloads.py"

CONFIG = """version: 1

linear:
  enabled: true
  team: "Platform"
  project: "Security Hardening"
  label_prefix: security-audit
  extra_labels: [web-app]
"""


def record(fid, band, category_code, path, slug="missing-check", **extra):
    out = {
        "id": fid,
        "band": band,
        "title": f"Finding {fid} in {path}",
        "fingerprint": f"{category_code}|{path}|handler|{slug}",
        "category": f"A0{category_code[-1]}:2025 Broken Access Control",
        "description": "What is wrong, mechanically.",
        "impact": "What the caller obtains.",
        "remediation": "The specific change.",
        "verification": "How the fix is tested.",
        "band_justification": "Why this band.",
        "evidence": [{"path": path, "start_line": 11, "end_line": 13,
                      "symbol": "handler", "note": "the call site"}],
        "context": {"reachability": "unauthenticated", "exposure": "internet"},
        "fix_effort": "S",
    }
    out.update(extra)
    return out


FINDINGS = [
    record("F-001", "P0", "a01", "src/handlers.py"),
    record("F-002", "P1", "a02", "infra/policy.sql", slug="public-column-grant"),
    record("F-003", "P2", "a03", "bun.lock", slug="third-party-registry-resolution"),
    record("F-004", "P3", "a05", "src/wide.py", slug="raw-sql-string-concat"),
    record("F-005", "P1", "a04", "src/crypto.py", slug="weak-primitive", waived=True,
           waiver={"id": "W-001", "expires_on": "2027-02-19",
                   "reason": "Tracked in PLAT-412", "accepted_by": "matt@example.invalid"}),
]


class PayloadTestCase(SkillTestCase):

    def setUp(self):
        super().setUp()
        self.make_repo(with_tree=False)
        self.config = self.repo / "security-audit" / "config.yml"
        self.config.write_text(CONFIG, encoding="utf-8")
        self.write_findings({"findings": FINDINGS})
        self.write_metadata(git={"sha": "0123456789abcdef", "dirty": False})

    def build(self, *args, env=None, expect=0):
        result = run_script(SCRIPT, self.run_dir, *args, env=env)
        self.assertEqual(result.returncode, expect,
                         f"STDOUT:\n{result.stdout}\nSTDERR:\n{result.stderr}")
        self.last_result = result
        path = self.run_dir / "linear-payloads.json"
        return read_json(path) if path.exists() else None

    def payload_for(self, doc, fid):
        for payload in doc["payloads"]:
            if payload["_finding_id"] == fid:
                return payload
        raise AssertionError(f"{fid} has no payload: "
                             f"{[p['_finding_id'] for p in doc['payloads']]}")


class Trailer(PayloadTestCase):

    def test_the_marker_is_a_constant_and_not_the_skill_name(self):
        """A skill's name is presentation and will change again; a dedupe key is a wire
        protocol. Deriving the marker from the name renamed it silently at 2.2.0 and
        invalidated every trailer already in the tracker."""
        module = load_script(SCRIPT)
        self.assertEqual(module.TRAILER_MARKER, "audit-fingerprint")
        self.assertNotIn("security", module.TRAILER_MARKER)

        doc = self.build()
        trailer = self.payload_for(doc, "F-001")["description"].splitlines()[-1]
        self.assertTrue(trailer.startswith("<!-- audit-fingerprint:"), trailer)
        self.assertEqual(doc["protocol"]["trailer_marker"], "audit-fingerprint")

    def test_the_published_pattern_parses_the_trailer_this_run_writes(self):
        """The pattern travels in the payload file so the orchestrator matches with the
        same expression the writer used. A pattern that stopped at the first pipe would
        capture a truncated fingerprint and match nothing -- and the fingerprint is four
        pipe-separated fields."""
        doc = self.build()
        payload = self.payload_for(doc, "F-001")
        match = re.search(doc["protocol"]["trailer_pattern"], payload["description"])
        self.assertIsNotNone(match, "the emitted pattern does not match the emitted body")
        self.assertEqual(match.group(1), payload["_fingerprint"])
        self.assertEqual(match.group(1).count("|"), 3)

    def test_the_trailer_fields_are_readable_and_stop_at_whitespace(self):
        """The fingerprint drifts between runs when the model rewords the slug, so the
        finding id and the run date sit beside it: a human can reconcile by hand when
        the machine match misses, which is the only recovery available once the
        fingerprint has moved. The secondary key contains a pipe too."""
        doc = self.build()
        payload = self.payload_for(doc, "F-001")
        trailer = payload["description"].splitlines()[-1]

        fields = doc["protocol"]["trailer_field_patterns"]
        self.assertEqual(re.search(fields["finding_id"], trailer).group(1), "F-001")
        self.assertEqual(re.search(fields["run_date"], trailer).group(1), self.RUN)
        self.assertEqual(re.search(fields["secondary_key"], trailer).group(1),
                         payload["_secondary_key"])
        self.assertIn("|", payload["_secondary_key"])

    def test_the_reader_matches_all_three_historical_spellings(self):
        """There is no migration step and there must never need to be one: a missed
        match is a duplicate, and duplicates are what end these integrations. Issues
        filed under an older name keep matching forever."""
        module = load_script(SCRIPT)
        self.assertEqual(set(module.TRAILER_MARKERS),
                         {"audit-fingerprint", "security-audit-fingerprint",
                          "security-review-fingerprint"})

        fingerprint = "a03|bun.lock|module|third-party-registry-resolution"
        for marker in module.TRAILER_MARKERS:
            for body in (f"<!-- {marker}: {fingerprint} -->",
                         f"<!-- {marker}: {fingerprint} | finding=F-001 | "
                         f"run=2026-08-20 | key=a03|bun.lock -->"):
                with self.subTest(marker=marker, body=body[:40]):
                    match = re.search(module.TRAILER_PATTERN, body)
                    self.assertIsNotNone(match)
                    self.assertEqual(match.group(1), fingerprint)

    def test_the_payload_file_publishes_every_accepted_spelling(self):
        """The orchestrator matches on the published list, not on this skill's current
        name. If the list ever shrinks to the current marker, every issue filed under
        an older one becomes a duplicate waiting to be created."""
        doc = self.build()
        self.assertEqual(set(doc["protocol"]["trailer_markers_accepted"]),
                         {"audit-fingerprint", "security-audit-fingerprint",
                          "security-review-fingerprint"})
        self.assertIn("not on this skill's current name", doc["protocol"]["trailer_rule"])
        self.assertIn(doc["protocol"]["trailer_marker"],
                      doc["protocol"]["trailer_markers_accepted"])


class Selection(PayloadTestCase):

    def test_only_p0_and_p1_are_filed_by_default(self):
        """A tracker holding four urgent findings gets read. The same tracker holding
        four urgent findings and sixty hygiene items gets filtered, then ignored."""
        doc = self.build()
        self.assertEqual(doc["bands_in_scope"], ["P0", "P1"])
        self.assertEqual([p["_finding_id"] for p in doc["payloads"]], ["F-001", "F-002"])
        excluded = {e["id"]: e["reason"] for e in doc["excluded"]}
        self.assertEqual(excluded["F-003"], "band out of scope")
        self.assertEqual(excluded["F-004"], "band out of scope")

    def test_the_band_scope_can_be_widened_for_one_run(self):
        """Widening is a deliberate decision for a single run at the command line rather
        than a standing setting in the config, which is why no config key sets it."""
        doc = self.build("--bands", "P0,P1,P2,P3")
        self.assertEqual([p["_finding_id"] for p in doc["payloads"]],
                         ["F-001", "F-002", "F-003", "F-004"])
        self.assertEqual(doc["counts"]["by_band"],
                         {"P0": 1, "P1": 1, "P2": 1, "P3": 1})

    def test_an_unrecognised_band_is_reported_and_ignored(self):
        """A typo in --bands must not silently file nothing, and must not silently file
        everything either."""
        doc = self.build("--bands", "P0,P9")
        self.assertIn("ignoring unrecognised band(s): P9", self.last_result.stdout)
        self.assertEqual(doc["bands_in_scope"], ["P0"])

    def test_no_valid_band_is_a_bad_argument(self):
        """Exit 2 rather than a payload file containing nothing, which reads as 'this
        run found nothing worth filing'."""
        self.build("--bands", "urgent", expect=2)
        self.assertIn("no valid band selected", self.last_result.stdout)

    def test_waived_findings_are_excluded_by_default(self):
        """A waiver is an accepted risk with an expiry date on it. Filing it as an issue
        re-opens a decision somebody already made and recorded."""
        doc = self.build()
        self.assertNotIn("F-005", [p["_finding_id"] for p in doc["payloads"]])
        self.assertEqual(doc["counts"]["excluded_waived"], 1)

    def test_include_waived_files_them_with_the_waiver_on_the_issue(self):
        """When they are filed deliberately, the body has to carry the waiver id and its
        expiry -- otherwise the issue looks like an unaccepted finding to whoever picks
        it up."""
        doc = self.build("--include-waived")
        payload = self.payload_for(doc, "F-005")
        self.assertIn("W-001", payload["description"])
        self.assertIn("waiver expires 2027-02-19", payload["description"])


class LabelsAndPriority(PayloadTestCase):

    def test_priority_maps_the_band_onto_linears_scale(self):
        """0 None, 1 Urgent, 2 High, 3 Medium, 4 Low. An off-by-one here files every P0
        as High and every P3 as Medium, and nothing in the issue body would show it."""
        module = load_script(SCRIPT)
        self.assertEqual(module.PRIORITY, {"P0": 1, "P1": 2, "P2": 3, "P3": 4})

        doc = self.build("--bands", "P0,P1,P2,P3")
        for fid, expected in (("F-001", 1), ("F-002", 2), ("F-003", 3), ("F-004", 4)):
            with self.subTest(finding=fid):
                self.assertEqual(self.payload_for(doc, fid)["priority"], expected)

    def test_labels_are_the_three_derived_ones_plus_the_configured_extras(self):
        """The category code comes from the fingerprint's first segment, which
        findings_to_outputs.py has already validated. extra_labels exists because
        without it the derived labels are the only ones applied, and an issue that a
        saved view selects by a repository label would never appear in it."""
        doc = self.build()
        self.assertEqual(self.payload_for(doc, "F-001")["labels"],
                         ["security-audit", "security-audit/P0", "security-audit/a01",
                          "web-app"])
        self.assertEqual(self.payload_for(doc, "F-002")["labels"],
                         ["security-audit", "security-audit/P1", "security-audit/a02",
                          "web-app"])

    def test_an_extra_label_that_repeats_a_derived_one_is_not_applied_twice(self):
        """save_issue replaces an issue's entire label set, so a duplicated label is not
        harmless noise -- it is sent on every update."""
        self.config.write_text(
            CONFIG.replace("extra_labels: [web-app]",
                           "extra_labels: [web-app, security-audit]"),
            encoding="utf-8")
        doc = self.build()
        labels = self.payload_for(doc, "F-001")["labels"]
        self.assertEqual(len(labels), len(set(labels)))
        self.assertEqual(labels.count("security-audit"), 1)

    def test_required_labels_lists_exactly_what_the_payloads_use(self):
        """The preflight asserts what will actually be used. Creating a label nothing
        carries is clutter, and a band with no findings this run gets no label."""
        doc = self.build()
        used = {label for p in doc["payloads"] for label in p["labels"]}
        self.assertEqual(set(doc["required_labels"]), used)
        self.assertNotIn("security-audit/P2", doc["required_labels"])
        self.assertNotIn("security-audit/P3", doc["required_labels"])

    def test_a_custom_label_prefix_is_used_everywhere(self):
        """Change it only if the name collides with an existing scheme in the workspace.
        A prefix applied to two of the three derived labels would split the filter the
        prefix exists to provide."""
        self.config.write_text(CONFIG.replace("label_prefix: security-audit",
                                              "label_prefix: appsec"), encoding="utf-8")
        doc = self.build()
        self.assertEqual(self.payload_for(doc, "F-001")["labels"][:3],
                         ["appsec", "appsec/P0", "appsec/a01"])


class Preflight(PayloadTestCase):

    def test_the_preflight_asserts_the_team_the_project_and_every_label(self):
        """The second real run's config named the team by a shortened form of its name;
        the workspace team's name was longer. Nine payloads were written against a team
        that does not exist and the script printed a success line -- the error would
        first have surfaced at save_issue, after the operator approved the run."""
        doc = self.build()
        preflight = doc["preflight"]
        checks = {c["id"]: c for c in preflight["checks"]}

        self.assertTrue(preflight["must_pass_before_first_save_issue"])
        self.assertFalse(preflight["verified_by_this_script"])
        self.assertEqual(checks["team"]["expect"], "Platform")
        self.assertEqual(checks["team"]["tool"], "list_teams")
        self.assertEqual(checks["project"]["expect"], "Security Hardening")
        for label in doc["required_labels"]:
            with self.subTest(label=label):
                self.assertEqual(checks[f"label:{label}"]["expect"], label)
                self.assertEqual(checks[f"label:{label}"]["tool"], "list_issue_labels")

    def test_every_check_names_where_the_value_came_from_and_what_to_do(self):
        """A failed assertion has to be actionable without reading this script: the
        config key that supplied the name, and the instruction not to hand-edit the
        payloads, because the config is what the next run will read."""
        doc = self.build()
        for check in doc["preflight"]["checks"]:
            with self.subTest(check=check["id"]):
                self.assertIn(str(self.config), check["source"])
                self.assertTrue(check["on_failure"].strip())
        self.assertIn("do not substitute a team name in the payloads by hand",
                      json.dumps(doc["preflight"]))

    def test_the_preflight_is_printed_as_well_as_written(self):
        """Printed rather than left in the JSON, because the failure it catches is one
        where the file looks complete. An operator reading only stdout must still see
        that the team and label names in it are unverified claims about the workspace."""
        self.build()
        self.assertIn("PREFLIGHT", self.last_result.stdout)
        self.assertIn("Platform", self.last_result.stdout)
        self.assertIn("nothing in this file has been checked against the workspace",
                      self.last_result.stdout)

    def test_a_missing_team_is_a_warning_on_the_payload_file(self):
        """save_issue cannot create an issue without a team. The payload file is written
        anyway -- the findings are still worth having -- but it says so at the top
        level rather than failing at the first API call."""
        self.config.write_text(CONFIG.replace('  team: "Platform"\n', ""),
                               encoding="utf-8")
        doc = self.build()
        self.assertIsNone(doc["linear"]["team"])
        self.assertTrue(any("linear.team is not set" in w for w in doc["warnings"]))


class DedupeIndices(PayloadTestCase):

    def test_the_secondary_key_is_the_category_code_and_the_normalised_path(self):
        """The weakness slug is authored by the model and drifts: the same dependency
        finding was `third-party-registry-dependency-resolution` in one run and
        `third-party-registry-resolution` in the next. Nothing was wrong with either
        slug -- the exact fingerprint simply missed and dedupe created a second issue.
        The key deliberately omits the symbol too, which drifts on any rename."""
        module = load_script(SCRIPT)
        self.assertEqual(
            module.secondary_key({"fingerprint": "a03|bun.lock|module|slug-one"}),
            module.secondary_key({"fingerprint": "a03|bun.lock|module|slug-two"}))
        self.assertEqual(
            module.secondary_key({"fingerprint": "A03|./bun.LOCK|module|slug"}),
            "a03|bun.lock")

    def test_a_leading_dot_in_the_path_is_never_stripped(self):
        """`.github/workflows/ci.yml` and `github/workflows/ci.yml` are different files.
        Only a leading separator is removed."""
        module = load_script(SCRIPT)
        self.assertEqual(
            module.secondary_key({"fingerprint": "a02|./.github/workflows/ci.yml|module|slug"}),
            "a02|.github/workflows/ci.yml")

    def test_a_colliding_secondary_key_is_warned_about_not_acted_on(self):
        """Two findings in the same category against the same file collide on this key
        by design, so a match means 'ask the human', never 'update this issue'. The
        collision is reported before any issue in the tracker is even considered."""
        collide = [record("F-001", "P0", "a01", "src/handlers.py", slug="missing-check"),
                   record("F-002", "P1", "a01", "src/handlers.py", slug="other-check")]
        write_json(self.run_dir / "findings.json", {"findings": collide})

        doc = self.build()
        self.assertEqual(doc["secondary_key_collisions"],
                         {"a01|src/handlers.py": ["F-001", "F-002"]})
        self.assertTrue(any("ambiguous" in w for w in doc["warnings"]))
        self.assertIn("NEVER grounds for an automatic update",
                      doc["protocol"]["secondary_key_rule"])

    def test_the_search_query_is_the_fingerprint_alone(self):
        """Filtering the search by label as well would miss an issue whose labels a
        human has since edited, and a missed match files a duplicate. The weaker query
        is carried as a fallback to be run only after the exact one misses."""
        doc = self.build()
        query = doc["search_queries"][0]
        self.assertEqual(query["query"], self.payload_for(doc, "F-001")["_fingerprint"])
        self.assertNotIn("labels", query)
        self.assertEqual(query["_fallback"]["query"],
                         self.payload_for(doc, "F-001")["_secondary_key"])
        self.assertIn("Human confirmation required", query["_fallback_rule"])

    def test_the_sidecar_keys_are_named_for_stripping(self):
        """The underscore keys are matching data, not save_issue parameters. The rule is
        the shape -- strip every key beginning with an underscore -- and the list is
        published so a caller can assert it rather than infer it."""
        doc = self.build()
        self.assertEqual(set(doc["protocol"]["strip_before_save_issue"]),
                         {"_fingerprint", "_secondary_key", "_finding_id", "_fallback",
                          "_fallback_rule"})
        for payload in doc["payloads"]:
            sidecars = {k for k in payload if k.startswith("_")}
            self.assertTrue(sidecars <= set(doc["protocol"]["strip_before_save_issue"]))
        self.assertIn("labels_replace_full_set", doc["protocol"])


class IntegrationDisabled(PayloadTestCase):

    def disable(self):
        self.config.write_text(CONFIG.replace("enabled: true", "enabled: false"),
                               encoding="utf-8")

    def test_disabled_writes_drafts_and_no_payload_file(self):
        """On the first real run the phase was skipped in silence and the operator wrote
        the backlog entries out by hand from the findings report. A skipped phase that
        says nothing is indistinguishable from a phase that found nothing."""
        self.disable()
        doc = self.build()

        self.assertIsNone(doc, "no payload file may exist while the integration is off")
        drafts = self.run_dir / "issue-drafts.md"
        self.assertTrue(drafts.is_file())
        text = drafts.read_text(encoding="utf-8")
        self.assertIn("**Nothing was sent anywhere.**", text)
        self.assertIn("<!-- audit-fingerprint:", text,
                      "a hand-pasted issue still needs the trailer, or the next enabled "
                      "run files a duplicate of it")
        self.assertIn("REPORT THIS TO THE OPERATOR", self.last_result.stdout)

    def test_disabled_removes_a_payload_file_left_by_an_earlier_enabled_run(self):
        """Otherwise the orchestrator can act on stale payloads for a repository where
        the integration has since been turned off."""
        stale = self.build()
        self.assertIsNotNone(stale)
        self.disable()
        self.build()
        self.assertFalse((self.run_dir / "linear-payloads.json").exists())
        self.assertIn("Removed stale linear-payloads.json", self.last_result.stdout)

    def test_no_drafts_suppresses_the_drafts_file(self):
        """The drafts are for an operator who wants to paste them somewhere. A run that
        wants neither must be able to say so without editing the config."""
        self.disable()
        self.build("--no-drafts")
        self.assertFalse((self.run_dir / "issue-drafts.md").exists())
        self.assertIn("would have been filed", self.last_result.stdout)

    def test_a_missing_config_file_is_treated_as_disabled(self):
        """Integration is opt-in. A review that files tickets by default cannot be run
        exploratively, so the absence of a config is the same answer as enabled: false
        -- and the message says which of the two it was."""
        self.config.unlink()
        doc = self.build()
        self.assertIsNone(doc)
        self.assertIn("no config file at", self.last_result.stdout)


class ConfigParsing(PayloadTestCase):

    def test_the_builtin_parser_produces_the_same_payloads_as_pyyaml(self):
        """The skill has no install step, so the config is read by a small built-in
        parser wherever PyYAML is absent -- which is most CI runners and most fresh
        laptops. Two parsers with two answers means the team, the labels or the enabled
        flag differ between machines, with nothing in the output to show it."""
        if not PYYAML_AVAILABLE:
            self.skipTest("PyYAML is not installed, so both runs would take the same "
                          "path; the fallback is exercised by every other test here")
        shutil.copyfile(SKILL_DIR / "assets" / "config.example.yml", self.config)
        self.config.write_text(
            self.config.read_text(encoding="utf-8").replace("enabled: false",
                                                            "enabled: true"),
            encoding="utf-8")

        with_pyyaml = self.build()
        (self.run_dir / "linear-payloads.json").unlink()
        without = self.build(env=pyyaml_blocked_env(self.tmp))

        for doc in (with_pyyaml, without):
            doc.pop("generated")
        self.assertEqual(with_pyyaml, without)
        self.assertEqual(with_pyyaml["linear"],
                         {"team": "Platform", "project": "Security Hardening",
                          "label_prefix": "security-audit"})
        self.assertIn("web-app", self.payload_for(with_pyyaml, "F-001")["labels"],
                      "the inline list form has to survive both parsers -- the built-in "
                      "one is line-based and sees a string")

    def test_the_builtin_read_scope_reader_agrees_with_pyyaml(self):
        """scope.exclude_paths is read out of the same file by plan_run.py with the same
        two parsers. The example config documents the inline list form precisely because
        the line-based reader sees only the first line of a multi-line value -- so a
        block list would silently produce a different read scope on a machine without
        PyYAML."""
        if not PYYAML_AVAILABLE:
            self.skipTest("PyYAML is not installed; there is nothing to compare against")
        planner = load_script("plan_run.py")
        example = SKILL_DIR / "assets" / "config.example.yml"

        native, native_problem = planner.parse_exclude_paths(example)
        with pyyaml_blocked():
            fallback, fallback_problem = planner.parse_exclude_paths(example)

        self.assertEqual(native, fallback)
        self.assertEqual(native_problem, fallback_problem)
        self.assertIn("security-audit/", native)
        self.assertIn("node_modules/", native)

    def test_yaml_booleans_are_read_the_way_pyyaml_reads_them(self):
        """PyYAML implements YAML 1.1, where `yes` and `no` are booleans. A built-in
        parser that treated `enabled: yes` as the string "yes" would file issues on a
        machine where PyYAML is missing and not on one where it is present."""
        module = load_script(SCRIPT)
        for text, expected in (("true", True), ("yes", True), ("on", True),
                               ("false", False), ("no", False), ("off", False)):
            with self.subTest(value=text):
                self.assertIs(module.scalar(text), expected)


class BadArguments(PayloadTestCase):

    def test_missing_findings_json_exits_two(self):
        """Exit 2 is 'wrong directory'. Exit 0 with no payloads is a legitimate outcome
        -- nothing in scope -- so the two must not share a code."""
        (self.run_dir / "findings.json").unlink()
        result = run_script(SCRIPT, self.run_dir)
        self.assertEqual(result.returncode, 2)
        self.assertIn("missing", result.stdout)


if __name__ == "__main__":
    unittest.main()
