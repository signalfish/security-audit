"""check_versions.py -- is the pinned standards baseline still the current one?

A review mapped to a superseded edition cites category labels and requirement IDs
that no longer exist, and the reader has no way to tell. The failure this script is
built to avoid is subtler than being out of date: it is a failed probe reported as
confirmation. A refused connection and a 404 mean different things, and conflating
them turns the check into false assurance, which is worse than no check.

No test here reaches the network. The offline tests say so on the command line; the
"no network" test proves the failure path by pointing the probes at a closed port.
"""
from __future__ import annotations

import json
import unittest
from datetime import date, timedelta

from support import SKILL_DIR, SkillTestCase, read_json, run_script

SCRIPT = "check_versions.py"

STANDARDS_TEMPLATE = """# Standards baseline

**Last verified: {verified}.** Synthetic fixture: the date is computed by the test so
that staleness is asserted against a threshold rather than against the calendar.

| Standard | Version | Notes |
|---|---|---|
| OWASP Top 10 | **2025** | |
| OWASP ASVS | **5.0.0** | |
| OWASP LLM Top 10 | **2026** | |
| OWASP Agentic Top 10 | **2026** | |
| OWASP MASVS | **2.1.0** | |
| CVSS | **v4.0** | |
| EPSS | **v4** | |

## ASVS chapters

| Chapter | Name |
|---|---|
| V1 | Encoding and Sanitization |
"""

#: A proxy pointing at a closed port on the loopback interface. Nothing leaves the
#: machine, and the connection is refused immediately rather than hanging.
NO_NETWORK = {"http_proxy": "http://127.0.0.1:9", "https_proxy": "http://127.0.0.1:9",
              "HTTP_PROXY": "http://127.0.0.1:9", "HTTPS_PROXY": "http://127.0.0.1:9",
              "no_proxy": "", "NO_PROXY": ""}


class VersionCheckTestCase(SkillTestCase):

    def standards_file(self, days_ago):
        """A baseline whose 'Last verified' date is `days_ago` days in the past."""
        path = self.tmp / "standards.md"
        verified = (date.today() - timedelta(days=days_ago)).isoformat()
        path.write_text(STANDARDS_TEMPLATE.format(verified=verified), encoding="utf-8")
        return path

    def check(self, *args, env=None, expect=0):
        out = self.tmp / "version-check.json"
        result = run_script(SCRIPT, "--json", out, *args, env=env)
        self.assertEqual(result.returncode, expect,
                         f"STDOUT:\n{result.stdout}\nSTDERR:\n{result.stderr}")
        self.last_result = result
        return read_json(out)


class Offline(VersionCheckTestCase):

    def test_offline_reports_the_baseline_and_probes_nothing(self):
        """Running this at the START of a review means the operator learns the baseline
        is stale before trusting the output rather than after acting on it -- and it has
        to be runnable on a machine with no network at all. Offline is a report of what
        the skill is pinned to, never a statement about what is currently published."""
        payload = self.check("--offline", "--standards", self.standards_file(1))

        self.assertEqual(payload["mode"], "offline")
        self.assertTrue(all(not row["probed"] for row in payload["probes"]),
                        "no probe may be attempted in offline mode")
        self.assertNotIn("current", [row["status"] for row in payload["probes"]])
        self.assertIn("no upstream probes were attempted", payload["verdict"])
        self.assertIn("not a statement about what is currently published",
                      payload["verdict"])
        self.assertIn("offline, no probes attempted", self.last_result.stdout)

    def test_the_shipped_standards_file_parses(self):
        """The baseline is parsed out of references/standards.md rather than hardcoded,
        so that file stays the single place a maintainer edits. When the parse fails the
        script falls back to versions hardcoded inside itself -- and the two can silently
        disagree, which is the state this asserts the skill is not in."""
        payload = self.check("--offline")

        self.assertTrue(payload["baseline_parsed"],
                        "references/standards.md no longer yields a version table, so "
                        "the fallback versions inside check_versions.py are in play")
        self.assertEqual(payload["baseline_source"], "references/standards.md")
        self.assertEqual(payload["pinned"]["owasp_top_10"], "2025")
        self.assertEqual(payload["pinned"]["owasp_asvs"], "5.0.0")
        self.assertEqual(payload["warnings"], [])
        self.assertEqual(payload["standards_file"],
                         str(SKILL_DIR / "references" / "standards.md"))

    def test_a_broken_baseline_falls_back_and_says_so(self):
        """The fallback keeps the check running, and the output has to carry the warning
        with it: a pinned column that came from the script rather than from the file it
        claims to report is exactly the kind of quiet disagreement this tool exists to
        surface."""
        broken = self.tmp / "no-table.md"
        broken.write_text("# Standards baseline\n\nNo table here.\n", encoding="utf-8")

        payload = self.check("--offline", "--standards", broken)
        self.assertFalse(payload["baseline_parsed"])
        self.assertEqual(payload["baseline_source"], "check_versions.py fallback")
        self.assertTrue(any("using the fallback versions" in w
                            for w in payload["warnings"]))
        self.assertIn("PARSE FAILED", self.last_result.stdout)

    def test_the_asvs_chapter_table_does_not_pollute_the_baseline(self):
        """Only the first table whose header names a Standard and a Version column is
        read. The ASVS chapter table further down standards.md is also pipe-delimited,
        and reading it would silently fill the baseline with chapter numbers."""
        payload = self.check("--offline", "--standards", self.standards_file(1))
        self.assertEqual(sorted(payload["pinned"]),
                         ["cvss", "epss", "owasp_agentic_top_10", "owasp_asvs",
                          "owasp_llm_top_10", "owasp_masvs", "owasp_top_10"])


class NoNetwork(VersionCheckTestCase):

    def test_a_failed_probe_is_never_reported_as_current(self):
        """The whole point. A refused connection says nothing about the resource, so
        every probe distinguishes current / newer_available / could_not_check, and a
        transport failure resolves to the third. Reporting it as 'current' would tell a
        reviewer the mapping is sound when nothing checked it."""
        empty_bin = self.tmp / "empty-bin"
        empty_bin.mkdir()
        env = dict(NO_NETWORK, PATH=str(empty_bin))

        payload = self.check("--standards", self.standards_file(1), env=env)

        self.assertEqual(payload["mode"], "online")
        self.assertEqual(payload["overall_status"], "unverified")
        self.assertNotIn("current", [row["status"] for row in payload["probes"]])
        probed = [row for row in payload["probes"] if row["probed"]]
        self.assertTrue(probed, "the probes must actually have been attempted")
        self.assertTrue(all(row["status"] == "could_not_check" for row in probed))
        self.assertIn("NOT a finding that the pinned editions are current",
                      payload["verdict"])

    def test_a_failed_check_still_exits_zero(self):
        """This never blocks a review. A version check that could fail a run would be
        removed from the workflow the first time a corporate proxy ate it, and the
        signal would be lost entirely."""
        empty_bin = self.tmp / "empty-bin"
        empty_bin.mkdir()
        self.check("--standards", self.standards_file(1),
                   env=dict(NO_NETWORK, PATH=str(empty_bin)), expect=0)

    def test_the_transport_reason_is_reported_once_not_once_per_request(self):
        """Transport failures repeat verbatim across requests to the same host. An
        operator reading this needs the reason -- a proxy block reads differently from a
        404 -- not five copies of it."""
        empty_bin = self.tmp / "empty-bin"
        empty_bin.mkdir()
        payload = self.check("--standards", self.standards_file(1),
                             env=dict(NO_NETWORK, PATH=str(empty_bin)))

        top10 = next(row for row in payload["probes"]
                     if row["standard"] == "owasp_top_10")
        self.assertIn("did not answer", top10["detail"])
        self.assertLessEqual(top10["detail"].count("urllib"), 1)


class Staleness(VersionCheckTestCase):

    def test_strict_exits_one_on_a_stale_baseline(self):
        """Baseline age is an independent signal. A probe that could not run against a
        baseline nobody has confirmed in six months is the genuinely risky state, and
        neither signal alone reveals it."""
        payload = self.check("--offline", "--strict",
                             "--standards", self.standards_file(365), expect=1)

        self.assertTrue(payload["baseline_stale"])
        self.assertEqual(payload["stale_threshold_days"], 180)
        self.assertIn("past the 180-day threshold", payload["action_required"])

    def test_strict_exits_zero_when_the_baseline_is_fresh(self):
        """--strict has to be usable in a pipeline, which means it must not fail on a
        baseline that is fine. A check that always failed would be disabled."""
        payload = self.check("--offline", "--strict",
                             "--standards", self.standards_file(10), expect=0)
        self.assertFalse(payload["baseline_stale"])
        self.assertEqual(payload["days_since_verified"], 10)

    def test_a_baseline_with_no_date_is_treated_as_unverified(self):
        """An unknown age is a different statement from a recent one, and must not be
        papered over with a blank. 'Not stated' resolves to stale, because the honest
        reading of a missing date is that nobody has confirmed it."""
        undated = self.tmp / "undated.md"
        undated.write_text(
            STANDARDS_TEMPLATE.format(verified="2026-01-01").replace(
                "**Last verified: 2026-01-01.**", "No date here."), encoding="utf-8")

        payload = self.check("--offline", "--strict", "--standards", undated, expect=1)
        self.assertIsNone(payload["days_since_verified"])
        self.assertTrue(payload["baseline_stale"])
        self.assertTrue(any("baseline age cannot be established" in w
                            for w in payload["warnings"]))

    def test_a_future_verification_date_is_treated_as_unverified(self):
        """An impossible age is not a number to be reported. A clock skew or a typo that
        read as 'verified recently' would suppress the staleness signal indefinitely."""
        payload = self.check("--offline", "--strict",
                             "--standards", self.standards_file(-30), expect=1)
        self.assertTrue(payload["baseline_stale"])
        self.assertTrue(any("is in the future" in w for w in payload["warnings"]))


class ManualOnlyStandards(VersionCheckTestCase):

    def test_standards_with_no_machine_readable_signal_are_not_probed(self):
        """Reported as not_probed rather than folded into could_not_check, so a genuine
        probe failure stays visible instead of being drowned out by two rows that were
        never going to be checked."""
        payload = self.check("--offline", "--standards", self.standards_file(1))
        by_standard = {row["standard"]: row for row in payload["probes"]}

        for key in ("owasp_agentic_top_10", "epss"):
            with self.subTest(standard=key):
                self.assertEqual(by_standard[key]["status"], "not_probed")
                self.assertFalse(by_standard[key]["probed"])
                self.assertIn("confirm manually", by_standard[key]["detail"])


class JsonOutput(VersionCheckTestCase):

    def test_an_unwritable_json_path_does_not_fail_the_check(self):
        """Non-fatal by design: a version check must never be the reason a review stops.
        The failure is surfaced on stderr instead."""
        blocker = self.tmp / "not-a-directory"
        blocker.write_text("a regular file where a directory would have to be\n",
                           encoding="utf-8")

        result = run_script(SCRIPT, "--offline", "--json", blocker / "version-check.json",
                            "--standards", self.standards_file(1))
        self.assertEqual(result.returncode, 0)
        self.assertIn("VERDICT", result.stdout)
        self.assertIn("could not write", result.stderr)


if __name__ == "__main__":
    unittest.main()
