"""Whole-toolchain checks: every script compiles, parses and runs on a bare machine.

The skill ships as a directory somebody copies into ~/.claude/skills/. There is no
install step, no dependency manifest and no build, so the only things standing between
a syntax error and a failed review at 3am are these four assertions.
"""
from __future__ import annotations

import py_compile
import re
import shutil
import subprocess
import sys
import unittest

from support import (PY_SCRIPTS, SH_SCRIPTS, SKILL_DIR, SkillTestCase,
                     pyyaml_blocked_env, run_script, script_path, write_json)

GUARD_TEXT = ("INTERNAL ERROR", "This is a defect in the security-audit skill, not a "
              "finding about the repository. Stop the run and report this message verbatim.")

# Empty: every script carries the guard. Kept as a named set so an exemption, if one is
# ever needed, has to be written down here with its reason.
GUARD_PENDING_ELSEWHERE: set = set()


class Toolchain(SkillTestCase):

    def test_every_python_script_compiles(self):
        """Run by the CI matrix on the oldest interpreter the skill claims to support,
        which is what turns 'requires Python 3.9+' from a sentence in the README into a
        checked fact. A 3.10-only construct in one script fails the whole review on a
        machine that was fine yesterday."""
        self.assertTrue(PY_SCRIPTS, f"no scripts found under {SKILL_DIR / 'scripts'}")
        for script in PY_SCRIPTS:
            with self.subTest(script=script.name):
                py_compile.compile(str(script), cfile=str(self.tmp / f"{script.stem}.pyc"),
                                   doraise=True)

    def test_every_shell_script_parses(self):
        """detect_tools.sh and setup_toolchain.sh run before anything else in a review.
        A syntax error in either surfaces as a missing tools-detected.json, which the
        planner reads as 'no scanners installed' -- a silent downgrade to enumerate mode
        rather than a failure."""
        if not shutil.which("bash"):
            self.skipTest("bash is not available on this machine")
        self.assertTrue(SH_SCRIPTS, "the shell scripts have gone missing")
        for script in SH_SCRIPTS:
            with self.subTest(script=script.name):
                result = subprocess.run(["bash", "-n", str(script)],
                                        capture_output=True, text=True)
                self.assertEqual(result.returncode, 0, result.stderr)

    def test_every_script_starts_with_no_third_party_package_installed(self):
        """The skill has no install step, and every YAML file it reads has a built-in
        fallback parser for exactly that reason. A module-scope `import yaml` -- or any
        other third-party import -- would make the whole toolchain unrunnable on a
        machine where it is missing, which is most of them."""
        env = pyyaml_blocked_env(self.tmp)
        for script in PY_SCRIPTS:
            with self.subTest(script=script.name):
                result = run_script(script.name, "--help", env=env)
                self.assertEqual(result.returncode, 0,
                                 f"{script.name} --help failed:\n{result.stderr}")
                self.assertIn("usage", result.stdout.lower())

    def test_the_skill_states_its_version(self):
        """run-metadata.json stamps this value, and the delta withholds its fixed count
        when the two runs' versions differ OR either is unknown. A missing VERSION.txt
        makes every comparison unverifiable -- and the file is .txt because the Windows
        Attachment Manager blocks extraction of extensionless files from downloaded
        archives."""
        version_file = SKILL_DIR / "VERSION.txt"
        self.assertTrue(version_file.is_file(),
                        "VERSION.txt is missing; every delta would report 'unknown'")
        version = version_file.read_text(encoding="utf-8").strip()
        self.assertRegex(version, r"^\d+\.\d+\.\d+$")

    def test_no_shipped_workflow_pastes_caller_input_into_a_shell_script(self):
        """The SARIF upload template once wrote `${{ inputs.run_date }}` straight into a
        `run:` script. GitHub substitutes an expression before bash parses the script,
        so a crafted input ran as code -- in a template this skill tells people to copy
        into their own repositories. Caller-controlled values (inputs, event payloads,
        head refs) must reach a script through `env:` and be quoted there."""
        risky = re.compile(r"\$\{\{\s*(inputs\.|github\.event\.|github\.head_ref)")
        workflows = sorted((SKILL_DIR / "assets").glob("*.yml"))
        self.assertTrue(any("on:" in w.read_text(encoding="utf-8") for w in workflows),
                        "no workflow template found under assets/; the check would pass "
                        "vacuously")
        for wf in workflows:
            in_run = False
            run_indent = 0
            for n, line in enumerate(wf.read_text(encoding="utf-8").splitlines(), 1):
                indent = len(line) - len(line.lstrip())
                stripped = line.strip()
                if in_run and stripped and indent <= run_indent:
                    in_run = False
                if re.match(r"-?\s*run:", stripped):
                    in_run, run_indent = True, indent
                    body = stripped.split("run:", 1)[1]
                else:
                    body = line if in_run else ""
                with self.subTest(workflow=wf.name, line=n):
                    self.assertIsNone(risky.search(body),
                                      f"{wf.name}:{n} pastes caller input into a shell "
                                      f"script: {stripped}")

    def test_the_suite_is_pointed_at_a_real_skill_directory(self):
        """A guard on the harness itself. If SKILL_DIR resolved to something that merely
        looks plausible, every test above would pass against the wrong tree -- or worse,
        a suite that silently found no scripts would report success."""
        for name in ("SKILL.md", "VERSION.txt"):
            self.assertTrue((SKILL_DIR / name).is_file(), f"{name} is missing")
        self.assertGreaterEqual(len(PY_SCRIPTS), 7)
        self.assertIn("findings_to_outputs.py", [p.name for p in PY_SCRIPTS])



class ErrorGuard(SkillTestCase):
    """Every script turns an unexpected exception into exit 70 and one named message.

    SKILL.md's first hard stop says any exit it does not describe means STOP and report
    verbatim. A bare traceback is neither: on 2026-10-15 a session faced with a broken
    script carried on by hand. A fixed sentence saying whose defect it is, and what to
    do, leaves the orchestrator nothing to interpret.
    """

    def test_every_script_carries_the_internal_error_guard(self):
        """A new script added without the guard would put a raw traceback back in front
        of the orchestrator, which is the failure the guard exists to close."""
        for script in PY_SCRIPTS:
            if script.name in GUARD_PENDING_ELSEWHERE:
                continue
            with self.subTest(script=script.name):
                text = script.read_text(encoding="utf-8")
                # Join implicitly concatenated string literals split across lines.
                joined = re.sub(r'"\s*\n\s*(f?)"', "", text)
                for needle in GUARD_TEXT:
                    self.assertIn(needle, joined)
                self.assertIn("return 70", text)
                self.assertIn("return 130", text)
                self.assertIn("except KeyboardInterrupt", text)
                # Exit codes the orchestrator may see must be documented where it
                # looks for them.
                doc = text.split('"""')[1]
                self.assertRegex(doc, r"\n\s+70\s")
                self.assertRegex(doc, r"\n\s+130\s")

    def test_an_internal_error_exits_70_with_the_verbatim_message(self):
        """The behaviour, not the text: a script whose main() raises must exit 70 and
        say so on stderr with the exception named, and keep the traceback for whoever
        fixes it. Exit 1 would read as 'validation failed' and be retried."""
        driver = self.tmp / "driver.py"
        driver.write_text(
            "import importlib.util, sys\n"
            "spec = importlib.util.spec_from_file_location('target', sys.argv[1])\n"
            "mod = importlib.util.module_from_spec(spec)\n"
            "spec.loader.exec_module(mod)\n"
            "def boom():\n"
            "    raise ValueError('forced for the test')\n"
            "mod.main = boom\n"
            "sys.exit(mod._guarded_main())\n", encoding="utf-8")
        result = subprocess.run(
            [sys.executable, str(driver), str(script_path("compare_runs.py"))],
            capture_output=True, text=True, timeout=60)
        self.assertEqual(result.returncode, 70, result.stderr)
        self.assertIn("compare_runs.py: INTERNAL ERROR (ValueError: forced for the test). "
                      "This is a defect in the security-audit skill, not a finding about "
                      "the repository. Stop the run and report this message verbatim.",
                      result.stderr)
        self.assertIn("Traceback", result.stderr)


class ClearErrors(SkillTestCase):
    """Foreseeable bad inputs get a named exit code and a sentence, not exit 70.

    Exit 70 says 'the skill is broken'. A truncated findings.json is not that, and
    reporting it as a defect sends the operator to the wrong place.
    """

    def run_dir(self):
        run_dir = self.tmp / "repo" / "security-audit" / "2026-08-20"
        run_dir.mkdir(parents=True)
        return run_dir

    def test_findings_to_outputs_refuses_invalid_json_as_a_schema_error(self):
        """Invalid JSON is something the author fixes in findings.json, the same as
        any other schema error -- exit 1, with the instruction not to hand-write the
        derived files."""
        run_dir = self.run_dir()
        (run_dir / "findings.json").write_text('{"findings": [', encoding="utf-8")
        result = run_script("findings_to_outputs.py", run_dir, "--no-repo-check")
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn("not valid JSON", result.stderr)
        self.assertNotIn("Traceback", result.stderr)

    def test_compare_runs_never_reads_an_unreadable_findings_file_as_empty(self):
        """Read leniently, a truncated findings.json was {} -- no findings -- so every
        previous finding was classified Fixed, and the file was then rewritten in place
        with the annotations, destroying what could not be read. The fixed count is
        the number a reader acts on without checking."""
        run_dir = self.run_dir()
        prev = run_dir.parent / "2026-08-19"
        write_json(prev / "findings.json", {"findings": [{"fingerprint": "a|b|c|d"}]})
        (run_dir / "findings.json").write_text('{"findings": [', encoding="utf-8")
        result = run_script("compare_runs.py", run_dir)
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn("could not be read as JSON", result.stderr)
        self.assertEqual((run_dir / "findings.json").read_text(encoding="utf-8"),
                         '{"findings": [')
        self.assertFalse((run_dir / "delta.json").exists())

    def test_compare_runs_refuses_an_unreadable_previous_run(self):
        """Compared against nothing, every finding is New and the previous run's
        history silently leaves the delta -- the inverse of the false-fixed failure."""
        run_dir = self.run_dir()
        prev = run_dir.parent / "2026-08-19"
        prev.mkdir()
        (prev / "findings.json").write_text("not json", encoding="utf-8")
        write_json(run_dir / "findings.json", {"findings": []})
        result = run_script("compare_runs.py", run_dir)
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn("previous run", result.stderr)
        self.assertFalse((run_dir / "delta.json").exists())

    def test_compare_runs_reports_a_malformed_waivers_file_and_applies_none(self):
        """A waivers file that does not parse must not crash the delta, and must not
        suppress anything: every finding stays at full priority and the problem is
        named."""
        run_dir = self.run_dir()
        write_json(run_dir / "findings.json", {"findings": []})
        (run_dir.parent / "waivers.yml").write_bytes(b"\xff\xfe not text")
        result = run_script("compare_runs.py", run_dir)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("NO waivers were applied",
                      (run_dir / "delta.md").read_text(encoding="utf-8"))

    def test_linear_payloads_does_not_report_zero_findings_from_a_broken_file(self):
        """'0 finding(s) would have been filed' from a file it could not read is a
        phase that says it found nothing -- the exact silence Step 10 forbids."""
        run_dir = self.run_dir()
        (run_dir / "findings.json").write_text("[1, 2", encoding="utf-8")
        result = run_script("linear_payloads.py", run_dir)
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("could not be read as JSON", result.stderr)
        self.assertNotIn("would have been filed", result.stdout)

    def test_init_review_names_an_unwritable_location(self):
        """A read-only checkout, or a stray file where security-audit/ should be, is a
        plausible place to start an audit. The message must name the problem and say
        whether anything was left behind, not end in a traceback."""
        root = self.tmp / "repo"
        root.mkdir()
        (root / "security-audit").write_text("not a directory\n", encoding="utf-8")
        result = run_script("init_review.py", "--mode", "full", "--root", root)
        self.assertEqual(result.returncode, 6, result.stderr)
        self.assertIn("could not create or write the run directory", result.stderr)
        self.assertIn("Nothing was created", result.stderr)
        self.assertNotIn("Traceback", result.stderr)

if __name__ == "__main__":
    unittest.main()
