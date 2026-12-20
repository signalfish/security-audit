"""detect_tools.sh runs the scanners and records what each one actually did. Every test
here names a way a scanner's result was, or would have been, recorded as something it
was not -- most often a clean scan that never happened.

Each test builds its own PATH: stub scanners first, then a copy of the machine's own
utilities with the real scanners (and, where the test says so, `timeout` and `perl`)
left out. The result never depends on what the machine running the suite has installed.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import time
import unittest

from support import SCRIPTS_DIR
from test_preflight import PreflightCase

DETECT = SCRIPTS_DIR / "detect_tools.sh"

# Never taken from the host: a real scanner on the machine would make the result
# depend on that machine, and some of them reach the network.
SCANNERS = ("semgrep", "gitleaks", "trufflehog", "osv-scanner", "trivy", "checkov",
            "npm", "pip-audit", "govulncheck", "cargo-audit", "bundle-audit")


@unittest.skipUnless(shutil.which("bash") and shutil.which("git"), "bash and git needed")
class DetectCase(PreflightCase):

    def system_bin(self, without=()):
        """The host's utilities as symlinks in one directory, minus `without`."""
        excluded = set(SCANNERS) | set(without)
        sysbin = self.tmp / ("sys-" + "-".join(sorted(without)) if without else "sys")
        if sysbin.exists():
            return sysbin
        sysbin.mkdir()
        for d in os.environ.get("PATH", "").split(os.pathsep):
            if not d or not os.path.isdir(d):
                continue
            for name in os.listdir(d):
                src = os.path.join(d, name)
                dest = sysbin / name
                if name in excluded or dest.exists() or not os.access(src, os.X_OK) \
                        or os.path.isdir(src):
                    continue
                os.symlink(src, dest)
        return sysbin

    def script(self, name, body):
        path = self.bin / name
        path.write_text("#!/bin/sh\n" + body, encoding="utf-8")
        path.chmod(0o755)
        return path

    def detect(self, without=(), env=None, run_dir=None, repo=None, cwd=None,
               args=None):
        environ = {k: v for k, v in os.environ.items()
                   if k not in ("MSYSTEM", "CLAUDE_CODE_REMOTE",
                                "SECURITY_AUDIT_SCAN_TIMEOUT")}
        environ["PATH"] = f"{self.bin}{os.pathsep}{self.system_bin(without)}"
        environ.update(env or {})
        if args is None:
            args = [str(run_dir or self.tmp / "run"), str(repo or self.repo)]
        result = subprocess.run(["bash", str(DETECT), *args], capture_output=True,
                                text=True, env=environ, timeout=300,
                                cwd=str(cwd) if cwd else None)
        return result

    def detected(self, run_dir=None):
        doc = json.loads(((run_dir or self.tmp / "run") / "tools-detected.json")
                         .read_text(encoding="utf-8"))
        return doc, {d["tool"]: d["status"] for d in doc["detected"]}

    def write(self, relpath, text=""):
        path = self.repo / relpath
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")


class Portability(DetectCase):

    def test_without_timeout_the_scanners_still_run(self):
        """macOS has no `timeout`. Every scanner was invoked through it, so on a Mac each
        one exited 127 with no output and the probe reported every installed tool as
        failed. perl's alarm() stands in for it."""
        self.stub_all_scanners()
        result = self.detect(without=("timeout", "gtimeout"))
        self.assertEqual(result.returncode, 0, result.stderr)
        _, status = self.detected()
        self.assertEqual(set(status.values()), {"ok"}, status)

    def test_the_perl_fallback_enforces_the_limit(self):
        """A fallback that ran the scanner but never stopped it would trade a failed run
        for a hung one. Expiry is exit 124, which reads as failed-timeout."""
        self.stub_all_scanners(skip=("semgrep",))
        self.script("semgrep", "sleep 30\n")
        started = time.monotonic()
        result = self.detect(without=("timeout", "gtimeout"),
                             env={"SECURITY_AUDIT_SCAN_TIMEOUT": "1"})
        self.assertLess(time.monotonic() - started, 25)
        self.assertEqual(result.returncode, 4, result.stderr)
        _, status = self.detected()
        self.assertEqual(status["semgrep"], "failed-timeout")
        self.assertIn("timed out after 1s", result.stderr)

    def test_gtimeout_is_used_where_timeout_is_absent(self):
        """Homebrew's coreutils installs the command as gtimeout. Preferring it over the
        perl fallback keeps a Mac with coreutils on the same code path as Linux."""
        real = shutil.which("timeout")
        if not real:
            self.skipTest("no timeout on this machine to wrap")
        marker = self.tmp / "gtimeout-used"
        self.script("gtimeout", f"touch '{marker}'\nexec '{real}' \"$@\"\n")
        self.stub_all_scanners()
        result = self.detect(without=("timeout",))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue(marker.exists())

    def test_with_no_way_to_limit_time_the_run_says_so(self):
        """With neither timeout, gtimeout nor perl, the scanners run unbounded. That is
        better than not running them, but the operator is told rather than left to find
        out from a hung run."""
        self.stub_all_scanners()
        result = self.detect(without=("timeout", "gtimeout", "perl"))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("without a time limit", result.stderr)
        _, status = self.detected()
        self.assertEqual(set(status.values()), {"ok"}, status)

    def test_no_bash_4_constructs(self):
        """/bin/bash on macOS is 3.2. Associative arrays, mapfile and case-folding
        expansions are syntax errors or no-ops there, and bash -n on a newer bash will
        not notice."""
        text = DETECT.read_text(encoding="utf-8")
        code = "\n".join(line for line in text.splitlines()
                         if not line.lstrip().startswith("#"))
        for pattern in (r"declare\s+-A", r"\bmapfile\b", r"\breadarray\b",
                        r"\$\{[^}]*(,,|\^\^)\}", r"\bcoproc\b"):
            with self.subTest(pattern=pattern):
                self.assertIsNone(re.search(pattern, code))


class Applicability(DetectCase):

    def setUp(self):
        super().setUp()
        self.stub_all_scanners()

    def test_pip_audit_audits_the_project_not_its_own_environment(self):
        """`pip-audit --format json` with no -r audits the environment pip-audit is
        installed in -- its own venv -- and said nothing about the project. --no-deps and
        --disable-pip keep pip from installing or building anything mid-audit."""
        self.write("requirements.txt", "flask==3.0.0\n")
        argv = self.tmp / "pip-audit-argv"
        self.script("pip-audit", f"echo \"$@\" > '{argv}'\necho '{{\"dependencies\": []}}'\n")
        result = self.detect()
        self.assertEqual(result.returncode, 0, result.stderr)
        args = argv.read_text(encoding="utf-8").split()
        for flag in ("-r", "requirements.txt", "--no-deps", "--disable-pip"):
            self.assertIn(flag, args)
        self.assertEqual(self.detected()[1]["pip-audit"], "ok")

    def test_unpinned_requirements_are_a_distinct_failure(self):
        """With --no-deps, pip-audit refuses unpinned requirements. That is not a crash
        and not a clean scan; the operator needs to know osv-scanner covers the file
        and that waiving pip-audit is the decision to make."""
        self.write("requirements.txt", "flask>=2\n")
        self.script("pip-audit",
                    "echo 'ERROR:pip_audit._cli:requirement flask is not pinned to an "
                    "exact version: flask>=2' >&2\nexit 1\n")
        result = self.detect()
        self.assertEqual(result.returncode, 4, result.stderr)
        self.assertEqual(self.detected()[1]["pip-audit"], "failed-unpinned")
        failed = [l for l in result.stderr.splitlines() if l.startswith("FAILED")]
        self.assertTrue(any("not pinned" in l and "osv-scanner" in l and "waive" in l
                            for l in failed), result.stderr)

    def _pip_audit_argv(self):
        argv = self.tmp / "pip-audit-argv"
        self.script("pip-audit", f"echo \"$@\" > '{argv}'\necho '{{\"dependencies\": []}}'\n")
        result = self.detect()
        self.assertEqual(result.returncode, 0, result.stderr)
        return argv.read_text(encoding="utf-8").split(), result

    def test_a_lock_compiled_from_requirements_txt_is_what_pip_audit_reads(self):
        """On 2026-12-09 a run stopped failed-unpinned on a requirements.txt of ranges
        while requirements.lock -- the exact, hashed list compiled from it by uv and the
        file the image installs -- sat beside it. That lock is the pinned truth."""
        self.write("requirements.txt", "flask>=2\n")
        self.write("requirements.lock",
                   "# This file was autogenerated by uv via the following command:\n"
                   "#    uv pip compile requirements.txt -o requirements.lock "
                   "--generate-hashes\nflask==3.0.0 \\\n    --hash=sha256:00\n")
        args, result = self._pip_audit_argv()
        self.assertEqual(args[args.index("-r") + 1], "requirements.lock")
        doc, status = self.detected()
        self.assertEqual(status["pip-audit"], "ok")
        self.assertEqual(doc["pip_audit_input"], "requirements.lock")
        self.assertIn("read requirements.lock", result.stderr)

    def test_a_lock_compiled_from_another_manifest_is_not_used(self):
        """A lock compiled from requirements-render.txt, which only uses requirements.txt
        as a constraint, describes a different install. Reading it would audit the wrong
        package set and call requirements.txt checked."""
        self.write("requirements.txt", "flask>=2\n")
        self.write("requirements-render.lock",
                   "# This file was autogenerated by uv via the following command:\n"
                   "#    uv pip compile requirements-render.txt -c requirements.txt "
                   "-o requirements-render.lock\nplaywright==1.0.0\n")
        args, _ = self._pip_audit_argv()
        self.assertEqual(args[args.index("-r") + 1], "requirements.txt")
        self.assertEqual(self.detected()[0]["pip_audit_input"], "requirements.txt")

    def test_a_lock_without_a_compile_header_is_not_trusted(self):
        """The file name says nothing about what a lock was compiled from; only the
        header does. A hand-written requirements.lock is left alone."""
        self.write("requirements.txt", "flask>=2\n")
        self.write("requirements.lock", "flask==2.0.0\n")
        args, _ = self._pip_audit_argv()
        self.assertEqual(args[args.index("-r") + 1], "requirements.txt")

    def _lock(self, name, command):
        self.write(name, "# This file was autogenerated by uv via the following command:\n"
                         f"#    {command}\nflask==3.0.0\n")

    def test_uv_plural_constraints_flag_is_not_an_input(self):
        """uv spells the constraint flag --constraints. Reading only pip-compile's -c and
        --constraint let a render lock that merely constrains on requirements.txt pass
        as compiled from it."""
        self.write("requirements.txt", "flask>=2\n")
        self._lock("requirements-render.lock", "uv pip compile requirements-render.txt "
                   "--constraints requirements.txt -o requirements-render.lock")
        args, _ = self._pip_audit_argv()
        self.assertEqual(args[args.index("-r") + 1], "requirements.txt")

    def test_a_lock_with_other_inputs_besides_requirements_txt_is_not_used(self):
        """A dev lock compiled from requirements.txt plus requirements-dev.txt sorts before
        requirements.lock and would be picked first; its pins are not the production
        install's."""
        self.write("requirements.txt", "flask>=2\n")
        self._lock("requirements-dev.lock", "uv pip compile requirements.txt "
                   "requirements-dev.txt -o requirements-dev.lock")
        self._lock("requirements.lock",
                   "uv pip compile ./requirements.txt -o requirements.lock")
        args, _ = self._pip_audit_argv()
        self.assertEqual(args[args.index("-r") + 1], "requirements.lock")

    def test_a_pinned_requirements_txt_is_read_even_beside_a_lock(self):
        """A pinned requirements.txt is the truth; a lock beside it may be stale, and
        replacing it would audit versions the project no longer uses."""
        self.write("requirements.txt", "flask==3.0.3\n")
        self._lock("requirements.lock", "uv pip compile requirements.txt -o requirements.lock")
        args, _ = self._pip_audit_argv()
        self.assertEqual(args[args.index("-r") + 1], "requirements.txt")

    def test_two_candidate_locks_without_requirements_lock_choose_neither(self):
        """Two files each compiled from requirements.txt alone, neither called
        requirements.lock: choosing by glob order is a guess, so none is chosen and a
        note says why."""
        self.write("requirements.txt", "flask>=2\n")
        self._lock("a.lock", "uv pip compile requirements.txt -o a.lock")
        self._lock("b.lock", "uv pip compile requirements.txt -o b.lock")
        args, result = self._pip_audit_argv()
        self.assertEqual(args[args.index("-r") + 1], "requirements.txt")
        self.assertIn("several files are compiled from requirements.txt", result.stderr)

    def test_pyproject_alone_does_not_require_pip_audit(self):
        """pyproject.toml is not a pinned list pip-audit can read without installing, so
        requiring pip-audit for it stopped runs for a scan that could not be done.
        osv-scanner reads the Python lockfiles."""
        self.write("pyproject.toml", "[project]\nname = 'x'\n")
        result = self.detect()
        self.assertEqual(result.returncode, 0, result.stderr)
        doc, status = self.detected()
        self.assertNotIn("pip-audit", status)
        self.assertNotIn("pip-audit", doc["absent"])

    def test_npm_audit_without_a_lockfile_is_not_run(self):
        """npm audit with no package-lock.json writes an ENOLOCK error and exits 1,
        which was recorded as ok-nonzero-exit: a clean scan that never happened."""
        self.write("package.json", '{"name": "x"}\n')
        self.write("yarn.lock", "")
        result = self.detect()
        self.assertEqual(result.returncode, 0, result.stderr)
        doc, status = self.detected()
        self.assertNotIn("npm audit", status)
        self.assertNotIn("npm audit", doc["absent"])

    def test_an_npm_audit_error_report_is_failed_not_clean(self):
        """Should npm audit run and answer with an error object anyway (ENOLOCK, a
        registry error), non-empty output and a non-zero exit must not read as a scan
        that found something."""
        self.write("package-lock.json", "{}\n")
        self.script("npm", "cat <<'JSON'\n"
                           '{\n  "error": {\n    "code": "ENOLOCK",\n'
                           '    "summary": "This command requires an existing lockfile."\n'
                           "  }\n}\nJSON\nexit 1\n")
        result = self.detect()
        self.assertEqual(result.returncode, 4, result.stderr)
        self.assertEqual(self.detected()[1]["npm audit"], "failed")
        self.assertIn("ENOLOCK", result.stderr)

    def test_an_npm_audit_with_findings_is_still_a_result(self):
        """The error check must not swallow a real report: npm audit exits 1 when it
        finds vulnerabilities, and that report is the scan."""
        self.write("package-lock.json", "{}\n")
        self.script("npm", "cat <<'JSON'\n"
                           '{\n  "auditReportVersion": 2,\n  "vulnerabilities": {\n'
                           '    "x": {"name": "x", "via": [{"error": {"code": "E1"}}]}\n'
                           "  }\n}\nJSON\nexit 1\n")
        result = self.detect()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.detected()[1]["npm audit"], "ok-nonzero-exit")

    def test_cargo_audit_needs_cargo_lock(self):
        """cargo audit reads Cargo.lock. Required for a bare Cargo.toml, it could only
        fail; absent with a Cargo.lock, it is a real gap."""
        self.write("Cargo.toml", "[package]\nname = 'x'\n")
        result = self.detect()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotIn("cargo audit", self.detected()[0]["absent"])
        self.write("Cargo.lock", "")
        result = self.detect()
        self.assertEqual(result.returncode, 4, result.stderr)
        self.assertIn("cargo audit", self.detected()[0]["absent"])


class ExitCodes(DetectCase):

    def setUp(self):
        super().setUp()
        self.stub_all_scanners()

    def test_semgrep_exiting_non_zero_is_a_failed_scan(self):
        """semgrep exits 0 with findings unless --error is given, and it is not. A
        non-zero exit is a crash or a bad rule, and its partial JSON was recorded as
        ok-nonzero-exit -- findings, when there was no completed scan."""
        self.script("semgrep", "echo '{\"results\": [], \"errors\": [{}]}'\nexit 2\n")
        result = self.detect()
        self.assertEqual(result.returncode, 4, result.stderr)
        self.assertEqual(self.detected()[1]["semgrep"], "failed")
        self.assertIn("semgrep: exited 2", result.stderr)

    def test_osv_scanner_with_nothing_to_scan_is_not_a_failure(self):
        """osv-scanner exits 128 with empty output when there are no package sources.
        Recorded as failed, it stopped every run on a repository with no dependencies;
        recorded as ok, it would claim packages were checked. It has its own status."""
        self.script("osv-scanner", "echo 'No package sources found' >&2\nexit 128\n")
        result = self.detect()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.detected()[1]["osv-scanner"], "ok-nothing-to-scan")
        self.assertIn("Ran: 6  Failed: 0", result.stderr)
        self.assertTrue(any(l.startswith("NOTE") and "osv-scanner" in l
                            for l in result.stderr.splitlines()), result.stderr)

    def test_an_unreadable_repository_root_is_a_clear_usage_error(self):
        """`cd "$REPO_ROOT" || exit 1` printed nothing, and 1 was not a documented
        status, so the orchestrator could tell neither what happened nor whether to
        stop."""
        result = self.detect(repo=self.tmp / "no-such-repo")
        self.assertEqual(result.returncode, 2)
        self.assertIn("cannot enter the repository root", result.stderr)

    def test_no_arguments_is_a_usage_error(self):
        """Usage errors share exit 2 with the other cases in which nothing was scanned."""
        result = self.detect(args=[])
        self.assertEqual(result.returncode, 2)
        self.assertIn("usage:", result.stderr)

    def test_a_relative_run_directory_survives_the_change_of_directory(self):
        """The probe changes into the repository before it scans. A relative run
        directory then named a different place, and tools-detected.json was written
        into the repository being audited, or nowhere."""
        result = self.detect(args=["run", str(self.repo)], cwd=self.tmp)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue((self.tmp / "run" / "tools-detected.json").is_file())
        self.assertFalse((self.repo / "run").exists())


if __name__ == "__main__":
    unittest.main()
