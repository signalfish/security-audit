"""preflight.py decides whether an audit may start. Every test here names a way the
2026-10-15 run against BYO-CISO went wrong before any review work began.

The checks are run against throwaway git repositories with a PATH built for the test,
so the result never depends on which scanners the machine running the suite happens to
have installed.
"""
from __future__ import annotations

import contextlib
import io
import json
import os
import re
import shutil
import subprocess
import time
import unittest
from pathlib import Path

from support import (PYYAML_AVAILABLE, SCRIPTS_DIR, SkillTestCase, load_script,
                     pyyaml_blocked, run_script)

SCRIPT = "preflight.py"

GIT_ENV = {"GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.invalid",
           "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@example.invalid",
           "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1"}


@unittest.skipUnless(shutil.which("git"), "git is not available")
class PreflightCase(SkillTestCase):

    def setUp(self):
        super().setUp()
        self.bin = self.tmp / "bin"
        self.bin.mkdir()
        # Only git is real. Everything else a test wants on PATH it adds as a stub.
        os.symlink(shutil.which("git"), self.bin / "git")
        self.repo = self.tmp / "repo"
        self.repo.mkdir()
        self.git("init", "-q", "-b", "main")
        (self.repo / "app.py").write_text("print('hello')\n", encoding="utf-8")
        self.git("add", ".")
        self.git("commit", "-q", "-m", "initial")

    def git(self, *args, cwd=None):
        env = dict(os.environ, **GIT_ENV)
        subprocess.run(["git", *args], cwd=str(cwd or self.repo), env=env, check=True,
                       capture_output=True)

    def stub(self, name, exit_code=0):
        path = self.bin / name
        path.write_text(f"#!/bin/sh\necho '{name} 1.0.0'\nexit {exit_code}\n",
                        encoding="utf-8")
        path.chmod(0o755)

    def stub_all_scanners(self, skip=()):
        for _, exe, manifests, _ in load_script(SCRIPT).TOOLS:
            if manifests is None and exe not in skip:
                self.stub(exe)

    def preflight(self, *args, env=None, expect=None):
        environ = {"PATH": str(self.bin), "MSYSTEM": None, "CLAUDE_CODE_REMOTE": None}
        environ.update(GIT_ENV)
        environ.update(env or {})
        result = run_script(SCRIPT, "--root", self.repo, *args, env=environ)
        self.assertIn(result.returncode, (0, 3), result.stderr)
        doc = json.loads(result.stdout)
        if expect is not None:
            self.assertEqual(result.returncode, expect,
                             f"{result.stderr}\n{json.dumps(doc['stops'], indent=2)}")
        return result, doc

    def stop_codes(self, doc):
        return {s["code"] for s in doc["stops"]}


class Tools(PreflightCase):

    def test_no_scanners_at_all_stops_the_run(self):
        """The 2026-10-15 run found zero of seven scanners and carried on by hand.
        The operator's rule since: stop, do not audit without the tools."""
        _, doc = self.preflight("--no-network", expect=3)
        self.assertIn("no-tools", self.stop_codes(doc))

    def test_one_missing_scanner_stops_the_run(self):
        """A partial toolchain is a thinner audit that reads like a full one unless
        someone checks the coverage table. It stops until the operator says otherwise."""
        self.stub_all_scanners(skip=("trivy",))
        _, doc = self.preflight("--no-network", expect=3)
        self.assertEqual(self.stop_codes(doc), {"tools-missing"})
        self.assertIn("trivy", doc["stops"][0]["problem"])

    def test_the_operator_can_waive_a_named_scanner(self):
        """The waiver is per tool, and it is recorded as a warning so it reaches the
        coverage report rather than vanishing."""
        self.stub_all_scanners(skip=("trivy",))
        _, doc = self.preflight("--no-network", "--allow-missing", "trivy", expect=0)
        self.assertTrue(any("trivy" in w for w in doc["warnings"]))

    def test_an_installed_scanner_that_does_not_run_is_not_counted(self):
        """On PATH is not the same as working. A broken install that exits non-zero on
        --version would otherwise be counted and then fail mid-audit with no artifact."""
        self.stub_all_scanners(skip=("gitleaks",))
        self.stub("gitleaks", exit_code=1)
        _, doc = self.preflight("--no-network", expect=3)
        self.assertIn("gitleaks", doc["stops"][0]["problem"])

    def test_every_scanner_present_is_ready(self):
        """The normal path must pass, or every run stops."""
        self.stub_all_scanners()
        _, doc = self.preflight("--no-network", expect=0)
        self.assertEqual(doc["status"], "ready")

    def test_manifest_scanners_apply_only_with_their_manifest(self):
        """npm audit is needed only where there is an npm lockfile. Requiring it in a
        Python repository would stop runs for a tool with nothing to scan."""
        self.stub_all_scanners()
        _, doc = self.preflight("--no-network", expect=0)
        (self.repo / "package-lock.json").write_text("{}\n", encoding="utf-8")
        _, doc = self.preflight("--no-network", expect=3)
        self.assertIn("npm audit", doc["stops"][0]["problem"])

    def test_scanners_apply_to_the_file_they_read_not_the_project_file(self):
        """npm audit reads package-lock.json and cargo audit reads Cargo.lock; pip-audit
        reads a pinned requirements.txt. Required for package.json, Cargo.toml or a bare
        pyproject.toml, each stopped runs for a scan that could only fail -- npm audit
        with an ENOLOCK error that was then recorded as a clean result."""
        self.stub_all_scanners()
        for name, text in (("package.json", "{}\n"), ("yarn.lock", ""),
                           ("Cargo.toml", "[package]\n"),
                           ("pyproject.toml", "[project]\n")):
            (self.repo / name).write_text(text, encoding="utf-8")
        _, doc = self.preflight("--no-network", expect=0)
        applies = {t["tool"]: t["applies"] for t in doc["tools"]}
        for tool in ("npm audit", "cargo audit", "pip-audit"):
            self.assertFalse(applies[tool], tool)
        for name, tool in (("npm-shrinkwrap.json", "npm audit"),
                           ("Cargo.lock", "cargo audit"),
                           ("requirements.txt", "pip-audit")):
            with self.subTest(manifest=name):
                (self.repo / name).write_text("", encoding="utf-8")
                _, doc = self.preflight("--no-network", expect=3)
                self.assertIn(tool, doc["stops"][0]["problem"])
                (self.repo / name).unlink()

    def test_version_probes_run_concurrently_and_keep_their_order(self):
        """Eleven version probes bounded at 120 s each ran one after another, so a slow
        or hanging toolchain held the run for minutes before preflight said anything.
        They now run together; the rows must still come out in TOOLS order, because the
        summary and the JSON are read in that order."""
        mod = load_script(SCRIPT)
        for _, exe, manifests, _ in mod.TOOLS:
            if manifests is None:
                path = self.bin / exe
                path.write_text("#!/bin/sh\nsleep 1\necho ok\n", encoding="utf-8")
                path.chmod(0o755)
        saved = os.environ.get("PATH")
        os.environ["PATH"] = str(self.bin)
        try:
            started = time.monotonic()
            rows = mod.probe_tools(self.repo, "linux")
            elapsed = time.monotonic() - started
        finally:
            os.environ["PATH"] = saved
        self.assertEqual([r["tool"] for r in rows], [t[0] for t in mod.TOOLS])
        self.assertTrue(all(r["runs"] for r in rows if r["applies"]))
        self.assertLess(elapsed, 4.5)  # six probes of 1 s each, serially 6 s or more

    def test_host_checks_run_concurrently_and_keep_their_order(self):
        """The host checks were serial too, at up to 15 s each behind a blackholing
        proxy. Concurrent, and in the same order as the tools."""
        mod = load_script(SCRIPT)
        tools = [{"tool": name, "applies": True, "runs": True}
                 for name in ("semgrep", "osv-scanner", "trivy")]
        saved = mod.reachable

        def slow(host):
            time.sleep(1)
            return host != "api.osv.dev"
        mod.reachable = slow
        try:
            started = time.monotonic()
            rows = mod.probe_network(tools)
            elapsed = time.monotonic() - started
        finally:
            mod.reachable = saved
        self.assertEqual([r["tool"] for r in rows], ["semgrep", "osv-scanner", "trivy"])
        self.assertEqual([r["reachable"] for r in rows], [True, False, True])
        self.assertLess(elapsed, 2.5)

    def test_the_tool_list_matches_detect_tools(self):
        """preflight approves the scanners detect_tools.sh will run. A tool added to
        one and not the other would be run without having been required, or required
        without being run."""
        detect = (SCRIPTS_DIR / "detect_tools.sh").read_text(encoding="utf-8")
        probed = set(re.findall(r"(?:if|&&) have ([a-z][a-z\-]+)", detect))
        listed = {exe for _, exe, _, _ in load_script(SCRIPT).TOOLS}
        self.assertEqual(listed, probed)


class Coverage(PreflightCase):

    def test_a_package_json_without_a_lockfile_is_a_coverage_warning(self):
        """With no lockfile the dependency versions are ranges: npm audit does not
        apply and nothing has a resolved tree to check. The run may proceed, but the
        report has to say its dependency coverage is thin."""
        self.stub_all_scanners()
        (self.repo / "package.json").write_text("{}\n", encoding="utf-8")
        _, doc = self.preflight("--no-network", expect=0)
        self.assertTrue(any("package.json has no lockfile" in w
                            for w in doc["warnings"]), doc["warnings"])

    def test_a_workspace_lockfile_covers_its_packages(self):
        """In a workspace the lockfile sits at the root and the packages below it have
        none of their own. Warning about each one would bury the real warning."""
        mod = load_script(SCRIPT)
        files = ["package.json", "pnpm-lock.yaml", "packages/a/package.json"]
        self.assertFalse(any("no lockfile" in w for w in mod.coverage_warnings(files)))
        self.assertTrue(any("tools/x/package.json has no lockfile" in w
                            for w in mod.coverage_warnings(["tools/x/package.json"])))

    def test_manifests_below_the_root_are_named(self):
        """npm audit, pip-audit, govulncheck, cargo audit and bundler-audit read only
        the root's manifest. A monorepo's services/*/requirements.txt went unscanned by
        them with nothing in the run saying so."""
        self.stub_all_scanners()
        (self.repo / "services" / "api").mkdir(parents=True)
        (self.repo / "services" / "api" / "requirements.txt").write_text(
            "flask==3.0.0\n", encoding="utf-8")
        _, doc = self.preflight("--no-network", expect=0)
        nested = [w for w in doc["warnings"] if "below the repository root" in w]
        self.assertEqual(len(nested), 1, doc["warnings"])
        self.assertIn("services/api/requirements.txt", nested[0])
        self.assertIn("osv-scanner -r", nested[0])

    def test_the_list_of_nested_manifests_is_bounded_and_skips_third_party_trees(self):
        """A monorepo can hold hundreds of manifests, and node_modules thousands. An
        unbounded list is a warning nobody reads, and third-party trees are not the
        project's manifests."""
        mod = load_script(SCRIPT)
        files = [f"svc{i:02d}/go.mod" for i in range(14)]
        files += ["node_modules/x/package-lock.json", "a/vendor/b/Gemfile.lock"]
        [w] = mod.coverage_warnings(files)
        self.assertIn("svc09/go.mod", w)
        self.assertNotIn("svc10/go.mod", w)
        self.assertIn("and 4 more", w)
        self.assertNotIn("node_modules", w)
        self.assertNotIn("vendor", w)

    def test_without_git_the_file_list_comes_from_a_bounded_walk(self):
        """Outside git (or with git failing) the coverage check must still see the
        tree, and must not descend into node_modules, which alone can hold more files
        than the rest of the repository."""
        mod = load_script(SCRIPT)
        root = self.tmp / "plain"
        (root / "node_modules" / "dep").mkdir(parents=True)
        (root / "node_modules" / "dep" / "package-lock.json").write_text("", "utf-8")
        (root / "sub").mkdir()
        (root / "sub" / "Cargo.lock").write_text("", encoding="utf-8")
        files = mod.repo_files(root, is_git=False)
        self.assertIn("sub/Cargo.lock", files)
        self.assertFalse(any(f.startswith("node_modules") for f in files))


class Robustness(PreflightCase):

    def write_config(self, data: bytes):
        (self.repo / "security-audit").mkdir(exist_ok=True)
        (self.repo / "security-audit" / "config.yml").write_bytes(data)

    @unittest.skipUnless(PYYAML_AVAILABLE, "PyYAML is not installed")
    def test_malformed_yaml_config_is_a_stop_not_a_traceback(self):
        """A YAML error in config.yml ended preflight with a traceback: no stop code, no
        fix, and an orchestrator that could not tell it from a finding."""
        self.stub_all_scanners()
        self.write_config(b"connectors:\n  required: [cloudflare\npublish: x\n")
        _, doc = self.preflight("--no-network", expect=3)
        stop = [s for s in doc["stops"] if s["code"] == "config-invalid"]
        self.assertEqual(len(stop), 1, doc["stops"])
        self.assertRegex(stop[0]["problem"], r"line \d+")
        self.assertIn("config.yml", stop[0]["fix"])

    def test_undecodable_config_is_a_stop_not_a_traceback(self):
        """Bytes that are not UTF-8 -- a file saved as UTF-16 by a Windows editor --
        raised UnicodeDecodeError out of preflight, with either parser."""
        self.stub_all_scanners()
        self.write_config("connectors: {}\n".encode("utf-16"))
        _, doc = self.preflight("--no-network", expect=3)
        self.assertIn("config-invalid", self.stop_codes(doc))
        with pyyaml_blocked():
            cfg = load_script(SCRIPT).read_config(self.repo)
        self.assertIn("not valid UTF-8", cfg["error"])

    def test_an_unexpected_exception_is_labelled_as_a_defect(self):
        """A bare traceback reads as the audit failing on the repository. It is the
        skill's own defect, says so verbatim, and exits 70 so it is never mistaken for
        a stop (3) about the repository."""
        mod = load_script(SCRIPT)
        saved = mod.main

        def boom():
            raise RuntimeError("kaboom")
        mod.main = boom
        err = io.StringIO()
        try:
            with contextlib.redirect_stderr(err):
                code = mod.run()
        finally:
            mod.main = saved
        self.assertEqual(code, 70)
        self.assertIn("preflight.py: INTERNAL ERROR (RuntimeError: kaboom). This is a "
                      "defect in the security-audit skill, not a finding about the "
                      "repository. Stop the run and report this message verbatim.",
                      err.getvalue())
        self.assertIn("Traceback", err.getvalue())

    def test_interrupt_and_deliberate_exits_are_not_internal_errors(self):
        """Ctrl-C is the operator's choice, not a defect: 130 and one line. argparse's
        SystemExit is a deliberate answer and must pass through untouched."""
        mod = load_script(SCRIPT)
        saved = mod.main

        def interrupt():
            raise KeyboardInterrupt

        def leave():
            raise SystemExit(2)
        err = io.StringIO()
        try:
            mod.main = interrupt
            with contextlib.redirect_stderr(err):
                self.assertEqual(mod.run(), 130)
            mod.main = leave
            with self.assertRaises(SystemExit):
                mod.run()
        finally:
            mod.main = saved
        self.assertEqual(err.getvalue().strip(), "preflight.py: interrupted")


class Place(PreflightCase):

    def test_a_windows_shell_is_the_wrong_place(self):
        """The 2026-10-15 run was started from the Windows Claude app in Git Bash,
        which cannot run the Linux scanners installed in WSL."""
        self.stub_all_scanners()
        _, doc = self.preflight("--no-network", env={"MSYSTEM": "MINGW64"}, expect=3)
        self.assertIn("wrong-place", self.stop_codes(doc))
        self.assertIn("WSL", doc["stops"][0]["fix"])

    def test_outside_a_repository_stops(self):
        """Started from the wrong directory -- the WSL default is /mnt/c/WINDOWS/system32
        -- the audit would have nothing to read and would say so only at the end."""
        self.stub_all_scanners()
        elsewhere = self.tmp / "not-a-repo"
        elsewhere.mkdir()
        environ = {"PATH": str(self.bin), "MSYSTEM": None}
        environ.update(GIT_ENV)
        result = run_script(SCRIPT, "--root", elsewhere, "--no-network", env=environ)
        self.assertEqual(result.returncode, 3)
        self.assertIn("not-a-repository",
                      {s["code"] for s in json.loads(result.stdout)["stops"]})


class Freshness(PreflightCase):

    def setUp(self):
        super().setUp()
        self.stub_all_scanners()
        origin = self.tmp / "origin.git"
        self.git("clone", "-q", "--bare", str(self.repo), str(origin), cwd=self.tmp)
        self.git("remote", "add", "origin", str(origin))
        self.git("fetch", "-q", "origin")
        self.git("remote", "set-head", "origin", "main")
        upstream = self.tmp / "upstream"
        self.git("clone", "-q", str(origin), str(upstream), cwd=self.tmp)
        (upstream / "admin.py").write_text("print('new')\n", encoding="utf-8")
        self.git("add", ".", cwd=upstream)
        self.git("commit", "-q", "-m", "new code", cwd=upstream)
        self.git("push", "-q", "origin", "main", cwd=upstream)

    def test_a_checkout_behind_its_remote_stops(self):
        """The run that finally completed audited a checkout one merged pull request
        behind GitHub, so the newest code was never reviewed."""
        # The stub scanners cannot reach real services; waive that so freshness is
        # the only thing under test.
        _, doc = self.preflight("--allow-missing", "all", expect=3)
        self.assertEqual(self.stop_codes(doc), {"stale-checkout"})
        self.assertEqual(doc["repository"]["behind_default"], 1)

    def test_the_operator_can_choose_to_audit_older_code(self):
        _, doc = self.preflight("--allow-stale", "--allow-missing", "all", expect=0)
        self.assertTrue(any("behind" in w for w in doc["warnings"]))


class Decisions(SkillTestCase):

    def base(self):
        mod = load_script(SCRIPT)
        env = {"kind": "linux", "python": "3.12.0", "hostname": "h", "user": "u",
               "home": "/h", "cwd": "/r"}
        repo = {"root": "/r", "is_git": True, "github": "o/r", "behind_default": 0}
        tools = [{"tool": "semgrep", "applies": True, "runs": True, "problem": None}]
        config = {"required_connectors": [], "publish_mode": "pull-request", "file": None}
        return mod, env, repo, tools, config

    def test_a_public_repository_is_never_a_publish_target(self):
        """Pushing the report to a public repository publishes every unfixed weakness.
        The run may proceed; the push may not, and the reason is stated up front."""
        mod, env, repo, tools, config = self.base()
        stops, warnings = mod.decide(env, repo, tools, config,
                                     {"visibility": "public", "source": "test"},
                                     set(), False)
        self.assertEqual(stops, [])
        self.assertTrue(any("PUBLIC" in w and "not be pushed" in w for w in warnings))

    def test_unknown_visibility_must_be_confirmed_before_pushing(self):
        """An anonymous 404 means private OR missing. Rounding it to private is how a
        report ends up somewhere nobody intended."""
        mod, env, repo, tools, config = self.base()
        _, warnings = mod.decide(env, repo, tools, config,
                                 {"visibility": "private-or-missing", "source": "test"},
                                 set(), False)
        self.assertTrue(any("do not push" in w for w in warnings))

    def test_a_scanner_that_cannot_reach_its_database_stops_the_run(self):
        """2026-10-16, in a cloud session: osv-scanner was refused api.osv.dev and wrote
        an empty result for 344 packages, which read as a clean dependency scan. The
        stop names the domain to allow, which is the whole fix."""
        mod, env, repo, tools, config = self.base()
        env["kind"] = "cloud"
        stops, _ = mod.decide(env, repo, tools, config,
                              {"visibility": "private", "source": "t"}, set(), False,
                              [{"tool": "osv-scanner", "host": "api.osv.dev",
                                "reachable": False}])
        self.assertEqual({s["code"] for s in stops}, {"network-blocked"})
        self.assertIn("api.osv.dev", stops[0]["fix"])
        self.assertIn("Allowed domains", stops[0]["fix"])

    def test_required_connectors_are_read_without_pyyaml(self):
        """The connector list drives a stop, so the fallback parser must read the same
        list PyYAML does, and an enabled Linear sync makes Linear required."""
        mod = load_script(SCRIPT)
        root = self.tmp / "r"
        (root / "security-audit").mkdir(parents=True)
        (root / "security-audit" / "config.yml").write_text(
            "connectors:\n  required: [cloudflare]\n"
            "linear:\n  enabled: true\n"
            "publish:\n  github: branch\n", encoding="utf-8")
        with pyyaml_blocked():
            cfg = mod.read_config(root)
        self.assertEqual(cfg["required_connectors"], ["cloudflare", "linear"])
        self.assertEqual(cfg["publish_mode"], "branch")

    def test_a_partial_skill_copy_stops(self):
        """A copy of the skill missing its scripts fails twenty minutes in, after the
        inventory has been paid for. It is checked before anything starts."""
        mod, env, repo, tools, config = self.base()
        saved = mod.REQUIRED_SKILL_FILES
        mod.REQUIRED_SKILL_FILES = saved + ("scripts/does_not_exist.py",)
        try:
            stops, _ = mod.decide(env, repo, tools, config,
                                  {"visibility": "private", "source": "t"}, set(), False)
        finally:
            mod.REQUIRED_SKILL_FILES = saved
        self.assertIn("skill-incomplete", {s["code"] for s in stops})


@unittest.skipUnless(shutil.which("bash") and shutil.which("git"), "bash and git needed")
class DetectToolsRecordsWhereItRan(PreflightCase):

    def test_the_probe_records_its_environment(self):
        """plan_run.py refuses a probe it cannot place, so detect_tools.sh has to write
        where it ran -- and the file has to stay valid JSON while doing it."""
        self.stub_all_scanners()
        run_dir = self.tmp / "run"
        env = dict(os.environ, PATH=f"{self.bin}{os.pathsep}{os.environ['PATH']}")
        env.pop("MSYSTEM", None)
        result = subprocess.run(["bash", str(SCRIPTS_DIR / "detect_tools.sh"),
                                 str(run_dir), str(self.repo)],
                                capture_output=True, text=True, env=env, timeout=300)
        self.assertEqual(result.returncode, 0, result.stderr)
        doc = json.loads((run_dir / "tools-detected.json").read_text(encoding="utf-8"))
        here = load_script("plan_run.py").current_environment()
        for key in ("kind", "hostname", "home"):
            self.assertEqual(doc["environment"][key], here[key], key)
        self.assertEqual(doc["absent_here_but_in_wsl"], [])
        self.assertIn("Environment:", result.stderr)


    def test_a_scanner_refused_by_the_network_is_failed_not_clean(self):
        """2026-10-16: osv-scanner was refused api.osv.dev, wrote {"results": []} and
        exited 1, which the probe recorded as ok-nonzero-exit -- a clean scan of 344
        packages that never happened. A refusal in stderr now fails the tool, and the
        probe exits 4 so the run stops."""
        self.stub_all_scanners(skip=("osv-scanner",))
        osv = self.bin / "osv-scanner"
        osv.write_text("#!/bin/sh\necho '{\"results\": []}'\n"
                       "echo 'request failed: Post \"https://api.osv.dev/v1/querybatch\": "
                       "Forbidden' >&2\nexit 1\n", encoding="utf-8")
        osv.chmod(0o755)
        run_dir = self.tmp / "run"
        env = dict(os.environ, PATH=f"{self.bin}{os.pathsep}{os.environ['PATH']}")
        env.pop("MSYSTEM", None)
        result = subprocess.run(["bash", str(SCRIPTS_DIR / "detect_tools.sh"),
                                 str(run_dir), str(self.repo)],
                                capture_output=True, text=True, env=env, timeout=300)
        self.assertEqual(result.returncode, 4, result.stderr)
        doc = json.loads((run_dir / "tools-detected.json").read_text(encoding="utf-8"))
        status = {d["tool"]: d["status"] for d in doc["detected"]}
        self.assertEqual(status["osv-scanner"], "failed-network")
        self.assertIn("api.osv.dev", result.stderr)

    def test_a_refusal_of_a_side_service_is_not_a_failed_scan(self):
        """checkov fetches Prisma Cloud's guideline IDs and carries on without them.
        Counting that refusal as a failure would stop a healthy run."""
        self.stub_all_scanners(skip=("checkov",))
        ck = self.bin / "checkov"
        ck.write_text("#!/bin/sh\necho '{\"passed\": 0}'\n"
                      "echo 'Failed to get the checkov mappings and guidelines from "
                      "https://api0.prismacloud.io/bridgecrew/api/v2/guidelines' >&2\n"
                      "echo 'OSError: Tunnel connection failed: 403 Forbidden' >&2\n",
                      encoding="utf-8")
        ck.chmod(0o755)
        run_dir = self.tmp / "run"
        env = dict(os.environ, PATH=f"{self.bin}{os.pathsep}{os.environ['PATH']}")
        env.pop("MSYSTEM", None)
        result = subprocess.run(["bash", str(SCRIPTS_DIR / "detect_tools.sh"),
                                 str(run_dir), str(self.repo)],
                                capture_output=True, text=True, env=env, timeout=300)
        self.assertEqual(result.returncode, 0, result.stderr)


class CloudSetupScript(SkillTestCase):

    def test_the_cloud_setup_pins_the_same_versions_as_setup_toolchain(self):
        """The cloud setup script is self-contained because a setup script runs before
        any repository exists. Two copies of a version pin drift unless something
        compares them."""
        pin = re.compile(r'^([A-Z_]+_VERSION)="([^"]+)"', re.M)
        toolchain = dict(pin.findall(
            (SCRIPTS_DIR / "setup_toolchain.sh").read_text(encoding="utf-8")))
        cloud = dict(pin.findall(
            (SCRIPTS_DIR.parent / "assets" / "cloud-environment-setup.sh")
            .read_text(encoding="utf-8")))
        self.assertTrue(cloud)
        for name, version in cloud.items():
            with self.subTest(pin=name):
                self.assertEqual(version, toolchain.get(name))

    def test_both_setup_scripts_install_every_standalone_scanner_preflight_requires(self):
        """On 2026-12-09 a cloud session provisioned by cloud-environment-setup.sh stopped
        at preflight against a repository with a requirements.txt: preflight required
        pip-audit and neither setup script installed it. A scanner preflight can demand
        must be one the operator's setup script provides. npm, govulncheck, cargo-audit and
        bundle-audit ship with their language toolchains and are out of scope here."""
        preflight = load_script(SCRIPT)
        ecosystem = {"npm", "govulncheck", "cargo-audit", "bundle-audit"}
        required = {exe for _, exe, _, _ in preflight.TOOLS} - ecosystem
        self.assertIn("pip-audit", required)
        toolchain = (SCRIPTS_DIR / "setup_toolchain.sh").read_text(encoding="utf-8")
        sec_tools = set(re.search(r"^SEC_TOOLS=\(([^)]*)\)", toolchain, re.M)
                        .group(1).split())
        cloud = (SCRIPTS_DIR.parent / "assets" / "cloud-environment-setup.sh"
                 ).read_text(encoding="utf-8")
        cloud_installs = set(re.findall(r"^(?:release|python_tool) ([\w-]+)", cloud, re.M))
        for exe in sorted(required):
            with self.subTest(scanner=exe):
                self.assertIn(exe, sec_tools)
                self.assertIn(exe, cloud_installs)
                self.assertRegex(toolchain, re.compile(rf"^    {re.escape(exe)}\)", re.M),
                                 "no install_one case")


if __name__ == "__main__":
    unittest.main()
