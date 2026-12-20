"""detect_stack.py -- mechanical, evidence-backed stack and feature-flag detection.

Before this script the orchestrator set plan_run.py's nine --has-* flags by hand, and
an unset flag drops a whole ASVS chapter recorded as "not applicable" -- which looks
exactly like a chapter that does not apply. Each test below builds a tiny repository in
a temporary directory (not a git checkout, so the bounded walk is what lists it) and
checks one signal, in both directions where the negative case is the one that matters.
"""
from __future__ import annotations

import contextlib
import io
import json
import subprocess
import unittest

from support import SkillTestCase, load_script, read_json, run_script

SCRIPT = "detect_stack.py"


class DetectTestCase(SkillTestCase):

    def repo_with(self, files: dict) -> None:
        self.root = self.tmp / "target"
        self.root.mkdir()
        for rel, text in files.items():
            path = self.root / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            if isinstance(text, bytes):
                path.write_bytes(text)
            else:
                path.write_text(text, encoding="utf-8")

    def detect(self, files: dict, *args) -> dict:
        self.repo_with(files)
        result = run_script(SCRIPT, "--root", self.root, *args)
        self.assertEqual(result.returncode, 0,
                         f"STDOUT:\n{result.stdout}\nSTDERR:\n{result.stderr}")
        self.last_result = result
        return json.loads(result.stdout)

    def assertDetected(self, profile, flag, evidence_snippet=None):
        entry = profile["features"][flag]
        self.assertTrue(entry["detected"], f"{flag} not detected: {profile['features']}")
        self.assertTrue(entry["evidence"], f"{flag} detected with no evidence")
        if evidence_snippet:
            self.assertTrue(any(evidence_snippet in e for e in entry["evidence"]),
                            f"{evidence_snippet!r} not in {entry['evidence']}")

    def assertNotDetected(self, profile, flag):
        entry = profile["features"][flag]
        self.assertFalse(entry["detected"], f"{flag} detected from {entry['evidence']}")
        self.assertEqual(entry["evidence"], [])


class Interface(DetectTestCase):

    def test_the_output_shape_is_the_documented_one(self):
        """plan_run.py and the orchestrator read this file by key. A renamed or missing
        key reads as 'no profile' or 'nothing detected', which is the silent chapter
        loss the script exists to prevent."""
        profile = self.detect({"app.py": "print(1)\n"})
        for key in ("generated", "root", "files_scanned", "bytes_read", "truncated",
                    "stacks", "features", "suggested_args", "manifests", "notes"):
            self.assertIn(key, profile)
        self.assertEqual(sorted(profile["features"]),
                         sorted(load_script("plan_run.py").FEATURE_FLAGS))
        for entry in profile["features"].values():
            self.assertEqual(set(entry), {"detected", "evidence", "test_only_evidence"})

    def test_the_feature_list_matches_the_planner(self):
        """A flag added to plan_run.py and not here would never be detected, and its
        chapter would be dropped as not applicable on every run that trusted the
        profile."""
        self.assertEqual(load_script(SCRIPT).FEATURE_FLAGS,
                         load_script("plan_run.py").FEATURE_FLAGS)

    def test_json_out_matches_stdout_and_nothing_else_is_created(self):
        """The script runs inside an audit that must not write into the repository it
        reads. The only file it may create is the one it was asked for."""
        self.repo_with({"app.py": "import flask\n"})
        before = sorted(p for p in self.root.rglob("*"))
        out = self.tmp / "profile.json"
        result = run_script(SCRIPT, "--root", self.root, "--json-out", out)
        self.assertScriptOk(result)
        self.assertEqual(json.loads(result.stdout)["features"],
                         read_json(out)["features"])
        self.assertEqual(sorted(p for p in self.root.rglob("*")), before)

    def test_bad_arguments_exit_2(self):
        """A missing root must not produce an empty profile that reads as 'this
        repository has no features' -- it must fail where the orchestrator sees it."""
        result = run_script(SCRIPT, "--root", self.tmp / "nope")
        self.assertEqual(result.returncode, 2)
        self.assertIn("not a directory", result.stderr)
        result = run_script(SCRIPT, "--root", self.tmp,
                            "--json-out", self.tmp / "missing-dir" / "p.json")
        self.assertEqual(result.returncode, 2)
        self.assertFalse((self.tmp / "missing-dir").exists())

    def test_summary_on_stderr_names_first_evidence_and_suggested_args(self):
        """The orchestrator reads stderr in its transcript. A summary without evidence
        would ask it to trust a flag it cannot check."""
        profile = self.detect({"requirements.txt": "fastapi==0.110\n"})
        self.assertIn("has_api", self.last_result.stderr)
        self.assertIn("requirements.txt: dependency fastapi", self.last_result.stderr)
        self.assertIn("--has-api", self.last_result.stderr)
        self.assertIn("--has-api", profile["suggested_args"])
        self.assertIn("fastapi", [s["name"] for s in profile["stacks"]])

    def test_suggested_args_are_accepted_by_the_planner(self):
        """The suggested arguments are meant to be pasted into plan_run.py. A flag
        spelled differently from the planner's would fail argparse mid-run."""
        profile = self.detect({
            "package.json": json.dumps({"dependencies": {
                "next": "14", "openai": "4", "jsonwebtoken": "9", "next-auth": "4",
                "simple-peer": "9", "multer": "1", "react-native": "0.7"}}),
        })
        self.make_repo(with_tree=False)
        result = run_script("plan_run.py", self.run_dir, "--repo-root", self.repo,
                            *profile["suggested_args"])
        self.assertScriptOk(result)
        for flag in load_script("plan_run.py").FEATURE_FLAGS:
            self.assertIn("--" + flag.replace("_", "-"), profile["suggested_args"])


class Features(DetectTestCase):

    def test_api_from_route_decorator_and_openapi(self):
        """V04 is gated on --has-api. A Flask app with no manifest still serves
        routes, and an OpenAPI document is an API whatever language implements it."""
        profile = self.detect({"srv/app.py": "@app.route('/x')\ndef x():\n  pass\n"})
        self.assertDetected(profile, "has_api", "srv/app.py:1: @app.route(")
        self.setUp()
        profile = self.detect({"api/openapi.yaml": "openapi: 3.0.0\n"})
        self.assertDetected(profile, "has_api", "api/openapi.yaml")

    def test_api_not_raised_by_a_plain_library(self):
        """A false positive costs a unit, so the negative still has to hold for code
        that has no web surface at all, or the flag means nothing."""
        profile = self.detect({"lib/maths.py": "def add(a, b):\n    return a + b\n"})
        self.assertNotDetected(profile, "has_api")

    def test_frontend_from_dependency_and_template(self):
        """V03 covers browser-side controls; a React dependency or a server-rendered
        template are both a browser surface."""
        profile = self.detect({"package.json": '{"dependencies": {"react": "18"}}'})
        self.assertDetected(profile, "has_frontend", "dependency react")
        self.setUp()
        profile = self.detect({"templates/index.html": "<html></html>\n"})
        self.assertDetected(profile, "has_frontend", "templates/index.html")
        self.setUp()
        self.assertNotDetected(self.detect({"cli.go": "package main\n"}), "has_frontend")

    def test_files_from_upload_handling(self):
        """V05 is dropped without --has-files, and upload handlers were where the first
        real run found five units analysing the same code."""
        profile = self.detect({"h.py": "f = request.files['avatar']\n"})
        self.assertDetected(profile, "has_files", "request.files")
        self.setUp()
        profile = self.detect({"s.js": "await s3.send(new PutObjectCommand(params))\n"})
        self.assertDetected(profile, "has_files", "PutObjectCommand")
        self.setUp()
        self.assertNotDetected(self.detect({"m.py": "x = open('cfg')\n"}), "has_files")

    def test_jwt_from_library_and_call(self):
        """--has-jwt selects token-validation work; a JWT verified with a library call
        and no manifest entry (vendored or transitive) must still raise it."""
        profile = self.detect({"auth.py": "claims = jwt.decode(tok, key)\n"})
        self.assertDetected(profile, "has_jwt", "auth.py:1: jwt.decode(")
        self.setUp()
        profile = self.detect({"go.mod": "module x\nrequire github.com/golang-jwt/jwt/v5 v5.0.0\n"})
        self.assertDetected(profile, "has_jwt", "dependency github.com/golang-jwt/jwt/v5")
        self.setUp()
        self.assertNotDetected(self.detect({"a.py": "token = 'abc'\n"}), "has_jwt")

    def test_machine_to_machine_oauth_is_not_interactive(self):
        """The first real run fired a single OAuth flag on a client_credentials grant
        and spent a whole V10 chapter establishing that none of V10 applied. The broad
        flag must fire; the interactive one, which gates V10, must not."""
        profile = self.detect({"svc.py": "data = {'grant_type': 'client_credentials'}\n"})
        self.assertDetected(profile, "has_oauth", "svc.py:1:")
        self.assertNotDetected(profile, "has_oauth_interactive")

    def test_interactive_oauth_from_redirect_and_pkce(self):
        """An authorization-code flow is the only thing that justifies V10; the
        redirect URI and PKCE verifier are its fingerprints."""
        profile = self.detect({"login.ts": "const url = `${base}?redirect_uri=${cb}`;\n"
                                           "const code_verifier = random();\n"})
        self.assertDetected(profile, "has_oauth_interactive", "redirect_uri")
        self.assertDetected(profile, "has_oauth")  # implied, V10 needs both

    def test_interactive_oauth_from_next_auth_dependency(self):
        """next-auth exists to run a user-facing sign-in; its presence alone must gate
        V10 in, with the manifest as the evidence."""
        profile = self.detect({"package.json": '{"dependencies": {"next-auth": "4"}}'})
        self.assertDetected(profile, "has_oauth_interactive", "dependency next-auth")
        self.assertDetected(profile, "has_oauth", "dependency next-auth")

    def test_readme_prose_about_oauth_does_not_trigger(self):
        """Decided and documented: prose is never scanned. A README that says 'OAuth
        login and JWT sessions with an LLM assistant' describes a plan, not a surface;
        raising three chapters from it would make the profile noise the orchestrator
        learns to ignore."""
        profile = self.detect({
            "README.md": "We support OAuth login with redirect_uri and PKCE, JWT "
                         "sessions, RTCPeerConnection calls, and `from openai import "
                         "OpenAI` for the assistant.\n",
            "docs/notes.txt": "grant_type=client_credentials\n",
            "main.py": "print('hello')\n"})
        for flag in ("has_oauth", "has_oauth_interactive", "has_jwt", "has_webrtc",
                     "has_llm"):
            self.assertNotDetected(profile, flag)
        self.assertTrue(any("Prose" in n for n in profile["notes"]))

    def test_signals_only_in_tests_do_not_raise_a_flag(self):
        """Run against this skill's own repository, the detector's test file raised
        has_webrtc, has_jwt and has_files. A profile can only add flags, so each would
        have dispatched a chapter against a feature the product does not have, with no
        way to take it back. Test-only signals are reported, not detected."""
        profile = self.detect({
            "tests/test_call.py": "pc = RTCPeerConnection()\n",
            "src/widget.spec.ts": "const pc = new RTCPeerConnection();\n",
            "src/app.py": "def add(a, b):\n    return a + b\n"})
        self.assertNotDetected(profile, "has_webrtc")
        self.assertTrue(profile["features"]["has_webrtc"]["test_only_evidence"])
        self.assertNotIn("--has-webrtc", profile["suggested_args"])
        self.assertTrue(any("only in tests" in n for n in profile["notes"]))

    def test_the_same_signal_in_application_code_still_raises_the_flag(self):
        """The test-path rule must not hide a real feature that is also tested."""
        profile = self.detect({
            "tests/test_call.py": "pc = RTCPeerConnection()\n",
            "src/call.js": "const pc = new RTCPeerConnection();\n"})
        self.assertDetected(profile, "has_webrtc", "src/call.js")

    def test_webrtc_from_peer_connection(self):
        """V17 is the chapter most often dropped by a flag nobody set: WebRTC is
        usually a few lines in a frontend file, not a manifest entry."""
        profile = self.detect({"call.js": "const pc = new RTCPeerConnection(cfg);\n"})
        self.assertDetected(profile, "has_webrtc", "call.js:1: RTCPeerConnection")
        self.setUp()
        self.assertNotDetected(self.detect({"x.js": "const pc = 1;\n"}), "has_webrtc")

    def test_llm_from_sdk_mcp_and_vector_store(self):
        """LLM-review is gated on --has-llm; an MCP tool server or a vector store is
        an LLM surface even with no chat-completion call in the repository."""
        profile = self.detect({"bot.py": "from anthropic import Anthropic\n"})
        self.assertDetected(profile, "has_llm", "from anthropic import")
        self.setUp()
        profile = self.detect({"srv.ts": "const server = new McpServer({name: 'x'});\n"})
        self.assertDetected(profile, "has_llm", "McpServer(")
        self.setUp()
        profile = self.detect({"requirements.txt": "chromadb>=0.4\n"})
        self.assertDetected(profile, "has_llm", "dependency chromadb")
        self.setUp()
        self.assertNotDetected(self.detect({"a.py": "x = 1\n"}), "has_llm")

    def test_mobile_from_project_files(self):
        """MAS-review is gated on --has-mobile, and a native app has no package.json
        dependency to find -- the manifest and project files are the signal."""
        profile = self.detect({"android/app/src/main/AndroidManifest.xml": "<manifest/>\n"})
        self.assertDetected(profile, "has_mobile", "AndroidManifest.xml")
        self.setUp()
        profile = self.detect({"ios/App.xcodeproj/project.pbxproj": "// !$*UTF8*$!\n"})
        self.assertDetected(profile, "has_mobile", "Xcode project")
        self.setUp()
        profile = self.detect({"pubspec.yaml": "name: a\ndependencies:\n  flutter:\n"
                                               "    sdk: flutter\n"})
        self.assertDetected(profile, "has_mobile", "dependency flutter")

    def test_a_plain_dart_package_is_not_mobile(self):
        """pubspec.yaml also describes server-side Dart. Only the Flutter SDK makes it
        an app."""
        profile = self.detect({"pubspec.yaml": "name: a\ndependencies:\n  http: ^1.0\n"})
        self.assertNotDetected(profile, "has_mobile")


class Stacks(DetectTestCase):

    def test_frameworks_from_each_manifest_kind(self):
        """--stack feeds the shared context every unit reads. A manifest parser that
        silently reads nothing makes a Django repository look like plain Python."""
        profile = self.detect({
            "requirements-dev.txt": "Django==4.2  # web\n",
            "pyproject.toml": '[project]\ndependencies = ["flask>=2"]\n',
            "Gemfile": "gem 'rails', '~> 7'\n",
            "composer.json": '{"require": {"laravel/framework": "^10"}}',
            "pom.xml": "<artifactId>spring-boot-starter-web</artifactId>\n",
            "web/App.csproj": '<Project Sdk="Microsoft.NET.Sdk.Web"></Project>\n',
            "Cargo.toml": '[dependencies]\naxum = "0.7"\n',
            "package.json": '{"dependencies": {"express": "4", "vue": "3", '
                            '"@supabase/supabase-js": "2", "firebase": "10"}}',
        })
        names = {s["name"] for s in profile["stacks"]}
        for expected in ("django", "flask", "rails", "laravel", "spring", "dotnet",
                         "rust", "node", "express", "vue", "supabase", "firebase",
                         "python", "ruby", "php", "java"):
            self.assertIn(expected, names)
        self.assertIn("requirements-dev.txt", profile["manifests"])
        for s in profile["stacks"]:
            self.assertTrue(s["evidence"], f"stack {s['name']} has no evidence")

    def test_language_from_extension_counts(self):
        """A repository with no manifest at all still has a language, and the
        orchestrator should not have to supply it by hand."""
        profile = self.detect({"a.go": "package a\n", "b.go": "package a\n"})
        go = [s for s in profile["stacks"] if s["name"] == "go"]
        self.assertTrue(go)
        self.assertIn("2 file(s)", go[0]["evidence"][0])


class Robustness(DetectTestCase):

    def test_malformed_package_json_does_not_crash(self):
        """The repository under audit is untrusted input. A truncated package.json
        must cost precision, not the profile -- and the names it does carry still
        count, because err toward detecting."""
        profile = self.detect({"package.json": '{"dependencies": {"openai": "4",'})
        self.assertDetected(profile, "has_llm", "dependency openai")
        self.assertTrue(any("not valid JSON" in n for n in profile["notes"]))

    def test_truncation_is_recorded(self):
        """A profile built from part of the repository must say so; read as complete,
        an undetected flag would look like a chapter that does not apply."""
        files = {f"src/m{i:02d}.py": "x = 1\n" * 50 for i in range(20)}
        files["src/z_last.py"] = "from openai import OpenAI\n"
        profile = self.detect(files, "--max-bytes", "2000")
        self.assertTrue(profile["truncated"])
        self.assertLessEqual(profile["bytes_read"], 2000)
        self.assertTrue(any("TRUNCATED" in n for n in profile["notes"]))
        self.assertIn("TRUNCATED", self.last_result.stderr)

    def test_manifests_are_read_before_the_budget_runs_out(self):
        """Dependency evidence is the cheapest and most reliable signal; spending the
        budget on source first would drop it on exactly the large repositories where
        truncation happens."""
        files = {f"a/m{i:02d}.py": "x = 1\n" * 50 for i in range(20)}
        files["zz/package.json"] = '{"dependencies": {"livekit-client": "2"}}'
        profile = self.detect(files, "--max-bytes", "500")
        self.assertTrue(profile["truncated"])
        self.assertDetected(profile, "has_webrtc", "dependency livekit-client")

    def test_vendored_generated_and_audit_output_trees_are_skipped(self):
        """node_modules carries every library's source, and the audit's own output
        names every feature by design; scanning either would raise every flag on
        every repository."""
        profile = self.detect({
            "node_modules/x/index.js": "new RTCPeerConnection()\n",
            "dist/app.min.js": "from openai import OpenAI\n",
            "security-audit/2026-01-01/report.json": '{"x": "jwt.decode("}',
            "vendor/lib.py": "import anthropic\n",
            "app.py": "print(1)\n"})
        for flag in ("has_webrtc", "has_llm", "has_jwt"):
            self.assertNotDetected(profile, flag)

    def test_large_and_binary_files_are_skipped(self):
        """A single generated multi-megabyte file would spend the whole read budget;
        the cap keeps the scan bounded and the note keeps it honest."""
        profile = self.detect({"big.js": "// " + "x" * 1_100_000 + "\n",
                               "blob.json": b"\x00\x01RTCPeerConnection"})
        self.assertNotDetected(profile, "has_webrtc")
        self.assertTrue(any("over 1000000 bytes" in n for n in profile["notes"]))

    def test_evidence_is_the_match_not_the_line(self):
        """Evidence is copied into the run directory and into issues. A line holding a
        key beside the signal must not carry the key along with it."""
        profile = self.detect({".env": "OPENAI_API_KEY=sk-live-0123456789abcdef\n"})
        self.assertDetected(profile, "has_llm", "OPENAI_API_KEY")
        self.assertFalse(any("sk-live" in e for e in profile["features"]["has_llm"]["evidence"]))

    def test_evidence_is_capped(self):
        """An unbounded evidence list on a large repository would bury the summary and
        bloat every plan that carries it."""
        profile = self.detect({"a.js": "new RTCPeerConnection()\n" * 30})
        self.assertLessEqual(len(profile["features"]["has_webrtc"]["evidence"]), 5)

    def test_git_listing_is_used_when_available(self):
        """git ls-files respects .gitignore, so ignored build output is not scanned;
        the walk is the fallback and says so."""
        self.repo_with({"app.py": "import anthropic\n", ".gitignore": "gen/\n",
                        "gen/out.js": "new RTCPeerConnection()\n"})
        if subprocess.run(["git", "init", "-q", str(self.root)]).returncode != 0:
            self.skipTest("git unavailable")
        result = run_script(SCRIPT, "--root", self.root)
        profile = json.loads(result.stdout)
        self.assertTrue(any("git ls-files" in n for n in profile["notes"]))
        self.assertDetected(profile, "has_llm")
        self.assertNotDetected(profile, "has_webrtc")


class ErrorWrapper(SkillTestCase):

    def test_an_unexpected_exception_exits_70_with_the_defect_message(self):
        """A bare traceback reads like a complaint about the repository, and an
        orchestrator carries on planning without a profile. The message tells it to
        stop and report a defect in the skill instead."""
        mod = load_script(SCRIPT)
        original = mod.detect
        mod.detect = lambda *a, **k: (_ for _ in ()).throw(ValueError("boom"))
        err = io.StringIO()
        try:
            with contextlib.redirect_stderr(err), contextlib.redirect_stdout(io.StringIO()):
                code = mod.cli(["--root", str(self.tmp)])
        finally:
            mod.detect = original
        self.assertEqual(code, 70)
        self.assertIn("detect_stack.py: INTERNAL ERROR (ValueError: boom). This is a "
                      "defect in the security-audit skill, not a finding about the "
                      "repository. Stop the run and report this message verbatim.",
                      err.getvalue())
        self.assertIn("Traceback", err.getvalue())

    def test_interrupt_exits_130(self):
        """Ctrl-C is not a defect; reporting it as one would send an operator to file
        a bug for their own keypress."""
        mod = load_script(SCRIPT)
        original = mod.detect

        def interrupted(*a, **k):
            raise KeyboardInterrupt
        mod.detect = interrupted
        err = io.StringIO()
        try:
            with contextlib.redirect_stderr(err):
                code = mod.cli(["--root", str(self.tmp)])
        finally:
            mod.detect = original
        self.assertEqual(code, 130)
        self.assertIn("detect_stack.py: interrupted", err.getvalue())

    def test_argparse_exits_are_not_swallowed(self):
        """--help and bad arguments use SystemExit; catching it would turn a usage
        error into exit 70 and a false defect report."""
        result = run_script(SCRIPT, "--no-such-flag")
        self.assertEqual(result.returncode, 2)
        self.assertNotIn("INTERNAL ERROR", result.stderr)


if __name__ == "__main__":
    unittest.main()
