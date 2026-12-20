"""Shared helpers for the security-audit skill's test suite.

Standard library only, by design. The skill has no install step and no dependency
manifest; a test suite that needed one would be the first thing to make the skill
harder to run than the thing it audits.

Locating the skill
------------------
`SKILL_DIR` in the environment wins. Otherwise the candidates below are tried in
order, all of them relative to the repository root (the parent of `tests/`), so the
suite runs unchanged whether the skill is vendored into this repository or sits
beside it in a working copy.

Running a script
----------------
Two levels, and both are used deliberately:

* `run_script()` executes the real CLI in a subprocess and inspects exit codes and
  the files it wrote. That is the contract the orchestrator depends on.
* `load_script()` imports the module and calls one function. That is for the rules
  whose inputs cannot be reached from the CLI -- the CSV writer's treatment of a
  0.0 score, for instance, which the validator now blocks upstream but which the
  writer must still get right.
"""
from __future__ import annotations

import contextlib
import copy
import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

TESTS_DIR = Path(__file__).resolve().parent
REPO_ROOT = TESTS_DIR.parent
FIXTURES = TESTS_DIR / "fixtures"
REPO_TREE = FIXTURES / "repo_tree"

# Importing a script writes its bytecode cache beside the source by default, which
# would have this suite writing into the skill directory it is meant to be reading.
# Nothing here writes outside a temporary directory, and that includes .pyc files.
sys.pycache_prefix = str(Path(tempfile.gettempdir()) / "security-audit-tests-pycache")

_SKILL_CANDIDATES = (
    REPO_ROOT / "plugins/security-audit/skills/security-audit", "skill",
    REPO_ROOT / "security-audit-skill",
    REPO_ROOT,
    REPO_ROOT.parent / "security-audit-skill",
)


def _is_skill_dir(path: Path) -> bool:
    return (path / "scripts" / "findings_to_outputs.py").is_file()


def resolve_skill_dir() -> Path:
    override = os.environ.get("SKILL_DIR")
    if override:
        path = Path(override).expanduser().resolve()
        if not _is_skill_dir(path):
            raise RuntimeError(
                f"SKILL_DIR={override} does not look like the skill: no "
                f"{path / 'scripts' / 'findings_to_outputs.py'}")
        return path
    for candidate in _SKILL_CANDIDATES:
        if _is_skill_dir(candidate):
            return candidate.resolve()
    raise RuntimeError(
        "Could not find the security-audit skill. Set SKILL_DIR to the directory "
        "holding SKILL.md and scripts/, or place the skill at one of: "
        + ", ".join(str(c) for c in _SKILL_CANDIDATES))


SKILL_DIR = resolve_skill_dir()
SCRIPTS_DIR = SKILL_DIR / "scripts"
PY_SCRIPTS = sorted(p for p in SCRIPTS_DIR.glob("*.py"))
SH_SCRIPTS = sorted(p for p in SCRIPTS_DIR.glob("*.sh"))

_MODULES: dict = {}


def script_path(name: str) -> Path:
    path = SCRIPTS_DIR / name
    if not path.is_file():
        raise FileNotFoundError(f"no such script: {path}")
    return path


def load_script(name: str):
    """Import a script as a module. Cached -- these are import-time-cheap but not free."""
    if name in _MODULES:
        return _MODULES[name]
    path = script_path(name)
    spec = importlib.util.spec_from_file_location(f"skill_{path.stem}", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    _MODULES[name] = module
    return module


def run_script(name, *args, cwd=None, env=None, timeout=180):
    """Run a script exactly as the orchestrator does, and return the CompletedProcess."""
    environ = dict(os.environ)
    if env:
        environ.update({k: v for k, v in env.items() if v is not None})
        for key, value in env.items():
            if value is None:
                environ.pop(key, None)
    return subprocess.run(
        [sys.executable, str(script_path(name))] + [str(a) for a in args],
        cwd=str(cwd) if cwd else None, env=environ,
        capture_output=True, text=True, timeout=timeout)


try:
    import yaml as _yaml  # noqa: F401
    PYYAML_AVAILABLE = True
except ImportError:
    PYYAML_AVAILABLE = False


@contextlib.contextmanager
def pyyaml_blocked():
    """Make `import yaml` raise ImportError for code running in this process.

    Every YAML file this skill reads has two parsers -- PyYAML where it happens to be
    installed, and a small built-in reader otherwise, because the skill has no install
    step. Most CI runners take the second path, so it has to be exercised on a machine
    where PyYAML is present.
    """
    sentinel = object()
    saved = sys.modules.get("yaml", sentinel)
    sys.modules["yaml"] = None
    try:
        yield
    finally:
        if saved is sentinel:
            sys.modules.pop("yaml", None)
        else:
            sys.modules["yaml"] = saved


def pyyaml_blocked_env(tmp: Path) -> dict:
    """The same, for a subprocess: a `yaml` module on the path that refuses to load."""
    stub_dir = Path(tmp) / "no-pyyaml"
    stub_dir.mkdir(exist_ok=True)
    (stub_dir / "yaml.py").write_text(
        'raise ImportError("PyYAML is not installed in this environment")\n',
        encoding="utf-8")
    existing = os.environ.get("PYTHONPATH")
    return {"PYTHONPATH": str(stub_dir) + (os.pathsep + existing if existing else "")}


def read_json(path: Path):
    return json.loads(Path(path).read_text(encoding="utf-8"))


def write_json(path: Path, payload) -> Path:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    return path


def read_csv_rows(path: Path):
    import csv
    with Path(path).open(newline="", encoding="utf-8") as fh:
        return list(csv.DictReader(fh))


# --------------------------------------------------------------------------- findings

#: The smallest finding that passes every rule in findings_to_outputs.py against
#: fixtures/repo_tree. Tests break exactly one thing at a time out of this, so a
#: failure names the rule that fired rather than the eleven that did not.
BASE_FINDING = {
    "id": "F-001",
    "fingerprint": "a01|src/handlers.py|get_user|missing-object-ownership-check",
    "title": "User detail handler returns any caller's record",
    "category": "A01:2025 Broken Access Control",
    "extra_categories": [],
    "asvs": {"chapter": "V8", "chapter_name": "Authorization",
             "requirement_id": None, "id_verified": False},
    "cwe": "CWE-639",
    "cwe_verified": True,
    "evidence_confidence": "High",
    "evidence_confidence_reason": "Handler read and traced; the fetch is keyed on the request argument alone.",
    "claim_confidence": "Medium",
    "claim_confidence_reason": "The handler is unambiguous, but the claim assumes the gateway applies its own object filter.",
    "depends_on_hypotheses": [],
    "description": "The handler fetches the row keyed by the id in the query string and returns it to the caller.",
    "negative_claim_scope": None,
    "exploit_path": "An authenticated caller edits the id in the URL and reads another account.",
    "exploit_path_constructible": True,
    "preconditions": "Any authenticated caller",
    "impact": "Any authenticated caller reads any other caller's record.",
    "scoring_basis": "cvss",
    "cvss_v4": {"vector": "CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N",
                "base_score": 8.7, "reasoning": "Network reachable, low privilege, high confidentiality impact."},
    "severity_rationale": None,
    "epss": None,
    "context": {"reachability": "authenticated", "exposure": "internet",
                "data_sensitivity": "high", "compensating_controls": "none identified"},
    "band": "P1",
    "band_justification": "Any authenticated caller reads any record, and the handler is the only reader.",
    "root_cause_id": "missing-authorisation-layer",
    "remediation": "Filter the fetch by the caller id resolved from the session, the way check_rate_limit resolves it.",
    "fix_effort": "S",
    "verification": "Request another account's id and expect a 403.",
    "evidence": [{"path": "src/handlers.py", "start_line": 11, "end_line": 13,
                  "symbol": "get_user", "note": "fetch keyed on request input"}],
}


def finding(**overrides) -> dict:
    """A valid finding with `overrides` applied at the top level."""
    out = copy.deepcopy(BASE_FINDING)
    out.update(copy.deepcopy(overrides))
    return out


def findings_doc(findings=None, **overrides) -> dict:
    doc = {
        "schema_version": "2.0",
        "generated": "2026-08-20T09:00:00Z",
        "findings": [finding()] if findings is None else copy.deepcopy(findings),
        "sound_controls": [{"area": "V7 Session Management",
                            "note": "Rotation on privilege change is implemented."}],
        "unverified_hypotheses": [],
        "withdrawn": [],
    }
    doc.update(copy.deepcopy(overrides))
    return doc


def hypothesis(hid="H-001", **overrides) -> dict:
    out = {"id": hid,
           "hypothesis": "The gateway applies an object-level filter before the handler runs.",
           "why_unverifiable": "The gateway configuration is not in this repository.",
           "how_to_resolve": "Read the gateway policy in the platform console."}
    out.update(overrides)
    return out


def withdrawal(fid="F-019", **overrides) -> dict:
    out = {
        "id": fid,
        "claim": "Only 4 of 9 writers validate the body before persisting it.",
        "rebuttal": "The other five validate inside the shared writer they all call.",
        "raised_by": "repository owner, during review of 04-findings.md",
        "original_evidence": [{"path": "src/handlers.py", "start_line": 16, "end_line": 18,
                               "symbol": "update_user", "note": "no validation at this level"}],
        "rebuttal_evidence": [{"path": "src/handlers.py", "start_line": 6, "end_line": 8,
                               "symbol": "check_rate_limit", "note": "the shared guard the writers call"}],
    }
    out.update(copy.deepcopy(overrides))
    return out


class SkillTestCase(unittest.TestCase):
    """Temp-directory fixtures. Nothing in this suite writes outside `self.tmp`."""

    RUN = "2026-08-20"
    PREVIOUS_RUN = "2026-08-19"

    def setUp(self):
        holder = tempfile.TemporaryDirectory(prefix="security-audit-tests-")
        self.addCleanup(holder.cleanup)
        self.tmp = Path(holder.name)

    # -- repository fixtures ------------------------------------------------
    def make_repo(self, with_tree=True, run=None, extra_files=None) -> Path:
        """A repository with security-audit/<run>/ in it, laid out as the skill expects.

        Returns the repo root. `self.run_dir` is the run directory, which is what
        every script is pointed at.
        """
        import shutil
        repo = self.tmp / "repo"
        (repo / "security-audit").mkdir(parents=True, exist_ok=True)
        if with_tree:
            for src in REPO_TREE.rglob("*"):
                if src.is_file():
                    dest = repo / src.relative_to(REPO_TREE)
                    dest.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copyfile(src, dest)
        for rel, text in (extra_files or {}).items():
            dest = repo / rel
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_text(text, encoding="utf-8")
        self.repo = repo
        self.run_dir = repo / "security-audit" / (run or self.RUN)
        self.run_dir.mkdir(parents=True, exist_ok=True)
        return repo

    def previous_run(self, doc, name=None, metadata=None) -> Path:
        """Write a previous run beside this one. Returns its directory."""
        prev = self.repo / "security-audit" / (name or self.PREVIOUS_RUN)
        prev.mkdir(parents=True, exist_ok=True)
        write_json(prev / "findings.json", doc)
        if metadata is not None:
            write_json(prev / "run-metadata.json", metadata)
        return prev

    def write_findings(self, doc, run_dir=None) -> Path:
        return write_json((run_dir or self.run_dir) / "findings.json", doc)

    def write_metadata(self, run_dir=None, **fields) -> Path:
        meta = {"skill": "security-audit", "skill_version": "2.4.0", "mode": "full"}
        meta.update(fields)
        return write_json((run_dir or self.run_dir) / "run-metadata.json", meta)

    # -- assertions ---------------------------------------------------------
    def assertScriptFailed(self, result, snippet, code=1):
        self.assertEqual(
            result.returncode, code,
            f"expected exit {code}\nSTDOUT:\n{result.stdout}\nSTDERR:\n{result.stderr}")
        self.assertIn(snippet, result.stderr + result.stdout)

    def assertScriptOk(self, result):
        self.assertEqual(
            result.returncode, 0,
            f"expected exit 0\nSTDOUT:\n{result.stdout}\nSTDERR:\n{result.stderr}")

    def assertErrorMentions(self, result, snippet):
        """The run failed, and the message that names `snippet` is an error, not a warning."""
        self.assertScriptFailed(result, snippet)
        line = self._line_with(result.stderr, snippet)
        self.assertNotIn("WARNING", line,
                         f"expected an error but this is a warning:\n{line}")

    def assertWarningMentions(self, result, snippet):
        """The run succeeded, and `snippet` was reported as a warning."""
        self.assertScriptOk(result)
        line = self._line_with(result.stderr, snippet)
        self.assertIn("WARNING", line,
                      f"expected a warning but this line is an error:\n{line}")

    def assertNoDerivedOutputs(self, run_dir=None):
        run_dir = run_dir or self.run_dir
        for name in ("findings.csv", "evidence.csv", "findings.sarif"):
            self.assertFalse((run_dir / name).exists(),
                             f"{name} was written despite a validation failure")

    def _line_with(self, text, snippet):
        for line in text.splitlines():
            if snippet in line:
                return line
        raise AssertionError(f"no line containing {snippet!r} in:\n{text}")


def main_module_report() -> str:
    return (f"SKILL_DIR   {SKILL_DIR}\n"
            f"scripts     {', '.join(p.name for p in PY_SCRIPTS + SH_SCRIPTS)}\n"
            f"python      {sys.version.split()[0]}\n"
            f"fixtures    {FIXTURES}")


if __name__ == "__main__":
    # `--skill-dir` is what run_tests.sh calls, so the shell and the Python half of the
    # suite always agree on which skill they are testing.
    print(SKILL_DIR if "--skill-dir" in sys.argv else main_module_report())
