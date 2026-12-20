#!/usr/bin/env python3
"""Decide, before anything is created, whether this audit can run here at all.

Runs first, every time: on a fresh run, on a resumed run, and on a run restarted after
an interruption. It creates nothing in the repository. It prints one JSON object on
stdout and a plain-language summary on stderr, and its exit status is the decision.

Why it exists -- the 2026-10-15 run against BYO-CISO, which failed in five separate ways
before any review work started, none of which the skill noticed:

  1. WRONG PLACE. The run was started from the Windows Claude app, so its shell was Git
     Bash. All seven scanners were installed in WSL and working there. Git Bash cannot
     see WSL's filesystem or execute a Linux binary, so the probe recorded zero of
     seven -- and the audit carried on by hand. The 2026-08 runs had already lost a day
     to exactly this; detect_tools.sh even asked WSL and found every tool, then dropped
     the answer.
  2. STALE RESULT REUSED. A later session, correctly in WSL, found that run's
     tools-detected.json and resumed from it. "Zero of seven" was carried into a shell
     where all seven were on PATH. Nothing compared where the file was written with
     where it was being read.
  3. STALE CODE. The run that finally completed audited a checkout one merged pull
     request behind GitHub, so the newest code -- an admin dashboard -- was never
     reviewed. Nothing compared the checkout with its remote.
  4. NO SKILL, SO SOMETHING ELSE. A cloud session asked to run this skill could not find
     it and performed a manual review instead, which the operator then had to cancel.
     That one is enforced in SKILL.md and in the consuming repository, because a skill
     that is not loaded cannot stop anything; this script is what SKILL.md runs to
     prove the skill's own files are present and runnable.
  5. RESULTS NEVER PUBLISHED. The report stayed on the machine. Publishing needs the
     repository's visibility, which is decided here, before the run, so that a public
     repository is known not to be a publish target before a report full of unfixed
     weaknesses exists.

So every check below is a STOP, not a warning, unless it says otherwise. The operator's
instruction after that run was explicit: stop rather than guess, and stop rather than
carry on with no scanners. A run that stops in ten seconds with the reason is cheap; a
run that completes thin, in the wrong place, against old code, costs an afternoon and is
then distrusted.

Exit codes:
    0  ready -- every check passed, or only warnings remain
    3  stop -- at least one check failed; `stops` names each one with its fix
    2  bad arguments
   70  internal error -- a defect in this script, not a finding about the repository;
       the message on stderr says so and the run stops
  130  interrupted (Ctrl-C)

Usage:
    python3 preflight.py                       # check the repository containing cwd
    python3 preflight.py --root <repo>
    python3 preflight.py --allow-missing trivy,checkov   # only on the operator's word
    python3 preflight.py --allow-stale         # only on the operator's word
    python3 preflight.py --no-network          # skip the remote and visibility checks
"""
from __future__ import annotations

import argparse
import getpass
import json
import os
import platform
import re
import shutil
import socket
import subprocess
import sys
import traceback
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path

SKILL_DIR = Path(__file__).resolve().parent.parent

# The files a run cannot proceed without. A partial copy of the skill -- a zip
# extracted without scripts/, a sync that stopped half way -- otherwise fails twenty
# minutes in, after the inventory has been paid for.
REQUIRED_SKILL_FILES = (
    "SKILL.md", "VERSION.txt",
    "scripts/init_review.py", "scripts/check_versions.py", "scripts/fetch_asvs.py",
    "scripts/detect_tools.sh", "scripts/plan_run.py", "scripts/findings_to_outputs.py",
    "scripts/compare_runs.py", "scripts/linear_payloads.py",
    "scripts/detect_stack.py", "scripts/progress.py",
    "references/standards.md", "references/orchestration.md",
)

# Every scanner detect_tools.sh runs, with the manifest that makes it applicable (None
# means always) and the command that proves it executes. The list must stay in step
# with detect_tools.sh; test_preflight pins that.
#
# "Runs" is the exit status of the version command, not its output: semgrep 1.173
# prints nothing for --version on some installs and is perfectly healthy.
#
# The manifest is the file the tool actually reads, at the repository root, which is the
# only place these tools look. npm audit and cargo audit read the lockfile, not
# package.json or Cargo.toml: npm audit without one writes an ENOLOCK error, and requiring
# it there stopped runs for a scan that could not happen. pip-audit is pointed at
# requirements.txt; a pyproject.toml alone is not a pinned list it can check without
# installing, and Python lockfiles are osv-scanner's. yarn, pnpm and bun lockfiles are
# osv-scanner's too.
TOOLS = (
    # name,          executable,     manifests,                                  version args
    ("semgrep",      "semgrep",      None,                                       ["--version"]),
    ("gitleaks",     "gitleaks",     None,                                       ["version"]),
    ("trufflehog",   "trufflehog",   None,                                       ["--version"]),
    ("osv-scanner",  "osv-scanner",  None,                                       ["--version"]),
    ("trivy",        "trivy",        None,                                       ["--version"]),
    ("checkov",      "checkov",      None,                                       ["--version"]),
    ("npm audit",    "npm",          ("package-lock.json", "npm-shrinkwrap.json"), ["--version"]),
    ("pip-audit",    "pip-audit",    ("requirements.txt",),                      ["--version"]),
    ("govulncheck",  "govulncheck",  ("go.mod",),                                ["-version"]),
    ("cargo audit",  "cargo-audit",  ("Cargo.lock",),                            ["--version"]),
    ("bundler-audit", "bundle-audit", ("Gemfile.lock",),                         ["version"]),
)

# Every lockfile that pins a package.json's dependency versions. Without one, the versions
# are ranges: npm audit does not apply and osv-scanner has nothing resolved to check.
JS_LOCKFILES = ("package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml",
                "bun.lockb", "bun.lock")

# Directories never worth reporting manifests from: installed or vendored third-party
# trees, and git's own store.
SKIP_DIRS = frozenset({"node_modules", "vendor", ".git"})
WALK_FILE_LIMIT = 50000
SUBDIR_MANIFESTS_SHOWN = 10

# Hosts a scanner cannot do its job without. Each one, refused, produced a scan that
# looked clean in a cloud session on 2026-10-16: osv-scanner wrote {"results": []} for
# 344 packages it never checked, and semgrep --config=auto fetched no rules. Checked
# here so the run stops in seconds with the domains to allow, rather than after the
# probe. trivy's database host is checked too, though it was reachable that day.
TOOL_HOSTS = {
    "semgrep": ("semgrep.dev",),
    "osv-scanner": ("api.osv.dev",),
    "trivy": ("mirror.gcr.io",),
}

GITHUB_REMOTE = re.compile(
    r"(?:github\.com[:/]|/git/)(?P<owner>[A-Za-z0-9_.\-]+)/(?P<repo>[A-Za-z0-9_.\-]+?)"
    r"(?:\.git)?/?$")

COMMENT = re.compile(r"(?:^|\s)#.*$")


# --- environment -------------------------------------------------------------

def detect_environment() -> dict:
    """Name the kind of shell this is, because on Windows it decides whether the
    scanners can be reached at all.

    `cloud` is a Claude Code cloud session (a managed Linux container). It is a valid
    place to run, provided its environment installed the scanners -- which the tool
    check below decides, not this function.
    """
    system = platform.system()
    if system == "Windows" or os.environ.get("MSYSTEM"):
        kind = "git-bash" if os.environ.get("MSYSTEM") else "windows"
    elif system.startswith("CYGWIN"):
        kind = "cygwin"
    elif system == "Linux":
        try:
            version = Path("/proc/version").read_text(encoding="utf-8", errors="replace")
        except OSError:
            version = ""
        if re.search(r"microsoft|wsl", version, re.I):
            kind = "wsl"
        elif os.environ.get("CLAUDE_CODE_REMOTE") == "true":
            kind = "cloud"
        else:
            kind = "linux"
    elif system == "Darwin":
        kind = "macos"
    else:
        kind = "unknown"
    return {
        "kind": kind,
        "hostname": socket.gethostname(),
        "user": current_user(),
        "home": str(Path.home()),
        "python": platform.python_version(),
        "cwd": os.getcwd(),
    }


def current_user() -> str:
    try:
        return getpass.getuser()
    except (KeyError, OSError):
        return os.environ.get("USER") or os.environ.get("USERNAME") or ""


def wsl_has(executable: str) -> bool:
    """From a Windows shell, ask WSL whether it has a tool. Login shell, because nvm
    and pipx put themselves on PATH from a profile a non-interactive shell skips."""
    wsl = shutil.which("wsl.exe") or shutil.which("wsl")
    if not wsl:
        return False
    try:
        r = subprocess.run([wsl, "-e", "bash", "-lc", f"command -v {executable}"],
                           capture_output=True, text=True, timeout=30)
    except (OSError, subprocess.SubprocessError):
        return False
    return r.returncode == 0 and bool(r.stdout.strip())


# --- repository --------------------------------------------------------------

def git(root: Path, *args: str, timeout: int = 60) -> subprocess.CompletedProcess:
    return subprocess.run(["git", "-C", str(root), *args], capture_output=True,
                          text=True, timeout=timeout)


def inspect_repo(root: Path, network: bool) -> dict:
    info: dict = {"root": str(root), "is_git": False}
    try:
        top = git(root, "rev-parse", "--show-toplevel")
    except (OSError, subprocess.SubprocessError):
        return info
    if top.returncode != 0:
        return info
    info["is_git"] = True
    info["root"] = top.stdout.strip()
    info["sha"] = git(root, "rev-parse", "HEAD").stdout.strip()
    info["branch"] = git(root, "rev-parse", "--abbrev-ref", "HEAD").stdout.strip()
    info["dirty"] = bool(git(root, "status", "--porcelain").stdout.strip())
    remote = git(root, "remote", "get-url", "origin")
    info["remote"] = redact_url(remote.stdout.strip()) if remote.returncode == 0 else None
    m = GITHUB_REMOTE.search(remote.stdout.strip()) if remote.returncode == 0 else None
    info["github"] = f"{m.group('owner')}/{m.group('repo')}" if m else None

    info["default_branch"] = None
    info["behind_default"] = None
    info["remote_check"] = "skipped"
    if not network or not info["remote"]:
        return info
    try:
        fetch = git(root, "fetch", "--quiet", "origin", timeout=120)
    except (OSError, subprocess.SubprocessError):
        fetch = None
    if fetch is None or fetch.returncode != 0:
        info["remote_check"] = "fetch-failed"
        return info
    head = git(root, "symbolic-ref", "--short", "refs/remotes/origin/HEAD")
    default = head.stdout.strip().split("/", 1)[-1] if head.returncode == 0 else None
    if not default:
        for candidate in ("main", "master"):
            if git(root, "rev-parse", "--verify", "--quiet",
                   f"refs/remotes/origin/{candidate}").returncode == 0:
                default = candidate
                break
    info["default_branch"] = default
    if default:
        behind = git(root, "rev-list", "--count", f"HEAD..origin/{default}")
        if behind.returncode == 0 and behind.stdout.strip().isdigit():
            info["behind_default"] = int(behind.stdout.strip())
            info["remote_check"] = "ok"
    return info


def redact_url(url: str) -> str:
    """A remote can carry a token as userinfo. It never reaches the output."""
    return re.sub(r"//[^/@]+@", "//<redacted>@", url)


def repo_visibility(github: str | None, network: bool) -> dict:
    """public, private, or unknown -- and how that was established.

    `gh` first, because it is authenticated and answers for private repositories. The
    anonymous API second: a 200 states the visibility outright, and a 404 means private
    OR absent, which is reported as such rather than rounded to private. Anything else
    is unknown, and SKILL.md requires the orchestrator to settle unknown with its own
    GitHub tooling before it pushes anything.
    """
    if not github:
        return {"visibility": "unknown", "source": "no GitHub remote"}
    if not network:
        return {"visibility": "unknown", "source": "network checks skipped"}
    gh = shutil.which("gh")
    if gh:
        try:
            r = subprocess.run([gh, "api", f"repos/{github}", "--jq", ".visibility"],
                               capture_output=True, text=True, timeout=30)
            vis = r.stdout.strip().lower()
            if r.returncode == 0 and vis in ("public", "private", "internal"):
                return {"visibility": "public" if vis == "public" else "private",
                        "source": "gh api"}
        except (OSError, subprocess.SubprocessError):
            pass
    try:
        req = urllib.request.Request(f"https://api.github.com/repos/{github}",
                                     headers={"Accept": "application/vnd.github+json",
                                              "User-Agent": "security-audit-preflight"})
        with urllib.request.urlopen(req, timeout=20) as resp:
            doc = json.loads(resp.read().decode("utf-8"))
        return {"visibility": "private" if doc.get("private") else "public",
                "source": "anonymous GitHub API"}
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            return {"visibility": "private-or-missing",
                    "source": "anonymous GitHub API returned 404"}
        return {"visibility": "unknown", "source": f"GitHub API HTTP {exc.code}"}
    except (OSError, ValueError):
        return {"visibility": "unknown", "source": "GitHub API unreachable"}


# --- configuration -----------------------------------------------------------

def inline_list(value) -> list[str]:
    if isinstance(value, list):
        return [str(v).strip() for v in value if str(v).strip()]
    text = str(value or "").strip()
    if text.startswith("[") and text.endswith("]"):
        text = text[1:-1]
    return [v.strip().strip("'\"") for v in text.split(",") if v.strip().strip("'\"")]


def read_config(root: Path) -> dict:
    """The two settings this script needs from security-audit/config.yml, read with
    the same shallow parser rules as linear_payloads.py so both agree on one file."""
    path = root / "security-audit" / "config.yml"
    doc: dict = {}
    error = None
    if path.is_file():
        try:
            text = path.read_text(encoding="utf-8")
        except UnicodeDecodeError as exc:
            # A traceback here used to be the whole output: the run died with no stop
            # code and nothing for the operator to act on.
            text = ""
            error = (f"{path} is not valid UTF-8 (byte 0x{exc.object[exc.start]:02x} "
                     f"at offset {exc.start}).")
        try:
            import yaml  # type: ignore
        except ImportError:
            yaml = None
        if error:
            pass
        elif yaml is not None:
            try:
                loaded = yaml.safe_load(text) or {}
            except yaml.YAMLError as exc:
                loaded = {}
                error = f"{path} is not valid YAML: {yaml_error_text(exc)}"
            if isinstance(loaded, dict):
                doc = loaded
            elif not error:
                error = (f"{path} must be a mapping of settings at the top level, "
                         f"not a {type(loaded).__name__}.")
        else:
            section = None
            for raw in text.splitlines():
                line = COMMENT.sub("", raw).rstrip()
                m = re.match(r"^(\s*)([A-Za-z0-9_\-]+):\s*(.*)$", line)
                if not m:
                    continue
                indent, key, val = len(m.group(1)), m.group(2), m.group(3).strip()
                if indent == 0:
                    section = {} if val == "" else None
                    doc[key] = section if section is not None else val
                elif section is not None:
                    section[key] = val.strip("'\"")
    connectors = doc.get("connectors") if isinstance(doc.get("connectors"), dict) else {}
    publish = doc.get("publish") if isinstance(doc.get("publish"), dict) else {}
    linear = doc.get("linear") if isinstance(doc.get("linear"), dict) else {}
    required = inline_list(connectors.get("required"))
    if str(linear.get("enabled", "")).strip().lower() in ("true", "yes", "on", "1") \
            and "linear" not in [r.lower() for r in required]:
        required.append("linear")
    mode = str(publish.get("github", "pull-request")).strip().lower() or "pull-request"
    if mode not in ("pull-request", "branch", "off"):
        mode = "pull-request"
    return {"file": str(path) if path.is_file() else None,
            "required_connectors": required, "publish_mode": mode, "error": error}


def yaml_error_text(exc) -> str:
    """PyYAML's message on one line, with the 1-based line and column when it has them."""
    problem = getattr(exc, "problem", None)
    context = getattr(exc, "context", None)
    mark = getattr(exc, "problem_mark", None) or getattr(exc, "context_mark", None)
    text = "; ".join(p for p in (context, problem) if p) or " ".join(str(exc).split())
    if mark is not None:
        text += f" (line {mark.line + 1}, column {mark.column + 1})"
    return text


# --- tools -------------------------------------------------------------------

def applicable(root: Path, manifests) -> bool:
    return manifests is None or any((root / m).exists() for m in manifests)


def probe_tool(root: Path, env_kind: str, spec) -> dict:
    name, exe, manifests, version_args = spec
    row = {"tool": name, "executable": exe,
           "applies": applicable(root, manifests), "path": None,
           "runs": False, "version": None, "problem": None, "in_wsl": None}
    if not row["applies"]:
        return row
    path = shutil.which(exe)
    row["path"] = path
    if path and env_kind == "wsl" and path.startswith("/mnt/"):
        # WSL appends the Windows PATH. A Windows npm found from WSL runs a
        # different Node against a different lockfile view; see toolchain.md,
        # "The WSL and Windows path trap".
        row["problem"] = ("resolves to a Windows program through WSL interop, "
                          "not a Linux install")
    elif path:
        try:
            r = subprocess.run([path, *version_args], capture_output=True,
                               text=True, timeout=120)
            row["runs"] = r.returncode == 0
            first = (r.stdout or r.stderr).strip().splitlines()
            row["version"] = first[0][:120] if first else None
            if not row["runs"]:
                row["problem"] = f"installed but `{exe} {' '.join(version_args)}` " \
                                 f"exited {r.returncode}"
        except (OSError, subprocess.SubprocessError) as exc:
            row["problem"] = f"installed but could not be executed ({exc.__class__.__name__})"
    else:
        row["problem"] = "not found on PATH"
        if env_kind in ("git-bash", "cygwin", "windows"):
            row["in_wsl"] = wsl_has(exe)
    return row


def probe_tools(root: Path, env_kind: str) -> list[dict]:
    """Every scanner's version probe, concurrently. Serially, eleven probes bounded at
    120 s each could hold the run for twenty minutes before it said anything; the
    slowest one now bounds the whole step. Rows stay in TOOLS order."""
    with ThreadPoolExecutor(max_workers=len(TOOLS)) as pool:
        return list(pool.map(lambda spec: probe_tool(root, env_kind, spec), TOOLS))


def reachable(host: str) -> bool:
    """Any HTTP answer at all means the host is reachable; only a refused or failed
    connection does not. Goes through HTTPS_PROXY when one is set, as the scanners do."""
    req = urllib.request.Request(f"https://{host}/", method="HEAD",
                                 headers={"User-Agent": "security-audit-preflight"})
    try:
        with urllib.request.urlopen(req, timeout=15):
            return True
    except urllib.error.HTTPError:
        return True
    except (OSError, ValueError):
        return False


def probe_network(tools: list[dict]) -> list[dict]:
    """Each scanner host, checked concurrently for the same reason as probe_tools."""
    pairs = [(t["tool"], host) for t in tools if t["applies"] and t["runs"]
             for host in TOOL_HOSTS.get(t["tool"], ())]
    if not pairs:
        return []
    with ThreadPoolExecutor(max_workers=len(pairs)) as pool:
        answers = list(pool.map(lambda pair: reachable(pair[1]), pairs))
    return [{"tool": tool, "host": host, "reachable": ok}
            for (tool, host), ok in zip(pairs, answers)]


# --- coverage ----------------------------------------------------------------

def repo_files(root: Path, is_git: bool) -> list[str]:
    """Paths relative to root, '/'-separated: tracked and untracked-but-not-ignored from
    git where possible, otherwise a bounded walk that skips third-party trees."""
    if is_git:
        try:
            r = subprocess.run(["git", "-C", str(root), "ls-files", "-z", "--cached",
                                "--others", "--exclude-standard"],
                               capture_output=True, timeout=60)
            if r.returncode == 0:
                return [p for p in r.stdout.decode("utf-8", "replace").split("\0") if p]
        except (OSError, subprocess.SubprocessError):
            pass
    found: list[str] = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
        rel = Path(dirpath).relative_to(root)
        for name in sorted(filenames):
            found.append((rel / name).as_posix())
            if len(found) >= WALK_FILE_LIMIT:
                return found
    return found


def coverage_warnings(files: list[str]) -> list[str]:
    """Coverage the scanners will not have, stated before the run rather than discovered
    in the report. Warnings, not stops: nothing here is fixed by installing a tool.

    (a) A package.json with no lockfile at or above it: versions are ranges, so npm
        audit does not apply and nothing has a resolved tree to check.
    (b) Manifests below the root. npm audit, pip-audit, govulncheck, cargo audit and
        bundler-audit read only the root's; only osv-scanner -r walks the tree.
    """
    paths = [p for p in files if not (set(p.split("/")[:-1]) & SKIP_DIRS)]
    by_dir: dict = {}
    for p in paths:
        d, _, name = p.rpartition("/")
        by_dir.setdefault(d, set()).add(name)

    def ancestors(d: str):
        while True:
            yield d
            if not d:
                return
            d = d.rpartition("/")[0]

    def shown(items: list[str]) -> str:
        more = len(items) - SUBDIR_MANIFESTS_SHOWN
        return ", ".join(items[:SUBDIR_MANIFESTS_SHOWN]) + (f", and {more} more"
                                                            if more > 0 else "")

    warnings = []
    unlocked = sorted(
        (f"{d}/package.json" if d else "package.json")
        for d, names in by_dir.items() if "package.json" in names
        and not any(by_dir.get(a, set()) & set(JS_LOCKFILES) for a in ancestors(d)))
    if unlocked:
        warnings.append(
            f"{shown(unlocked)} has no lockfile ({', '.join(JS_LOCKFILES)}), so its "
            "dependency versions are unresolved: npm audit does not apply and the "
            "dependency scanners can check only what the manifest pins. Software-"
            "composition coverage of it is limited; say so in "
            "06-coverage-and-limitations.md.")

    root_only = sorted({m for _, _, manifests, _ in TOOLS if manifests for m in manifests})
    nested = sorted(p for p in paths if "/" in p and p.rpartition("/")[2] in root_only)
    if nested:
        warnings.append(
            f"Dependency manifests below the repository root ({shown(nested)}) are not "
            "scanned by npm audit, pip-audit, govulncheck, cargo audit or bundler-audit, "
            "which read only the root. osv-scanner -r covers lockfiles recursively; "
            "anything it cannot read there is unscanned, and 06-coverage-and-"
            "limitations.md must say so.")
    return warnings


# --- decision ----------------------------------------------------------------

def decide(env: dict, repo: dict, tools: list[dict], config: dict,
           visibility: dict, allow_missing: set[str], allow_stale: bool,
           network: list[dict] | None = None) -> tuple[list, list]:
    stops, warnings = [], []

    def stop(code, problem, fix):
        stops.append({"code": code, "problem": problem, "fix": fix})

    missing_files = [f for f in REQUIRED_SKILL_FILES if not (SKILL_DIR / f).is_file()]
    if missing_files:
        stop("skill-incomplete",
             f"The skill at {SKILL_DIR} is missing {', '.join(missing_files)}.",
             "Reinstall the security-audit plugin. Do not run the audit from a partial copy.")
    if sys.version_info < (3, 9):
        stop("python-too-old", f"Python {env['python']} is older than 3.9.",
             "Run from a shell with Python 3.9 or newer.")

    if env["kind"] in ("git-bash", "cygwin", "windows"):
        in_wsl = [t["tool"] for t in tools if t.get("in_wsl")]
        detail = (f" WSL has {len(in_wsl)} of them ({', '.join(in_wsl)})." if in_wsl
                  else "")
        stop("wrong-place",
             f"This audit was started from a Windows shell ({env['kind']}). Windows "
             f"shells cannot run the Linux scanners.{detail}",
             "Start Claude Code inside WSL (open WSL, cd to the repository, run claude) "
             "and run /security-audit there.")

    if not repo.get("is_git"):
        stop("not-a-repository", f"{repo['root']} is not inside a git repository.",
             "Start the session in the root of the repository to be audited.")
    else:
        if repo.get("behind_default"):
            if allow_stale:
                warnings.append(f"The checkout is {repo['behind_default']} commit(s) "
                                f"behind origin/{repo['default_branch']}; continuing on "
                                "the operator's instruction (--allow-stale).")
            else:
                stop("stale-checkout",
                     f"The checkout is {repo['behind_default']} commit(s) behind "
                     f"origin/{repo['default_branch']}, so the newest code would not "
                     "be audited.",
                     f"Update it first (git pull), or re-run preflight with "
                     "--allow-stale only if the operator says to audit the older code.")
        if repo.get("remote_check") == "fetch-failed":
            warnings.append("Could not reach the remote, so it is unknown whether the "
                            "checkout is up to date. Say so in the report.")
        if repo.get("dirty"):
            warnings.append("The working tree has uncommitted changes; the audit "
                            "describes the tree as it is on disk, not the last commit.")

    relevant = [t for t in tools if t["applies"]]
    usable = [t for t in relevant if t["runs"]]
    unusable = [t for t in relevant if not t["runs"]]
    if relevant and not usable:
        stop("no-tools",
             f"None of the {len(relevant)} scanners this repository needs could be "
             "run here.",
             "Run the audit where the scanners are installed. To install them for a "
             "future run, outside any audit: bash "
             f"{SKILL_DIR / 'scripts' / 'setup_toolchain.sh'} --with-runtimes")
    else:
        blocking = [t for t in unusable if t["tool"] not in allow_missing
                    and "all" not in allow_missing]
        waived = [t for t in unusable if t not in blocking]
        if blocking:
            stop("tools-missing",
                 "These scanners could not be run: " + "; ".join(
                     f"{t['tool']} ({t['problem']})" for t in blocking) + ".",
                 "Install them for the next run with setup_toolchain.sh, or re-run "
                 "preflight with --allow-missing <names> only if the operator says to "
                 "proceed without them.")
        if waived:
            warnings.append("Proceeding without " + ", ".join(t["tool"] for t in waived)
                            + " on the operator's instruction; list them in "
                            "06-coverage-and-limitations.md.")

    blocked = [n for n in (network or []) if not n["reachable"]
               and n["tool"] not in allow_missing and "all" not in allow_missing]
    if blocked:
        hosts = sorted({n["host"] for n in blocked})
        where = ("the cloud environment's network settings (Allowed domains)"
                 if env["kind"] == "cloud" else "the network or proxy this machine uses")
        stop("network-blocked",
             "These scanners cannot reach the service they need, so they would report "
             "a clean result without having checked anything: " + "; ".join(
                 f"{n['tool']} needs {n['host']}" for n in blocked) + ".",
             f"Allow {', '.join(hosts)} in {where}, then start a new session.")

    if config.get("error"):
        stop("config-invalid", config["error"],
             "Correct security-audit/config.yml (assets/config.example.yml shows the "
             "format) and re-run preflight. Its settings decide required connectors and "
             "where results are published, so the run does not guess at them.")

    if config["publish_mode"] != "off":
        vis = visibility["visibility"]
        if vis == "public":
            warnings.append(f"{repo.get('github')} is PUBLIC. The results will not be "
                            "pushed: a pushed report publishes every unfixed weakness. "
                            "Ask the operator how they want the results delivered.")
        elif vis != "private":
            warnings.append(f"Repository visibility is {vis} ({visibility['source']}). "
                            "Confirm it is private with your GitHub tooling before "
                            "pushing; if it cannot be confirmed, do not push.")
    return stops, warnings


def summary_text(result: dict) -> str:
    env, repo = result["environment"], result["repository"]
    tools = [t for t in result["tools"] if t["applies"]]
    ok = [t for t in tools if t["runs"]]
    lines = [
        f"security-audit preflight: {'READY' if result['status'] == 'ready' else 'STOP'}",
        f"  place:       {env['kind']} on {env['hostname']} as {env['user'] or '?'}",
        f"  repository:  {repo['root']}"
        + (f" ({repo.get('github')}, {repo.get('branch')} @ {str(repo.get('sha'))[:7]})"
           if repo.get("is_git") else ""),
        f"  scanners:    {len(ok)} of {len(tools)} runnable"
        + (": " + ", ".join(t["tool"] for t in ok) if ok else ""),
        f"  connectors:  {', '.join(result['config']['required_connectors']) or 'none required'}",
        f"  publish:     {result['config']['publish_mode']}, repository is "
        f"{result['visibility']['visibility']}",
    ]
    for s in result["stops"]:
        lines += [f"  STOP [{s['code']}] {s['problem']}", f"       fix: {s['fix']}"]
    for w in result["warnings"]:
        lines.append(f"  warning: {w}")
    return "\n".join(lines)


def main() -> int:
    ap = argparse.ArgumentParser(description="Decide whether the audit can run here.")
    ap.add_argument("--root", default=None, help="Repository to audit (default: cwd)")
    ap.add_argument("--allow-missing", default="",
                    help="Comma-separated scanners the operator has explicitly agreed to "
                         "proceed without, or 'all'. Never set this on your own judgement.")
    ap.add_argument("--allow-stale", action="store_true",
                    help="Proceed although the checkout is behind its remote. Operator's "
                         "word only.")
    ap.add_argument("--no-network", action="store_true",
                    help="Skip the remote freshness and repository visibility checks")
    ap.add_argument("--json-out", default=None, help="Also write the JSON to this path")
    args = ap.parse_args()

    root = Path(args.root).resolve() if args.root else Path.cwd()
    if not root.is_dir():
        print(f"--root {root} is not a directory", file=sys.stderr)
        return 2
    network = not args.no_network

    env = detect_environment()
    repo = inspect_repo(root, network)
    repo_root = Path(repo["root"])
    tools = probe_tools(repo_root, env["kind"])
    config = read_config(repo_root)
    visibility = repo_visibility(repo.get("github"), network) \
        if config["publish_mode"] != "off" else {"visibility": "not-checked",
                                                 "source": "publishing is off"}
    allow = {a.strip() for a in args.allow_missing.split(",") if a.strip()}
    net = probe_network(tools) if network else []
    stops, warnings = decide(env, repo, tools, config, visibility, allow, args.allow_stale,
                             net)
    warnings += coverage_warnings(repo_files(repo_root, repo.get("is_git", False)))
    if not network:
        warnings.append("Network checks were skipped, so it is unverified that the "
                        "scanners can reach their rule sets and vulnerability databases.")

    result = {
        "generated": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "status": "stop" if stops else "ready",
        "skill_dir": str(SKILL_DIR),
        "skill_version": (SKILL_DIR / "VERSION.txt").read_text(encoding="utf-8").strip()
        if (SKILL_DIR / "VERSION.txt").is_file() else None,
        "environment": env,
        "repository": repo,
        "tools": tools,
        "config": config,
        "visibility": visibility,
        "network": net,
        "stops": stops,
        "warnings": warnings,
    }
    text = json.dumps(result, indent=2)
    print(text)
    if args.json_out:
        Path(args.json_out).write_text(text + "\n", encoding="utf-8")
    print(summary_text(result), file=sys.stderr)
    return 3 if stops else 0


def run() -> int:
    """main(), with every way out of it accounted for. An unexpected exception used to
    end the run with a bare traceback, which an orchestrator can read as a stop about
    the repository; it is now labelled as a defect in the skill. SystemExit is not
    caught: argparse's exit 2 is a deliberate answer."""
    script = Path(__file__).name
    try:
        return main()
    except KeyboardInterrupt:
        print(f"{script}: interrupted", file=sys.stderr)
        return 130
    except Exception as exc:  # noqa: BLE001 -- the point is to catch everything else
        print(f"{script}: INTERNAL ERROR ({type(exc).__name__}: {exc}). This is a defect "
              "in the security-audit skill, not a finding about the repository. Stop the "
              "run and report this message verbatim.", file=sys.stderr)
        traceback.print_exc()
        return 70


if __name__ == "__main__":
    sys.exit(run())
