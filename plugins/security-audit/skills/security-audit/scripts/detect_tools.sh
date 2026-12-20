#!/usr/bin/env bash
# Probe for security tooling already installed on this machine and run what exists.
#
# NEVER installs anything. Output is INPUT to the review, not findings -- every
# result must be confirmed in the code before it becomes a finding.
#
# Usage: bash detect_tools.sh <run_dir> [repo_root]
#
# Exit codes:
#   0  every applicable scanner ran and produced a usable result (ok, ok-nonzero-exit,
#      or ok-nothing-to-scan)
#   2  bad usage: no run directory given, the run directory could not be created, or
#      the repository root could not be entered
#   3  this is a Windows shell (Git Bash, Cygwin): the run is in the wrong place
#   4  at least one applicable scanner was absent or failed (failed, failed-network,
#      failed-timeout, failed-unpinned); the run stops unless the operator waived it
#
# Environment:
#   SECURITY_AUDIT_SCAN_TIMEOUT  seconds each scanner may run (default 900)
#
# Must run under bash 3.2, which is still /bin/bash on macOS: no associative arrays,
# no mapfile, no ${x,,}, and never "${arr[@]}" on a possibly empty array under set -u.

set -uo pipefail

if [ -z "${1:-}" ]; then
  echo "usage: detect_tools.sh <run_dir> [repo_root]" >&2
  exit 2
fi
RUN_DIR="$1"
REPO_ROOT="${2:-$(git rev-parse --show-toplevel 2>/dev/null || pwd)}"
OUT="$RUN_DIR/tool-output"
if ! mkdir -p "$OUT"; then
  echo "detect_tools.sh: cannot create $OUT; nothing was scanned." >&2
  exit 2
fi

# The audit's own output directory is excluded from SCANNING, not from analysis.
# Repositories that commit their reviews accumulate it -- 48 files and 1.9 MB after a
# single run of this skill -- and it quotes vulnerable code verbatim alongside redacted
# example credentials. A scanner pointed at it reports last run's report: semgrep matches
# the quoted sinks, the secret scanners match the example credentials, and the operator
# spends the triage budget on findings about the findings.
#
# The exclusion is by PATH only. No rule is disabled anywhere, so nothing these tools
# would have found in the application is lost. See references/orchestration.md, "Read
# scope versus analysis scope" -- the same distinction, applied to the tools.
AUDIT_DIR="security-audit"

# Resolved before the cd below, so the remediation pointer stays valid whatever the repo root is.
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SETUP_SCRIPT="$SCRIPT_DIR/setup_toolchain.sh"

# Which shell this is running in, because on Windows that decides whether the tools
# are reachable at all.
#
# This exists because of a full day lost to it. The operator provisioned all six
# scanners into WSL Ubuntu and they worked when tested there. Every subsequent audit
# then reported ZERO OF SEVEN DETECTED, because the session was running in Git Bash --
# a different filesystem root, a different $HOME, and unable to execute a Linux ELF
# binary even if the path resolved. The bare zero was true and useless: it looks
# identical to "nothing was ever installed", so the obvious response is to install
# them again, in the same place, to the same effect.
#
# A count is not a diagnosis. Where the shell is a Windows one and a tool is missing,
# ask WSL whether it has it, and report the difference.
detect_environment() {
  case "$(uname -s 2>/dev/null || echo unknown)" in
    MINGW*|MSYS*)  SHELL_ENV="git-bash"  ;;
    CYGWIN*)       SHELL_ENV="cygwin"    ;;
    Linux*)
      # WSL reports Linux. Distinguish it, because "you are already in WSL" and
      # "you are in Git Bash and the tools are in WSL" need opposite advice.
      if grep -qiE "microsoft|wsl" /proc/version 2>/dev/null; then
        SHELL_ENV="wsl"
      elif [ "${CLAUDE_CODE_REMOTE:-}" = "true" ]; then
        # A Claude Code cloud session: a managed Linux container, valid wherever its
        # environment installed the scanners.
        SHELL_ENV="cloud"
      else
        SHELL_ENV="linux"
      fi ;;
    Darwin*)       SHELL_ENV="macos"     ;;
    *)             SHELL_ENV="unknown"   ;;
  esac
}

# Ask WSL whether an absent tool exists there. Login shell, because nvm, pipx and the
# rest put themselves on PATH from a profile that a non-interactive shell never reads --
# which is its own way of reporting a tool absent that is sitting on disk.
wsl_has() {
  command -v wsl.exe >/dev/null 2>&1 || return 1
  wsl.exe -e bash -lc "command -v $1" >/dev/null 2>&1
}

detect_environment
elsewhere=()

# Where this probe ran, written into tools-detected.json. A result is only true of the
# machine and shell that produced it. On 2026-10-15 a run started in Git Bash wrote
# "zero of seven", and a later session in WSL -- where all seven were on PATH -- found
# that file and resumed from it. plan_run.py now compares this block with the shell it
# is running in and refuses a file written somewhere else.
PROBE_HOST="$(hostname 2>/dev/null || uname -n 2>/dev/null || echo unknown)"
PROBE_USER="$(id -un 2>/dev/null || echo "${USER:-unknown}")"

detected=()
absent=()
failed_notes=()
info_notes=()

have() { command -v "$1" >/dev/null 2>&1; }

record() { # name, status, artifact
  detected+=("{\"tool\":\"$1\",\"status\":\"$2\",\"artifact\":\"$3\"}")
}

note_absent() {
  absent+=("\"$1\"")
  # On a Windows shell, "absent" is ambiguous until WSL has been asked. Probing only
  # here keeps it off the path of every run on a real Linux host.
  case "$SHELL_ENV" in
    git-bash|cygwin)
      if wsl_has "$1"; then elsewhere+=("\"$1\""); fi ;;
  esac
}

# A relative RUN_DIR has to survive the cd below.
case "$RUN_DIR" in /*) ;; *) RUN_DIR="$(pwd)/$RUN_DIR"; OUT="$RUN_DIR/tool-output" ;; esac

if ! cd "$REPO_ROOT" 2>/dev/null; then
  # This used to be a bare `exit 1` with no message, which the orchestrator could not
  # tell apart from a scanner failure and the operator could not act on.
  echo "detect_tools.sh: cannot enter the repository root '$REPO_ROOT' (missing or not" \
       "readable). Nothing was scanned. Pass the repository root as the second argument." >&2
  exit 2
fi

# A time limit for each scanner, portably. macOS has no `timeout`: every scanner was
# invoked as `timeout 900 <scanner>`, so on a Mac each one "ran" and exited 127 with no
# output, and the probe reported every installed tool as failed. Coreutils from Homebrew
# installs it as `gtimeout`; perl ships with macOS and can do the same with alarm().
# With none of them the scanners run unbounded, and the run says so.
SCAN_TIMEOUT="${SECURITY_AUDIT_SCAN_TIMEOUT:-900}"
case "$SCAN_TIMEOUT" in ''|*[!0-9]*) SCAN_TIMEOUT=900 ;; esac
if command -v timeout >/dev/null 2>&1; then TIMEOUT_KIND="timeout"
elif command -v gtimeout >/dev/null 2>&1; then TIMEOUT_KIND="gtimeout"
elif command -v perl >/dev/null 2>&1; then TIMEOUT_KIND="perl"
else
  TIMEOUT_KIND="none"
  echo "note: no timeout, gtimeout or perl on PATH; scanners will run without a time limit." >&2
fi

# The perl fallback mirrors coreutils: the command runs in its own process group so a
# scanner's children die with it, and expiry exits 124, which run_tool reads as a timeout.
PERL_TIMEOUT='
my $secs = shift @ARGV;
my $pid = fork();
die "fork: $!\n" unless defined $pid;
if ($pid == 0) {
  setpgrp(0, 0);
  exec { $ARGV[0] } @ARGV or do { print STDERR "$ARGV[0]: $!\n"; exit 127 };
}
$SIG{ALRM} = sub { kill "TERM", -$pid, $pid; sleep 2; kill "KILL", -$pid, $pid; exit 124 };
alarm $secs;
waitpid($pid, 0);
alarm 0;
my $st = $?;
exit(($st & 127) ? 128 + ($st & 127) : $st >> 8);
'

with_timeout() { # seconds, command...
  local secs="$1"; shift
  case "$TIMEOUT_KIND" in
    timeout)  timeout "$secs" "$@" ;;
    gtimeout) gtimeout "$secs" "$@" ;;
    perl)     perl -e "$PERL_TIMEOUT" "$secs" "$@" ;;
    *)        "$@" ;;
  esac
}

# A scanner that cannot reach its rule set or vulnerability database often still exits
# with valid, EMPTY output. In a cloud session on 2026-10-16 osv-scanner was refused
# api.osv.dev, wrote {"results": []} and exited 1 -- which read as "ok-nonzero-exit",
# that is, a clean dependency scan of 344 packages that never happened. semgrep was
# refused semgrep.dev for --config=auto in the same run. A network refusal in stderr
# therefore overrides the exit status: the tool did not do its job, whatever it printed.
NETWORK_FAILURE='403 Forbidden|Tunnel connection failed|[Mm]ax retries exceeded|[Cc]onnection refused|[Cc]ould not resolve|[Nn]etwork is unreachable|[Nn]o such host|TLS handshake timeout|i/o timeout|request failed: (Post|Get) '

# Hosts a scanner contacts for something other than its scan. checkov fetches Prisma
# Cloud's guideline-ID mapping and carries on without it; semgrep sends metrics. A refusal
# naming only these is not a failed scan, and treating it as one stops a healthy run.
BENIGN_HOSTS='(^|\.)prismacloud\.io$|(^|\.)bridgecrew\.cloud$|^metrics\.semgrep\.dev$'

network_hosts() { # stderr file -> the hosts it names, one per line, benign ones removed
  grep -oE 'https?://[A-Za-z0-9.-]+' "$1" 2>/dev/null | sed -E 's#https?://##' \
    | sort -u | grep -vE "$BENIGN_HOSTS"
}

network_failed() { # stderr file -> true if a refusal stopped the scan itself
  grep -qE "$NETWORK_FAILURE" "$1" 2>/dev/null || return 1
  # A refusal that names no host at all is counted: there is nothing to show it was benign.
  grep -qE 'https?://' "$1" 2>/dev/null || return 0
  [ -n "$(network_hosts "$1")" ]
}

# True if npm audit's JSON is an error report rather than an audit. Without a lockfile
# npm writes {"error": {"code": "ENOLOCK", ...}} and exits 1 -- non-empty output and a
# non-zero exit, which read as ok-nonzero-exit: a clean scan that never happened. Matches
# a top-level "error" object only (npm pretty-prints with two-space indent; compact
# output starts with {"error":), not a key nested inside a vulnerability entry.
npm_audit_error() { # artifact -> prints the error code, true if it is an error report
  grep -qE '^[{[:space:]]{0,3}"error"[[:space:]]*:[[:space:]]*\{' "$1" 2>/dev/null || return 1
  grep -oE '"code"[[:space:]]*:[[:space:]]*"[^"]*"' "$1" | head -1 | sed -E 's/.*"([^"]*)"$/\1/'
  return 0
}

fail_tool() { # name, status, artifact, note
  record "$1" "$2" "$3"
  failed_notes+=("$1: $4")
}

run_tool() { # name, artifact, command...
  local name="$1" artifact="$2"; shift 2
  local err="$OUT/${artifact%.*}.stderr" rc=0 code
  echo "==> $name" >&2
  with_timeout "$SCAN_TIMEOUT" "$@" >"$OUT/$artifact" 2>"$err" || rc=$?
  if network_failed "$err"; then
    fail_tool "$name" "failed-network" "$artifact" \
      "could not reach $(network_hosts "$err" | paste -sd, - || true) (see ${err##*/})"
    return
  fi
  if [ "$rc" -eq 124 ]; then
    fail_tool "$name" "failed-timeout" "$artifact" "timed out after ${SCAN_TIMEOUT}s"
    return
  fi

  # Exit statuses that mean something particular for one scanner. Each is checked
  # before the generic rule, which treats non-zero with output as "found something".
  case "$name" in
    semgrep)
      # semgrep exits 0 when it has findings unless --error is given, which it is not
      # here (`semgrep scan --help`, 1.x: "--error  Exit 1 if there are findings"). Any
      # non-zero status is therefore an error -- a bad rule, a parse failure, a crash --
      # and its partial JSON is not a scan result.
      if [ "$rc" -ne 0 ]; then
        fail_tool "$name" "failed" "$artifact" \
          "exited $rc; without --error semgrep exits 0 even with findings, so this is a failed scan (see ${err##*/})"
        return
      fi ;;
    osv-scanner)
      # 128: "No package sources found" -- there is no manifest or lockfile it can read.
      # Observed with osv-scanner 2.5.1 on an empty tree (empty stdout, exit 128), and
      # documented in its output reference (1 = vulnerabilities found, 127 = general
      # error, 128 = no packages found). Nothing to scan is a true, clean answer, not a
      # failure, but it is recorded distinctly so nobody reads it as packages checked.
      if [ "$rc" -eq 128 ]; then
        record "$name" "ok-nothing-to-scan" "$artifact"
        info_notes+=("$name: no package sources found (exit 128); there were no dependency manifests or lockfiles for it to check")
        return
      fi ;;
    "npm audit")
      if code="$(npm_audit_error "$OUT/$artifact")"; then
        fail_tool "$name" "failed" "$artifact" \
          "reported an error instead of an audit (${code:-no code}; see $artifact and ${err##*/})"
        return
      fi ;;
    pip-audit)
      # With --no-deps, pip-audit refuses a requirement that is not pinned to one exact
      # version, since resolving it would mean asking pip, which installs and builds.
      # The message has been "requirement X is not pinned..." across 2.x; confidence in
      # the exact wording is moderate, so the match is deliberately loose.
      if [ "$rc" -ne 0 ] && grep -qiE 'not pinned|unpinned' "$err" 2>/dev/null; then
        if [ "$PIP_AUDIT_FROM_LOCK" -eq 1 ]; then
          why="$PIP_AUDIT_INPUT, the file compiled from requirements.txt, holds an entry pip-audit will not take as pinned (often a URL or VCS requirement)."
        else
          why="requirements.txt is not pinned (every requirement needs ==<version>), and no single file compiled from it by pip-compile or uv pip compile was found at the root."
        fi
        fail_tool "$name" "failed-unpinned" "$artifact" \
          "$why pip-audit cannot check unpinned requirements without installing packages, which a read-only audit does not do. osv-scanner covers this manifest; the operator may waive pip-audit for this run (see ${err##*/})"
        return
      fi ;;
  esac

  if [ "$rc" -eq 0 ]; then
    record "$name" "ok" "$artifact"
  elif [ -s "$OUT/$artifact" ]; then
    # Non-zero exit is normal for scanners that found something.
    record "$name" "ok-nonzero-exit" "$artifact"
  else
    fail_tool "$name" "failed" "$artifact" "exited $rc with no output (see ${err##*/})"
  fi
}

# --- SAST / pattern scanning -------------------------------------------------
if have semgrep; then
  run_tool semgrep semgrep.json semgrep --config=auto --json --quiet \
    --exclude="$AUDIT_DIR" .
else note_absent semgrep; fi

# --- Secrets -----------------------------------------------------------------
if have gitleaks; then
  # gitleaks has no path-exclude flag; a path allowlist has to come from config.
  # `useDefault = true` keeps the entire built-in rule set, so this subtracts one
  # path and changes nothing else. On gitleaks older than 8.25.0 the table was
  # named [allowlist]; there the array below is ignored and the scan simply also
  # walks the audit directory, which is the behaviour before this exclusion existed.
  cat >"$OUT/gitleaks-scope.toml" <<TOML
title = "security-audit scan scope"
[extend]
useDefault = true
[[allowlists]]
description = "The audit's own output is read-scope excluded, not analysis excluded."
paths = ['''(^|/)$AUDIT_DIR/''']
TOML
  run_tool gitleaks gitleaks.json gitleaks detect --source . \
    --config "$OUT/gitleaks-scope.toml" --report-format json \
    --report-path "$OUT/gitleaks.json" --no-banner
else note_absent gitleaks; fi

if have trufflehog; then
  # --exclude-paths is not present in every v3 build, so probe rather than assume:
  # passing an unknown flag would exit on a usage error and lose the scan entirely.
  # Bounded, because a tool that hangs on --help will hang the audit too.
  th=(trufflehog filesystem . --json)
  if with_timeout 20 trufflehog filesystem --help 2>&1 | grep -q -- '--exclude-paths'; then
    printf '%s\n' "(^|/)$AUDIT_DIR/" >"$OUT/scan-excludes.txt"
    th+=(--exclude-paths "$OUT/scan-excludes.txt")
  fi
  run_tool trufflehog trufflehog.json "${th[@]}"
else note_absent trufflehog; fi

# --- Dependency / SCA --------------------------------------------------------
if have osv-scanner; then
  run_tool osv-scanner osv.json osv-scanner --format json -r .
else note_absent osv-scanner; fi

if have trivy; then
  run_tool trivy trivy-fs.json trivy fs --format json --scanners vuln,misconfig,secret \
    --skip-dirs "$AUDIT_DIR" .
else note_absent trivy; fi

# npm audit reads the lockfile, never package.json: without package-lock.json or
# npm-shrinkwrap.json it writes an ENOLOCK error and exits 1. yarn.lock, pnpm-lock.yaml
# and bun lockfiles are read by osv-scanner, which covers those projects.
npm_lockfile() { [ -f package-lock.json ] || [ -f npm-shrinkwrap.json ]; }
if npm_lockfile && have npm; then
  run_tool "npm audit" npm-audit.json npm audit --json
elif npm_lockfile; then note_absent "npm audit"; fi

# pip-audit with no -r audits the Python environment pip-audit itself is installed in --
# its own pipx venv -- and says nothing about the project. It is pointed at
# requirements.txt, with --no-deps and --disable-pip so that pip is never asked to
# resolve, download or build anything: that would execute third-party build code in the
# middle of a read-only audit. pyproject.toml alone is not a pinned list; Python
# lockfiles (poetry.lock, uv.lock, Pipfile.lock, pdm.lock) are covered by osv-scanner.
#
# A requirements.txt of version ranges cannot be checked that way. Many projects keep the
# exact list they actually install in a file compiled from it by pip-compile or
# `uv pip compile`, whose header records the command and so names requirements.txt as its
# input. On 2026-12-09 a run stopped failed-unpinned on a requirements.txt of ">=" ranges
# while requirements.lock -- 101 exact, hashed versions compiled from it, and the file the
# image installs -- sat beside it. When such a file exists pip-audit reads it instead: it
# is what is installed, transitive dependencies included. The header is matched, never the
# file name, because only the header says what the file was compiled from; a lock compiled
# from another manifest (a render or dev set) describes something else.
compiled_from_requirements_txt() {
  # Sets COMPILED_LOCK to the one root file whose compile header has requirements.txt as its only input
  # file. Several matches are ambiguous unless one is requirements.lock: a dev lock that
  # adds dev requirements to requirements.txt is not the production install, and glob
  # order would otherwise pick it first. Not called in a subshell, so its note survives.
  local f found=""
  COMPILED_LOCK=""
  for f in requirements*.lock *.lock requirements*.txt; do
    [ -f "$f" ] && [ "$f" != requirements.txt ] || continue
    case " $found " in *" $f "*) continue ;; esac
    if head -n 10 "$f" | awk '
      /^#[[:space:]]*(uv pip compile|pip-compile)[[:space:]]/ {
        n = split($0, t, /[[:space:]]+/)
        inputs = 0; ours = 0
        for (i = 2; i <= n; i++) {
          tok = t[i]; gsub(/^["\047]|["\047]$/, "", tok); sub(/^\.\//, "", tok)
          if (tok ~ /^-/ || tok !~ /\.(txt|in|toml|cfg|py)$/) continue
          # A file that is the value of a flag is not an input.
          if (t[i-1] ~ /^(-c|--constraint|--constraints|-o|--output-file|--override|--overrides|-b|--build-constraint|--build-constraints)$/) continue
          inputs++
          if (tok == "requirements.txt") ours = 1
        }
        if (ours && inputs == 1) ok = 1
      }
      END { exit !ok }'; then
      found="$found $f"
    fi
  done
  set -- $found
  [ "$#" -eq 1 ] && { COMPILED_LOCK="$1"; return 0; }
  case " $found " in *" requirements.lock "*) COMPILED_LOCK=requirements.lock; return 0 ;; esac
  [ "$#" -gt 1 ] && info_notes+=("pip-audit: several files are compiled from requirements.txt ($*) and none is requirements.lock; none was chosen")
  return 1
}

# Every requirement line pinned to one exact version. Options (-r, --hash ...) and comments
# are not requirements.
requirements_txt_pinned() {
  ! grep -vE '^[[:space:]]*(#|-|$)' requirements.txt | grep -vq '=='
}

PIP_AUDIT_INPUT=""
PIP_AUDIT_FROM_LOCK=0
if [ -f requirements.txt ] && have pip-audit; then
  PIP_AUDIT_INPUT=requirements.txt
  if ! requirements_txt_pinned && compiled_from_requirements_txt; then
    lock="$COMPILED_LOCK"
    PIP_AUDIT_INPUT="$lock"
    PIP_AUDIT_FROM_LOCK=1
    info_notes+=("pip-audit: requirements.txt is not pinned; read $lock, compiled from it by its header. A lock not regenerated since requirements.txt last changed describes an older install")
  fi
  run_tool pip-audit pip-audit.json pip-audit -r "$PIP_AUDIT_INPUT" --no-deps --disable-pip \
    --format json
elif [ -f requirements.txt ]; then note_absent pip-audit; fi

if [ -f go.mod ] && have govulncheck; then
  run_tool govulncheck govulncheck.json govulncheck -json ./...
elif [ -f go.mod ]; then note_absent govulncheck; fi

# cargo audit reads Cargo.lock and has nothing to read without it.
if [ -f Cargo.lock ] && have cargo-audit; then
  run_tool "cargo audit" cargo-audit.json cargo audit --json
elif [ -f Cargo.lock ]; then note_absent "cargo audit"; fi

if [ -f Gemfile.lock ] && have bundle-audit; then
  run_tool "bundler-audit" bundler-audit.txt bundle-audit check
elif [ -f Gemfile.lock ]; then note_absent "bundler-audit"; fi

# --- IaC ---------------------------------------------------------------------
if have checkov; then
  run_tool checkov checkov.json checkov -d . -o json --quiet --skip-path "$AUDIT_DIR"
else note_absent checkov; fi

# --- Repo facts (always available) -------------------------------------------
git ls-files >"$OUT/tracked-files.txt" 2>/dev/null
git log --oneline -20 >"$OUT/recent-commits.txt" 2>/dev/null

join_arr() { local IFS=,; echo "$*"; }

json_escape() { printf '%s' "$1" | sed 's/\\/\\\\/g; s/"/\\"/g'; }

REMEDIATION="Provisioning is a separate, operator-run step and is never performed by a review. \
To install the missing tools before a later run: bash $(json_escape "$SETUP_SCRIPT") --with-runtimes. \
Pre-flight only, changing nothing: bash $(json_escape "$SETUP_SCRIPT") --check. \
See references/toolchain.md for what each absent tool costs this audit."

cat >"$RUN_DIR/tools-detected.json" <<EOF
{
  "generated": "$(date -u +%Y-%m-%dT%H:%M:%SZ)",
  "policy": "detect and run only; never install",
  "detected": [$(join_arr "${detected[@]:-}")],
  "absent": [$(join_arr "${absent[@]:-}")],
  "absent_here_but_in_wsl": [$(join_arr "${elsewhere[@]:-}")],
  "pip_audit_input": $( [ -n "$PIP_AUDIT_INPUT" ] && printf '"%s"' "$(json_escape "$PIP_AUDIT_INPUT")" || printf 'null' ),
  "environment": {"kind": "$SHELL_ENV", "hostname": "$(json_escape "$PROBE_HOST")", "user": "$(json_escape "$PROBE_USER")", "home": "$(json_escape "$HOME")"},
  "scan_exclusions": ["$AUDIT_DIR/"],
  "scan_exclusions_note": "Path exclusion only, applied to semgrep, gitleaks, trufflehog, trivy and checkov; no rule set was narrowed. The audit's own output is excluded from scanning because a repository that commits its reviews accumulates ~1.9 MB per run of quoted vulnerable code and redacted example credentials, which a scanner reports back as findings. It remains in ANALYSIS scope: consult the previous run through compare_runs.py, not by scanning it.",
  "remediation": "$REMEDIATION",
  "caveat": "Tool output is INPUT requiring code confirmation. Absent tools mean reduced coverage and MUST be listed in 06-coverage-and-limitations.md."
}
EOF

echo "Wrote $RUN_DIR/tools-detected.json" >&2
echo "Environment: $SHELL_ENV on $PROBE_HOST as $PROBE_USER" >&2
# "Detected" used to count every tool that was found, including ones that then failed,
# so "Detected: 7" was printed for a run in which two scanners produced nothing.
echo "Ran: $(( ${#detected[@]} - ${#failed_notes[@]} ))  Failed: ${#failed_notes[@]}  Absent: ${#absent[@]}" >&2
for note in "${failed_notes[@]:-}"; do [ -n "$note" ] && echo "FAILED  $note" >&2; done
for note in "${info_notes[@]:-}"; do [ -n "$note" ] && echo "NOTE    $note" >&2; done

# The answer WSL gave used to be computed and then dropped, so a run in Git Bash printed
# a bare "absent" list that read as "never installed". It is printed, written, and the
# exit status says the run is in the wrong place. preflight.py stops before this point;
# this is the second line of defence for a caller that skipped it.
if [ "${#elsewhere[@]}" -gt 0 ]; then
  {
    echo
    echo "WRONG PLACE: this is $SHELL_ENV, and WSL has $(printf '%s ' "${elsewhere[@]}" | tr -d '"')"
    echo "Stop this run. Start Claude Code inside WSL, in the repository, and run the audit there."
  } >&2
fi

# Absent tooling is a coverage fact for this run and stays one -- nothing is installed here.
# The pointer exists so the operator knows how to widen coverage for the *next* run.
if [ "${#absent[@]}" -gt 0 ]; then
  {
    echo
    echo "Absent: $(printf '%s ' "${absent[@]}" | tr -d '"')"
    echo "These must be listed in 06-coverage-and-limitations.md. This script will not install"
    echo "them: a review that mutates the machine is not read-only, and installing packages"
    echo "mid-audit adds supply-chain exposure exactly where supply chain is being assessed."
    echo
    echo "To provision for a FUTURE run, outside any audit:"
    echo "    bash $SETUP_SCRIPT --check          # report only, changes nothing"
    echo "    bash $SETUP_SCRIPT --with-runtimes  # install"
  } >&2
fi

case "$SHELL_ENV" in
  git-bash|cygwin) exit 3 ;;
esac
# A scanner that is absent, or was found but produced no usable result: the run stops
# on this (SKILL.md) unless the operator waived that tool, so it is an exit status and
# not only a line in the middle of the scanners' own output. tools-detected.json is
# written either way, so the coverage report can still say exactly what happened.
if [ "${#failed_notes[@]}" -gt 0 ] || [ "${#absent[@]}" -gt 0 ]; then exit 4; fi
exit 0
