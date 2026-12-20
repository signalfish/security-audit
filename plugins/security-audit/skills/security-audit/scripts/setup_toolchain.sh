#!/usr/bin/env bash
#
# setup_toolchain.sh -- one-time provisioning of the security-audit toolchain on Ubuntu (WSL2).
#
# THIS IS NOT PART OF AN AUDIT. The audit itself never installs anything: `detect_tools.sh`
# probes for what exists and runs only that. A review that mutates the machine cannot claim to
# be read-only, and installing packages during a supply-chain assessment adds supply-chain
# exposure at precisely the moment supply chain is being assessed. So provisioning is a
# separate, operator-run step, executed before the audit and never by it.
#
# See references/toolchain.md for what each tool contributes and what its absence costs.
#
# Usage:
#   bash setup_toolchain.sh --check           # report present/missing + versions, exit 0
#   bash setup_toolchain.sh --dry-run         # print the full plan, change nothing
#   bash setup_toolchain.sh                   # install the seven security tools
#   bash setup_toolchain.sh --with-runtimes   # also Node LTS + npm, bun, deno
#   bash setup_toolchain.sh --upgrade         # reinstall even where already present
#   bash setup_toolchain.sh --prefix DIR      # install location (default ~/.local/bin)
#
# Environment: GITHUB_DL_BASE (artifact mirror), WIN_MOUNT_ROOT (override WSL automount root).
# END-USAGE
#
# Deliberately NOT `set -e`: one tool failing to install must not abort the run and cost the
# operator the summary table, which is the whole point of the script. Every step handles its
# own failure and records it.
set -uo pipefail

# ==============================================================================================
# PINNED VERSIONS -- bump here, nowhere else.
# Verified against the projects' own release pages on 2026-08-19.
# ==============================================================================================
GITLEAKS_VERSION="8.30.1"
OSV_SCANNER_VERSION="2.5.1"
TRIVY_VERSION="0.74.0"
TRUFFLEHOG_VERSION="3.97.0"
SEMGREP_VERSION="1.173.0"
CHECKOV_VERSION="3.3.12"
PIP_AUDIT_VERSION="2.10.1"

# Runtimes (--with-runtimes only).
NODE_VERSION="24.19.0"      # Node 24 is the active LTS line as of 2026-08; 26 becomes LTS 2026-10.
NVM_VERSION="0.40.7"
BUN_VERSION="1.3.14"        # installer tag is "bun-v${BUN_VERSION}"
DENO_VERSION="2.9.5"

# ----------------------------------------------------------------------------------------------
# OPTIONAL DIGEST PINS. Empty by default, and empty on purpose.
#
# Every GitHub-release download below is verified against the checksums file the project itself
# publishes alongside the release, fetched from the same pinned tag. That catches corruption in
# transit and a tampered CDN object. It does NOT catch a compromised upstream release, because
# the artifact and the checksums file share an origin and an attacker who can replace one can
# replace the other.
#
# A digest recorded out-of-band is the only real pin. These are shipped empty rather than filled
# with numbers invented by whoever wrote this file -- a fabricated digest is worse than none,
# because it looks like verification. To populate them: run the script once, read the observed
# SHA-256 values it prints in the summary, confirm them against the project's release page or a
# second machine on a different network, and paste them in. When set, they are checked BEFORE
# the published checksums file and a mismatch aborts that tool's install.
# ----------------------------------------------------------------------------------------------
PIN_SHA256_GITLEAKS=""
PIN_SHA256_OSV_SCANNER=""
PIN_SHA256_TRIVY=""
PIN_SHA256_TRUFFLEHOG=""

# Override for an internal artifact mirror (or for testing the download path offline). curl is
# held to https for everything by default; setting a non-https base is an explicit operator
# decision and is warned about once, loudly, rather than silently relaxing the transport.
GITHUB_DL_BASE="${GITHUB_DL_BASE:-https://github.com}"
DL_PROTO="=https"

# ==============================================================================================

MODE="install"           # install | check
DRY_RUN=0
WITH_RUNTIMES=0
UPGRADE=0
PREFIX="${PREFIX:-$HOME/.local/bin}"

ORIGINAL_PATH="$PATH"    # captured before we prepend anything; the WSL shadow check needs it.

SEC_TOOLS=(semgrep gitleaks trufflehog osv-scanner trivy checkov pip-audit)
RUNTIME_TOOLS=(node npm bun deno)

declare -A STATUS=()     # tool -> present | installed | upgraded | installed-after-error |
                         #         installed-not-on-path | probe-failed | failed | MISSING |
                         #         would install
declare -A FOUNDVER=()   # tool -> version string
declare -A WHERE=()      # tool -> the path the tool resolved to, or "" if nowhere
declare -A OBSERVED_SHA=()  # asset -> sha256 actually downloaded this run

# tool -> the failure message its install step already logged. The summary consults this before
# it is allowed to call anything installed, so the table can never quietly contradict the log.
declare -A STEP_ERROR=()

# Directories holding a tool a non-interactive shell cannot reach. Rebuilt from the final
# statuses by print_path_requirements, which has to name real directories rather than gesture
# at the problem -- and must not name one that has since been linked into $PREFIX.
NOT_ON_PATH_DIRS=()

# semgrep contacts semgrep.dev on startup for a version check and for metrics. On a host behind
# a proxy that blackholes it -- which is most corporate networks, and every air-gapped audit box
# -- `semgrep --version` hangs until its own timeout. Observed: hangs indefinitely bare, returns
# in one second with these two off. Set globally so the probe and any later call inherit it.
export SEMGREP_SEND_METRICS=off

declare -A VERSION_CMD=(
  [semgrep]="semgrep --version --disable-version-check"
  [gitleaks]="gitleaks version"
  [trufflehog]="trufflehog --version"
  [osv-scanner]="osv-scanner --version"
  [trivy]="trivy --version"
  [checkov]="checkov --version"
  [pip-audit]="pip-audit --version"
  [node]="node --version"
  [npm]="npm --version"
  [bun]="bun --version"
  [deno]="deno --version"
)

# Wording taken from the coverage table a real run produced with all seven tools absent
# (security-audit/<date>/06-coverage-and-limitations.md, section 6).
declare -A COST=(
  [semgrep]="No independent corroboration of the taint tracing; a missed sink is not caught twice."
  [gitleaks]="Git-history secret search stays pattern-matched, not entropy-based."
  [trufflehog]="As gitleaks, and no check of whether a found credential is still live."
  [osv-scanner]="No known-vulnerability data at all across the resolved dependency tree."
  [trivy]="Base images unassessed for known vulnerabilities; no second SCA opinion."
  [checkov]="IaC misconfiguration unscanned (small cost on a one-Dockerfile surface, large on IaC-heavy repos)."
  [pip-audit]="requirements.txt unchecked by the Python ecosystem's own advisory tool; preflight stops any repository that has one."
  [node]="No 'npm audit', and the project's own checks cannot be run."
  [npm]="No 'npm audit' -- dependency CVEs unchecked by the ecosystem's own tool."
  [bun]="'bun run lint', 'tsc --noEmit' and 'test:lib' cannot be run."
  [deno]="'check:edge' cannot be run; edge functions stay unverified."
)

SUDO_STEPS=()            # human-readable descriptions of steps that require root
DOWNLOAD_HAPPENED=0
WARNINGS=()

# ---------------------------------------------------------------------------------------------
# Output helpers
# ---------------------------------------------------------------------------------------------
say()  { printf '%s\n' "$*"; }
step() { printf '\n==> %s\n' "$*"; }
info() { printf '    %s\n' "$*"; }
warn() { printf 'WARNING: %s\n' "$*" >&2; WARNINGS+=("$*"); }
die()  { printf 'ERROR: %s\n' "$*" >&2; exit 1; }
plan() { printf '    [dry-run] %s\n' "$*"; }

# fail_step "<tool> [tool ...]" "<message>" -- warn AND record against each tool.
# A plain warn() is invisible to the summary, which is how a run once logged
# "nvm install failed" and then reported node installed four seconds later.
fail_step() {
  local tools="$1" msg="$2" t
  warn "$msg"
  # shellcheck disable=SC2086  -- deliberate split: the first argument is a tool list.
  for t in $tools; do STEP_ERROR[$t]="$msg"; done
}

tail_log() { # tail_log <file> [lines] -- show what an installer actually said before it failed
  local f="$1" n="${2:-6}"
  [ -s "$f" ] || return 0
  printf '         --- last %s lines of installer output ---\n' "$n" >&2
  tail -n "$n" "$f" | sed 's/^/         /' >&2
}

usage() {
  # Anchored on an explicit marker so implementation notes below it never leak into --help.
  awk 'NR>=3 && /^# END-USAGE$/ {exit} NR>=3 {sub(/^# ?/,""); print}' "$0"
  exit 0
}

# ---------------------------------------------------------------------------------------------
# Argument parsing
# ---------------------------------------------------------------------------------------------
while [ $# -gt 0 ]; do
  case "$1" in
    --check)          MODE="check" ;;
    --dry-run)        DRY_RUN=1 ;;
    --with-runtimes)  WITH_RUNTIMES=1 ;;
    --upgrade)        UPGRADE=1 ;;
    --prefix)         PREFIX="${2:?--prefix needs a directory}"; shift ;;
    -h|--help)        usage ;;
    *)                die "unknown option: $1 (try --help)" ;;
  esac
  shift
done

case "$GITHUB_DL_BASE" in
  https://*) ;;
  # curl --proto: '=' resets the allow-list, later entries extend it. '=http,=https' would end
  # up meaning https only, because each '=' resets. Only the first entry carries the '='.
  *) DL_PROTO="=http,https,file"
     warn "GITHUB_DL_BASE is set to a non-https origin ($GITHUB_DL_BASE).
         Transport integrity is now your responsibility; checksum verification still applies." ;;
esac

# ---------------------------------------------------------------------------------------------
# TWO PATHs, and the distinction is the whole point.
#
# NONINTERACTIVE_PATH is the PATH the audit will actually have. The audit runs every command
# through a non-interactive shell (`bash -c ...`), which reads NO rc file: `~/.bashrc` is for
# interactive shells and Ubuntu's ships with an explicit early return for non-interactive ones,
# ahead of any PATH line an installer might have appended to it. So a tool wired up only in
# `.bashrc` is invisible to the audit even though the operator's own terminal finds it.
# This is the PATH that decides whether a tool counts as installed.
#
# The script's own PATH below is a DISCOVERY path -- it looks in the places installers write to,
# so the script can find a binary that exists and report honestly that it is unreachable, rather
# than reporting MISSING. It is never evidence that anything works. Neither is used for the
# Windows-shadowing check, which needs the untouched PATH.
# ---------------------------------------------------------------------------------------------
NVM_DIR="${NVM_DIR:-$HOME/.nvm}"
NONINTERACTIVE_PATH="$ORIGINAL_PATH"

PATH="$PREFIX:$HOME/.local/bin:$HOME/.bun/bin:$HOME/.deno/bin:$PATH"
if [ -d "$NVM_DIR/versions/node" ]; then
  for _d in "$NVM_DIR"/versions/node/*/bin; do
    [ -d "$_d" ] && PATH="$_d:$PATH"
  done
fi
export PATH

have() { command -v "$1" >/dev/null 2>&1; }

reachable_noninteractive() { # <tool> -> prints the resolved path; rc 0 only if a `bash -c` finds it
  PATH="$NONINTERACTIVE_PATH" bash -c 'command -v "$1"' bash "$1" 2>/dev/null
}

probe_version() { # probe_version <tool> [path_to_probe_under]
  #   stdout: version | "unknown" | "unknown (probe timed out)" | "<v> (exit N)"
  #   return: 0 only if the probe RAN and exited 0. The caller needs that separately, because
  #           "a file exists at that path" is not the same claim as "the tool works".
  local tool="$1" use_path="${2:-$PATH}" out="" rc=0 tmpf v
  [ -n "${VERSION_CMD[$tool]:-}" ] || { printf 'unknown'; return 0; }
  tmpf="$(mktemp)" || { printf 'unknown'; return 1; }
  # stdin closed so nothing can stall on a prompt; SIGKILL because a wedged tool may ignore TERM.
  # Run via `bash -c` under the PATH being tested so the thing probed is exactly the thing that
  # PATH resolves -- not whatever this script prepended to its own.
  PATH="$use_path" timeout -s KILL 25 bash -c "${VERSION_CMD[$tool]}" </dev/null >"$tmpf" 2>&1
  rc=$?
  out="$(head -3 "$tmpf")"
  rm -f "$tmpf"
  if [ "$rc" -eq 124 ] || [ "$rc" -eq 137 ]; then
    # Worth distinguishing from "printed nothing parseable": a tool that hangs on --version will
    # hang the audit too, and the operator needs to know that now rather than 900 seconds in.
    printf 'unknown (probe timed out)'
    return 1
  fi
  v="$(printf '%s' "$out" | grep -oE '[0-9]+\.[0-9]+(\.[0-9]+)?' | head -1)"
  if [ "$rc" -ne 0 ]; then
    printf '%s' "${v:-unknown} (exit $rc)"
    return 1
  fi
  printf '%s' "${v:-unknown}"
  return 0
}

# ---------------------------------------------------------------------------------------------
# Status resolution -- the ONE place allowed to decide that a tool counts as installed.
#
# The rule: a tool is installed only if a non-interactive shell resolves it AND it answers its
# version probe. A binary at a known path proves neither. Everything else gets a status naming
# which of the two failed, because "MISSING" and "on disk but unreachable" need different fixes
# and reporting the second as installed is worse than reporting it missing -- the operator acts
# on it, the audit silently does not use the tool, and coverage is overstated.
# ---------------------------------------------------------------------------------------------
resolve_tool_status() { # resolve_tool_status <tool> <label-if-usable>  -> 0 usable, 1 not
  local tool="$1" label="$2" where="" ver="" rc=0

  where="$(reachable_noninteractive "$tool")"
  if [ -n "$where" ]; then
    ver="$(probe_version "$tool" "$NONINTERACTIVE_PATH")" || rc=1
    WHERE[$tool]="$where"
    FOUNDVER[$tool]="$ver"
    if [ "$rc" -ne 0 ]; then
      STATUS[$tool]="probe-failed"
      return 1
    fi
    # Reachable and working -- but if this run's log already said the install failed, say both.
    # A later success does not retract the earlier warning; it explains it.
    if [ -n "${STEP_ERROR[$tool]:-}" ]; then
      STATUS[$tool]="${label}-after-error"
    else
      STATUS[$tool]="$label"
    fi
    return 0
  fi

  # Not reachable non-interactively. Is it on disk anywhere the discovery PATH can see?
  if have "$tool"; then
    where="$(command -v "$tool")"
    WHERE[$tool]="$where"
    FOUNDVER[$tool]="$(probe_version "$tool")" || true
    STATUS[$tool]="installed-not-on-path"
    return 1
  fi

  STATUS[$tool]="MISSING"
  FOUNDVER[$tool]="-"
  WHERE[$tool]=""
  return 1
}

# ---------------------------------------------------------------------------------------------
# Environment detection
# ---------------------------------------------------------------------------------------------
is_wsl() {
  [ -n "${WSL_DISTRO_NAME:-}" ] && return 0
  grep -qiE 'microsoft|wsl' /proc/sys/kernel/osrelease 2>/dev/null && return 0
  return 1
}

arch_slug() { # emits "<gitleaks> <osv/trufflehog> <trivy>" naming for this machine
  case "$(uname -m)" in
    x86_64|amd64)  echo "x64 amd64 64bit" ;;
    aarch64|arm64) echo "arm64 arm64 ARM64" ;;
    *)             echo "" ;;
  esac
}

# The WSL trap: with interop enabled (the default), WSL appends the Windows PATH to the Linux
# one. A Windows Node install ships extensionless `npm` and `npx` shell scripts, so
# `command -v npm` can resolve to /mnt/c/Program Files/nodejs/npm, which then executes node.exe
# against Linux paths. It half-works, which is worse than not working: it resolves modules from
# the Windows tree, writes CRLF, and reports success on things it never really did.

# WSL mounts Windows drives under /mnt by default, but [automount] root in /etc/wsl.conf can
# move them (/windows/, /c/, ...). Read it rather than assuming, so a relocated mount does not
# silently defeat the check.
win_mount_root() {
  local r=""
  if [ -r /etc/wsl.conf ]; then
    r="$(awk -F= '/^[[:space:]]*root[[:space:]]*=/ {gsub(/[[:space:]"'"'"']/,"",$2); print $2; exit}' \
         /etc/wsl.conf 2>/dev/null)"
  fi
  r="${WIN_MOUNT_ROOT:-${r:-/mnt}}"
  printf '%s' "${r%/}"
}

check_windows_path_shadowing() {
  local win_entries=() shadowed=() winonly=() p t first rest all
  local root; root="$(win_mount_root)"
  local IFS_SAVE="$IFS"

  IFS=':'
  # shellcheck disable=SC2206
  local parts=($ORIGINAL_PATH)
  IFS="$IFS_SAVE"

  for p in "${parts[@]}"; do
    case "$p" in
      "$root"/[a-zA-Z]/*) win_entries+=("$p") ;;
    esac
  done

  for t in node npm npx yarn pnpm corepack bun deno python3 git; do
    all="$(PATH="$ORIGINAL_PATH" type -aP "$t" 2>/dev/null)"
    [ -n "$all" ] || continue
    first="$(printf '%s\n' "$all" | head -1)"
    rest="$(printf '%s\n' "$all" | tail -n +2 | grep -v "^$root/" || true)"
    case "$first" in
      "$root"/*)
        if [ -n "$rest" ]; then
          shadowed+=("$t -> $first   (shadows $(printf '%s' "$rest" | head -1))")
        else
          winonly+=("$t -> $first")
        fi
        ;;
    esac
  done

  case "$PWD" in
    "$root"/[a-zA-Z]/*)
      warn "Working directory is on the Windows filesystem ($PWD).
         That is supported but slow -- every file read crosses the 9p bridge, and a repo-wide
         scan can take an order of magnitude longer than the same tree under \$HOME. Windows
         paths also carry no POSIX mode bits, so a file-permission finding read from here is
         not trustworthy." ;;
  esac

  if [ ${#win_entries[@]} -eq 0 ] && [ ${#shadowed[@]} -eq 0 ] && [ ${#winonly[@]} -eq 0 ]; then
    info "No Windows ($root/...) directories on PATH. Clean."
    return 0
  fi

  info "Windows directories on PATH: ${#win_entries[@]}"
  for p in "${win_entries[@]}"; do info "  $p"; done

  if [ ${#shadowed[@]} -gt 0 ]; then
    warn "Windows binaries are SHADOWING Linux ones on PATH:"
    for p in "${shadowed[@]}"; do printf '           %s\n' "$p" >&2; done
  fi
  if [ ${#winonly[@]} -gt 0 ]; then
    warn "These resolve ONLY to Windows binaries (no Linux equivalent installed):"
    for p in "${winonly[@]}"; do printf '           %s\n' "$p" >&2; done
  fi

  if [ ${#shadowed[@]} -gt 0 ] || [ ${#winonly[@]} -gt 0 ]; then
    cat >&2 <<'EOWSL'
         Running a Windows toolchain against a Linux checkout produces results that look
         valid and are not: module resolution, path separators, line endings and exit codes
         all differ. Fix before auditing, either by

           1. disabling PATH interop -- add to /etc/wsl.conf (needs sudo), then run
              `wsl --shutdown` from Windows:

                [interop]
                appendWindowsPath = false

           2. or, if you need Windows tools reachable, put the Linux locations first:

                export PATH="$HOME/.local/bin:$NVM_DIR/versions/node/vNN.N.N/bin:$PATH"

         Option 1 is the durable one. Option 2 has to be re-asserted in every shell.
EOWSL
  fi
}

# ---------------------------------------------------------------------------------------------
# sudo policy: detect up front, never prompt mid-run.
# ---------------------------------------------------------------------------------------------
is_root() { [ "$(id -u)" -eq 0 ]; }

sudo_usable() {
  is_root && return 0
  have sudo || return 1
  sudo -n true >/dev/null 2>&1
}

require_sudo_for() { SUDO_STEPS+=("$1"); }

# ---------------------------------------------------------------------------------------------
# Download + verify
# ---------------------------------------------------------------------------------------------
fetch() { # fetch <url> <dest> [allowed_protocols]  -- reports the size; never pipes to a shell
  local url="$1" dest="$2" proto="${3:-=https}" bytes
  info "GET $url"
  if ! curl -fsSL --proto "$proto" --tlsv1.2 --retry 3 --connect-timeout 20 --max-time 600 \
        -o "$dest" "$url"; then
    return 1
  fi
  bytes="$(wc -c <"$dest" | tr -d ' ')"
  info "downloaded ${bytes} bytes -> $dest"
  [ "$bytes" -gt 0 ] || { warn "empty download from $url"; return 1; }
  return 0
}

sha256_of() { sha256sum "$1" | awk '{print $1}'; }

verify_artifact() { # verify_artifact <file> <asset_name> <pinned_sha|""> <checksums_url|"">
  local file="$1" asset="$2" pinned="$3" sums_url="$4" actual expected sums
  actual="$(sha256_of "$file")"
  OBSERVED_SHA["$asset"]="$actual"
  info "sha256 $actual"

  if [ -n "$pinned" ]; then
    if [ "$actual" = "$pinned" ]; then
      info "matches the operator-supplied digest pin"
      return 0
    fi
    warn "DIGEST PIN MISMATCH for $asset: expected $pinned, got $actual"
    return 1
  fi

  if [ -z "$sums_url" ]; then
    # Reached only for projects that publish no checksums file. None currently do this;
    # if a future tool is added here, say so out loud rather than implying verification.
    warn "$asset: project publishes no checksums file -- version pin only, integrity UNVERIFIED"
    return 0
  fi

  sums="$(dirname "$file")/CHECKSUMS.txt"
  if ! fetch "$sums_url" "$sums" "$DL_PROTO"; then
    warn "$asset: could not fetch the published checksums file -- integrity UNVERIFIED"
    return 1
  fi
  expected="$(grep -F " $asset" "$sums" | head -1 | awk '{print $1}')"
  if [ -z "$expected" ]; then
    expected="$(grep -F "$asset" "$sums" | head -1 | awk '{print $1}')"
  fi
  if [ -z "$expected" ]; then
    warn "$asset not listed in the published checksums file -- integrity UNVERIFIED"
    return 1
  fi
  if [ "$actual" != "$expected" ]; then
    warn "CHECKSUM MISMATCH for $asset: published $expected, got $actual"
    return 1
  fi
  info "matches the published checksums file"
  return 0
}

install_release_binary() {
  # install_release_binary <tool> <repo> <tag> <asset> <checksums_asset|-> <kind: tar|raw> \
  #                        <member> <pinned_sha>
  local tool="$1" repo="$2" tag="$3" asset="$4" sums_asset="$5" kind="$6" member="$7" pinned="$8"
  local base="$GITHUB_DL_BASE/$repo/releases/download/$tag"
  local url="$base/$asset" sums_url="" tmp

  [ "$sums_asset" = "-" ] || sums_url="$base/$sums_asset"

  if [ "$DRY_RUN" -eq 1 ]; then
    plan "install $tool $tag"
    plan "  download   $url"
    plan "  verify     ${pinned:+pinned digest ${pinned:0:16}... then }${sums_url:-<no checksums published>}"
    plan "  ${kind} extract -> $PREFIX/$member"
    plan "  chmod +x   $PREFIX/$member"
    STATUS[$tool]="would install"
    return 0
  fi

  tmp="$(mktemp -d)" || { STATUS[$tool]="failed"; return 1; }
  # No RETURN trap: bash RETURN traps are global once set and would fire on unrelated function
  # returns. Cleanup is explicit at every exit path instead.
  _bail() { rm -rf "$tmp"; STATUS[$tool]="failed"; return 1; }

  if ! fetch "$url" "$tmp/$asset" "$DL_PROTO"; then
    fail_step "$tool" "$tool: download failed ($url)"
    _bail; return 1
  fi
  DOWNLOAD_HAPPENED=1

  if ! verify_artifact "$tmp/$asset" "$asset" "$pinned" "$sums_url"; then
    fail_step "$tool" "$tool: verification failed, NOT installing"
    _bail; return 1
  fi

  mkdir -p "$PREFIX"
  local found=""
  if [ "$kind" = "tar" ]; then
    tar -xzf "$tmp/$asset" -C "$tmp" "$member" 2>/dev/null \
      || tar -xzf "$tmp/$asset" -C "$tmp" 2>/dev/null \
      || { fail_step "$tool" "$tool: could not extract $asset"; _bail; return 1; }
    found="$(find "$tmp" -type f -name "$member" | head -1)"
    if [ -z "$found" ]; then
      fail_step "$tool" "$tool: '$member' not found in archive"
      _bail; return 1
    fi
  else
    found="$tmp/$asset"
  fi

  if ! install -m 0755 "$found" "$PREFIX/$member"; then
    fail_step "$tool" "$tool: could not install to $PREFIX"
    _bail; return 1
  fi

  rm -rf "$tmp"
  info "installed -> $PREFIX/$member"
  return 0
}

# ---------------------------------------------------------------------------------------------
# pipx
# ---------------------------------------------------------------------------------------------
# semgrep and checkov are Python applications with deep and mutually incompatible dependency
# trees. pipx gives each its own venv, so neither can break the other and neither touches the
# system Python that Ubuntu's own tooling depends on. `pip install --user` would put both in one
# tree and is the usual cause of a broken semgrep six months later.

# Ubuntu 22.04's `python3-pipx` package is pipx 1.0.0, and 1.0.0 has a failure mode that is
# actively dangerous for a provisioning script: it exits 0 after creating the venv but without
# writing its metadata or linking the app into ~/.local/bin. Observed exactly that with checkov
# 3.3.12 -- `pipx install` said nothing was wrong and `checkov` did not exist. Anything below
# 1.2 gets replaced with a current pipx from PyPI, user-local, no sudo.
PIPX_MIN_MAJOR=1
PIPX_MIN_MINOR=2

pipx_too_old() {
  local v maj min
  v="$(pipx --version 2>/dev/null | head -1 | grep -oE '[0-9]+\.[0-9]+' | head -1)"
  [ -n "$v" ] || return 1
  maj="${v%%.*}"; min="${v##*.}"
  [ "$maj" -lt "$PIPX_MIN_MAJOR" ] && return 0
  [ "$maj" -eq "$PIPX_MIN_MAJOR" ] && [ "$min" -lt "$PIPX_MIN_MINOR" ] && return 0
  return 1
}

pipx_venv_root() {
  local r
  r="$(pipx environment --value PIPX_LOCAL_VENVS 2>/dev/null)"
  [ -n "$r" ] && { printf '%s' "$r"; return 0; }
  printf '%s' "${PIPX_HOME:-$HOME/.local/pipx}/venvs"
}

ensure_pipx() {
  if have pipx; then
    info "pipx present ($(pipx --version 2>/dev/null | head -1))"
    if pipx_too_old; then
      warn "pipx $(pipx --version 2>/dev/null | head -1) is too old; it can report a successful
         install while exposing nothing on PATH. Upgrading it user-locally."
      if [ "$DRY_RUN" -eq 1 ]; then
        plan "python3 -m pip install --user --upgrade pipx   (no sudo)"
      elif python3 -m pip --version >/dev/null 2>&1; then
        python3 -m pip install --user --quiet --upgrade pipx >/dev/null 2>&1 || \
          warn "pipx upgrade failed; continuing with the old one and verifying its output"
        hash -r 2>/dev/null || true
      else
        warn "no pip available to upgrade pipx; installs will be verified but may fail"
      fi
    fi
    return 0
  fi
  if ! python3 -c 'import venv' >/dev/null 2>&1; then
    require_sudo_for "apt-get install -y python3-venv   (pipx cannot create venvs without it)"
    return 1
  fi
  if python3 -m pip --version >/dev/null 2>&1; then
    if [ "$DRY_RUN" -eq 1 ]; then
      plan "python3 -m pip install --user pipx   (no sudo needed)"
      return 0
    fi
    step "Bootstrapping pipx via pip --user (no sudo)"
    python3 -m pip install --user --quiet pipx && python3 -m pipx ensurepath >/dev/null 2>&1
    have pipx && return 0
    hash -r 2>/dev/null || true
    have pipx && return 0
  fi
  require_sudo_for "apt-get install -y pipx   (no pip available to bootstrap it without root)"
  return 1
}

pipx_install() { # pipx_install <tool> <pypi_name> <version>
  local tool="$1" pkg="$2" ver="$3"
  if [ "$DRY_RUN" -eq 1 ]; then
    plan "pipx install ${pkg}==${ver}   (isolated venv under ~/.local/share/pipx)"
    STATUS[$tool]="would install"
    return 0
  fi
  local args=(install "${pkg}==${ver}")
  [ "$UPGRADE" -eq 1 ] && args=(install --force "${pkg}==${ver}")
  if ! pipx "${args[@]}" >/dev/null 2>&1; then
    warn "$tool: pipx install failed; retrying with output shown"
    if ! pipx "${args[@]}"; then
      fail_step "$tool" "$tool: pipx install ${pkg}==${ver} failed"
      STATUS[$tool]="failed"; return 1
    fi
  fi

  # Never trust pipx's exit code alone -- see the PIPX_MIN note above. Confirm the app exists.
  hash -r 2>/dev/null || true
  if have "$tool"; then return 0; fi

  local venv_bin
  venv_bin="$(pipx_venv_root)/${pkg}/bin/${tool}"
  if [ -x "$venv_bin" ]; then
    warn "$tool: pipx exited 0 but did not expose the app on PATH. The venv is complete at
         $venv_bin -- linking it into $PREFIX directly. Upgrade pipx to stop this recurring."
    mkdir -p "$PREFIX"
    ln -sf "$venv_bin" "$PREFIX/$tool"
    hash -r 2>/dev/null || true
    have "$tool" && return 0
  fi

  fail_step "$tool" "$tool: pipx reported success but no runnable '$tool' was produced"
  STATUS[$tool]="failed"
  return 1
}

# ---------------------------------------------------------------------------------------------
# Runtimes (--with-runtimes)
# ---------------------------------------------------------------------------------------------
# nvm over NodeSource, deliberately:
#   - nvm installs entirely under $HOME/.nvm and needs no root at any point; NodeSource requires
#     adding an apt repository and a signing key, both sudo, both a permanent trust decision on
#     the machine.
#   - an audited repo may need a Node major that differs from whatever the box has. nvm switches
#     per project; NodeSource pins the whole machine to one major.
#   - on WSL specifically, a user-local install is far less likely to end up on a PATH shared
#     with the Windows side.
# The cost is that nvm is a shell function, so `node` is not on PATH until the profile is
# re-sourced -- and this script passes PROFILE=/dev/null deliberately, so nvm writes no PATH line
# at all. That is the right call (a provisioning script should not rewrite the operator's rc
# files) but it means the versioned bin directory has to be linked into $PREFIX afterwards; see
# link_runtimes(). Probing $NVM_DIR/versions/node/*/bin only makes the binary discoverable to
# THIS script, which is not the same thing as making it work for the audit.
install_nvm_and_node() {
  local nvm_url="$GITHUB_DL_BASE/nvm-sh/nvm/raw/v${NVM_VERSION}/install.sh"
  local tmp log rc=0

  if [ -s "$NVM_DIR/nvm.sh" ] && [ "$UPGRADE" -eq 0 ]; then
    info "nvm already present at $NVM_DIR"
  elif [ "$DRY_RUN" -eq 1 ]; then
    plan "download nvm install.sh from tag v${NVM_VERSION} (pinned tag, not 'master')"
    plan "  show size + sha256, then run it with bash (no curl|bash)"
    plan "  installs to $NVM_DIR"
  else
    step "Installing nvm v${NVM_VERSION}"
    tmp="$(mktemp -d)"
    if fetch "$nvm_url" "$tmp/nvm-install.sh"; then
      DOWNLOAD_HAPPENED=1
      OBSERVED_SHA["nvm-install.sh@v${NVM_VERSION}"]="$(sha256_of "$tmp/nvm-install.sh")"
      info "sha256 ${OBSERVED_SHA["nvm-install.sh@v${NVM_VERSION}"]}"
      # Downloaded first and pinned to a tag rather than a branch, so the content is at least
      # immutable. nvm publishes no checksum for install.sh; pinning the tag is the strongest
      # available guarantee and is stated as such rather than dressed up as verification.
      PROFILE="${PROFILE:-/dev/null}" METHOD=script bash "$tmp/nvm-install.sh" >"$tmp/log" 2>&1 \
        || { fail_step "node npm" "nvm installer returned non-zero"; tail_log "$tmp/log"; }
    else
      fail_step "node npm" "nvm: download failed"
    fi
    rm -rf "$tmp"
  fi

  if [ "$DRY_RUN" -eq 1 ]; then
    plan "nvm install ${NODE_VERSION}  (Node LTS line) + set as default"
    STATUS[node]="would install"; STATUS[npm]="would install"
    return 0
  fi

  [ -s "$NVM_DIR/nvm.sh" ] || return 1

  step "Installing Node ${NODE_VERSION} via nvm"
  log="$(mktemp)"
  # Run nvm in a SUBSHELL, with $PREFIX unset, and with -u and pipefail off.
  #
  #   - `unset PREFIX`: this is the bug. nvm's nvm_die_on_prefix() (nvm.sh, v0.40.x) does
  #         if [ -n "${PREFIX-}" ] && [ "$(nvm_version_path "$(node -v)")" != "${PREFIX}" ];
  #     then prints "nvm is not compatible with the \"PREFIX\" environment variable" and returns
  #     3 -- because npm reads $PREFIX and would install globals somewhere nvm does not manage.
  #     `${PREFIX-}` is a SHELL parameter test, not an environment lookup, and nvm.sh is sourced
  #     into this shell, so this script's own unexported --prefix variable (default
  #     ~/.local/bin) trips it. The check lives in `nvm use`, which `nvm install` reaches through
  #     nvm_use_if_needed() only AFTER the tarball is unpacked -- so `nvm install` exits non-zero
  #     with the version fully installed on disk. That is precisely the reported symptom:
  #     "WARNING: nvm install 24.19.0 failed" beside a populated
  #     ~/.nvm/versions/node/v24.19.0/bin. npm_config_prefix and NPM_CONFIG_PREFIX are rejected
  #     by the same function, a few lines further down, and are unset for the same reason.
  #   - subshell: nvm.sh defines several dozen functions and rewrites PATH in whatever shell
  #     sources it. Containing that also means PREFIX is restored by construction rather than by
  #     remembering to put it back.
  #   - `set +o pipefail`: nvm's internals pipe into `head`/`tail` and a closed pipe would
  #     otherwise turn a successful step into a failure.
  #
  # Output is captured rather than discarded so a genuine failure can be shown, not just counted.
  (
    unset PREFIX npm_config_prefix NPM_CONFIG_PREFIX
    set +u
    set +o pipefail
    # shellcheck disable=SC1091
    . "$NVM_DIR/nvm.sh"
    nvm install "$NODE_VERSION" || exit 1
    nvm alias default "$NODE_VERSION" || true
  ) >"$log" 2>&1 || rc=$?

  if [ "$rc" -ne 0 ]; then
    fail_step "node npm" "nvm install ${NODE_VERSION} failed (exit $rc)"
    tail_log "$log"
  fi
  rm -f "$log"

  # Whether or not nvm reported success, the binaries may be on disk. Nothing is claimed here;
  # link_runtimes() links what exists and resolve_tool_status() decides what to report.
  return 0
}

install_bun() {
  # bun and deno publish no standalone pinned binary install path that they support; the
  # official installer script is it. We still download the installer to disk first, report its
  # size and digest, and pass the pinned version to it -- so what runs is at least inspectable
  # and the runtime version is pinned. What we cannot do is verify the installer's own contents
  # against a publisher checksum, because neither project publishes one. That is a real gap and
  # it is the reason these two are optional and gated behind --with-runtimes.
  local url="https://bun.sh/install" tmp
  if [ "$DRY_RUN" -eq 1 ]; then
    plan "download $url to disk, show size + sha256, then: bash install.sh bun-v${BUN_VERSION}"
    plan "  installs to \$HOME/.bun  (no checksum published by the project -- version pin only)"
    STATUS[bun]="would install"
    return 0
  fi
  step "Installing bun v${BUN_VERSION}"
  # Both installers unpack a zip. Without unzip they fail after downloading, which is the most
  # likely reason for a run where node arrived (nvm ships a tarball) and bun and deno did not.
  have unzip || warn "bun's installer needs 'unzip'; install it first if this fails
         (sudo apt-get install -y unzip)"
  tmp="$(mktemp -d)"
  if fetch "$url" "$tmp/bun-install.sh"; then
    DOWNLOAD_HAPPENED=1
    OBSERVED_SHA["bun-install.sh"]="$(sha256_of "$tmp/bun-install.sh")"
    info "sha256 ${OBSERVED_SHA["bun-install.sh"]}  (no publisher checksum exists to compare against)"
    bash "$tmp/bun-install.sh" "bun-v${BUN_VERSION}" >"$tmp/log" 2>&1 \
      || { fail_step bun "bun installer failed"; tail_log "$tmp/log"; }
  else
    fail_step bun "bun: download failed"
  fi
  rm -rf "$tmp"
}

install_deno() {
  local url="https://deno.land/install.sh" tmp
  if [ "$DRY_RUN" -eq 1 ]; then
    plan "download $url to disk, show size + sha256, then: sh install.sh v${DENO_VERSION}"
    plan "  installs to \$HOME/.deno  (no checksum published by the project -- version pin only)"
    STATUS[deno]="would install"
    return 0
  fi
  step "Installing deno v${DENO_VERSION}"
  have unzip || warn "deno's installer needs 'unzip'; install it first if this fails
         (sudo apt-get install -y unzip)"
  tmp="$(mktemp -d)"
  if fetch "$url" "$tmp/deno-install.sh"; then
    DOWNLOAD_HAPPENED=1
    OBSERVED_SHA["deno-install.sh"]="$(sha256_of "$tmp/deno-install.sh")"
    info "sha256 ${OBSERVED_SHA["deno-install.sh"]}  (no publisher checksum exists to compare against)"
    DENO_INSTALL="$HOME/.deno" sh "$tmp/deno-install.sh" "v${DENO_VERSION}" >"$tmp/log" 2>&1 \
      || { fail_step deno "deno installer failed"; tail_log "$tmp/log"; }
  else
    fail_step deno "deno: download failed"
  fi
  rm -rf "$tmp"
}

# ---------------------------------------------------------------------------------------------
# Making the runtimes reachable -- the part all three installers leave undone.
#
# nvm, bun and deno each "wire themselves up" by appending a PATH line to a shell rc file. Three
# separate reasons that is not enough here:
#   - nvm is invoked with PROFILE=/dev/null on purpose, so it writes nothing;
#   - bun's and deno's installers only edit an rc file they can find, and say so in output this
#     script captures rather than shows;
#   - and even a successful rc edit lands in ~/.bashrc, which non-interactive shells never read.
#     Ubuntu's ~/.bashrc opens with an explicit early return for exactly that case. The audit
#     runs everything through `bash -c`. A tool wired up only there does not exist to it.
#
# So the binaries are symlinked into $PREFIX (~/.local/bin by default), which Ubuntu's ~/.profile
# puts on the exported PATH -- inherited by every child process, interactive or not. That is why
# the six scanners worked on the reporting machine and the three runtimes did not.
# ---------------------------------------------------------------------------------------------
newest_nvm_bin() { # -> the bin/ of the newest installed Node, or nothing
  local newest
  [ -d "$NVM_DIR/versions/node" ] || return 1
  # Resolve rather than assume v$NODE_VERSION: nvm resolves aliases and may land a different
  # patch, an older tree may still be sitting there, and the operator may have installed by hand.
  newest="$(ls -1 "$NVM_DIR/versions/node" 2>/dev/null | sed 's/^v//' \
            | sort -V | tail -1)"
  [ -n "$newest" ] || return 1
  [ -d "$NVM_DIR/versions/node/v${newest}/bin" ] || return 1
  printf '%s' "$NVM_DIR/versions/node/v${newest}/bin"
}

link_binary() { # link_binary <name> <target>
  local name="$1" target="$2" dest="$PREFIX/$name"
  [ -e "$target" ] || return 1
  if [ "$DRY_RUN" -eq 1 ]; then plan "ln -sfn $target $dest"; return 0; fi
  mkdir -p "$PREFIX" || { warn "could not create $PREFIX"; return 1; }
  if [ -e "$dest" ] && [ ! -L "$dest" ]; then
    warn "$dest exists and is not a symlink -- leaving it alone rather than overwriting a real
         binary. Remove it yourself if you want $target used instead."
    return 1
  fi
  ln -sfn "$target" "$dest" || { warn "could not link $dest -> $target"; return 1; }
  info "linked $dest -> $target"
  return 0
}

link_runtimes() {
  local bin name
  if [ "$DRY_RUN" -eq 1 ]; then
    plan "symlink node/npm/npx/corepack (newest $NVM_DIR/versions/node/*/bin), \$HOME/.bun/bin/bun,"
    plan "  bunx and \$HOME/.deno/bin/deno into $PREFIX -- the installers only offer to edit a"
    plan "  shell rc file, which a non-interactive 'bash -c' never reads"
    return 0
  fi

  # Only link what a non-interactive shell cannot already resolve. Linking unconditionally would
  # let an nvm Node quietly shadow a system one the operator meant to use.
  bin="$(newest_nvm_bin || true)"
  if [ -n "$bin" ]; then
    # npm, npx and corepack in nvm's bin/ are THEMSELVES symlinks, into ../lib/node_modules/...,
    # and those targets are `#!/usr/bin/env node` scripts. A symlink to a symlink resolves fine,
    # but the script at the end of the chain still needs `node` on PATH to run at all -- which is
    # why node is linked first, and why nothing is reported installed until it has been executed.
    for name in node npm npx corepack; do
      reachable_noninteractive "$name" >/dev/null || link_binary "$name" "$bin/$name"
    done
  fi
  for name in bun bunx; do
    reachable_noninteractive "$name" >/dev/null || link_binary "$name" "$HOME/.bun/bin/$name"
  done
  reachable_noninteractive deno >/dev/null || link_binary deno "$HOME/.deno/bin/deno"
  hash -r 2>/dev/null || true
}

# ---------------------------------------------------------------------------------------------
# Per-tool install dispatch
# ---------------------------------------------------------------------------------------------
install_one() { # install_one <tool>
  local tool="$1" a arch_gl arch_std arch_trivy
  a="$(arch_slug)"
  arch_gl="$(printf '%s' "$a" | awk '{print $1}')"
  arch_std="$(printf '%s' "$a" | awk '{print $2}')"
  arch_trivy="$(printf '%s' "$a" | awk '{print $3}')"

  if [ -z "$arch_std" ] && [ "$tool" != "semgrep" ] && [ "$tool" != "checkov" ] \
     && [ "$tool" != "pip-audit" ]; then
    warn "$tool: unsupported architecture $(uname -m); no release binary published"
    STATUS[$tool]="failed"
    return 1
  fi

  case "$tool" in
    semgrep)
      ensure_pipx || { STATUS[$tool]="failed"; return 1; }
      pipx_install semgrep semgrep "$SEMGREP_VERSION" || return 1 ;;
    checkov)
      ensure_pipx || { STATUS[$tool]="failed"; return 1; }
      pipx_install checkov checkov "$CHECKOV_VERSION" || return 1 ;;
    pip-audit)
      ensure_pipx || { STATUS[$tool]="failed"; return 1; }
      pipx_install pip-audit pip-audit "$PIP_AUDIT_VERSION" || return 1 ;;
    gitleaks)
      install_release_binary gitleaks gitleaks/gitleaks "v${GITLEAKS_VERSION}" \
        "gitleaks_${GITLEAKS_VERSION}_linux_${arch_gl}.tar.gz" \
        "gitleaks_${GITLEAKS_VERSION}_checksums.txt" tar gitleaks "$PIN_SHA256_GITLEAKS" || return 1 ;;
    osv-scanner)
      install_release_binary osv-scanner google/osv-scanner "v${OSV_SCANNER_VERSION}" \
        "osv-scanner_linux_${arch_std}" "osv-scanner_SHA256SUMS" raw osv-scanner \
        "$PIN_SHA256_OSV_SCANNER" || return 1 ;;
    trivy)
      # Release tarball rather than the aquasecurity apt repo: the apt route needs sudo, a new
      # signing key and a permanent third-party repository on the machine, all to obtain one
      # static Go binary. The tarball is checksummed and needs no root. Operators who want
      # unattended updates should prefer the apt repo and accept those costs knowingly.
      install_release_binary trivy aquasecurity/trivy "v${TRIVY_VERSION}" \
        "trivy_${TRIVY_VERSION}_Linux-${arch_trivy}.tar.gz" \
        "trivy_${TRIVY_VERSION}_checksums.txt" tar trivy "$PIN_SHA256_TRIVY" || return 1 ;;
    trufflehog)
      install_release_binary trufflehog trufflesecurity/trufflehog "v${TRUFFLEHOG_VERSION}" \
        "trufflehog_${TRUFFLEHOG_VERSION}_linux_${arch_std}.tar.gz" \
        "trufflehog_${TRUFFLEHOG_VERSION}_checksums.txt" tar trufflehog \
        "$PIN_SHA256_TRUFFLEHOG" || return 1 ;;
    *) warn "no install recipe for $tool"; return 1 ;;
  esac
  return 0
}

# ---------------------------------------------------------------------------------------------
# Summary
# ---------------------------------------------------------------------------------------------
RULE="========================================================================================================"
DASH="--------------------------------------------------------------------------------------------------------"

print_path_requirements() {
  local prefix_on_path=1 d tool seen existing
  case ":$NONINTERACTIVE_PATH:" in
    *":$PREFIX:"*) ;;
    *) prefix_on_path=0 ;;
  esac

  # Built from the FINAL statuses, not accumulated as tools are probed: a directory that was
  # unreachable at survey time and has since been linked into $PREFIX is no longer a problem,
  # and listing it would send the operator to fix something already fixed.
  NOT_ON_PATH_DIRS=()
  for tool in "${SEC_TOOLS[@]}" "${RUNTIME_TOOLS[@]}"; do
    [ "${STATUS[$tool]:-}" = "installed-not-on-path" ] || continue
    d="$(dirname "${WHERE[$tool]}")"
    seen=0
    if [ ${#NOT_ON_PATH_DIRS[@]} -gt 0 ]; then
      for existing in "${NOT_ON_PATH_DIRS[@]}"; do
        [ "$existing" = "$d" ] && seen=1
      done
    fi
    [ "$seen" -eq 0 ] && NOT_ON_PATH_DIRS+=("$d")
  done

  [ ${#NOT_ON_PATH_DIRS[@]} -eq 0 ] && [ "$prefix_on_path" -eq 1 ] && return 0

  printf '\n%s\n' "$RULE"
  printf '%s\n'   "ACTION REQUIRED -- PATH"
  printf '%s\n'   "$RULE"
  if [ "$prefix_on_path" -eq 0 ]; then
    printf '%s\n' "$PREFIX is NOT on PATH in a non-interactive shell, so the audit cannot run anything"
    printf '%s\n' "installed there. Add this line to ~/.profile  (NOT ~/.bashrc -- see below):"
    printf '\n%s\n\n' "        export PATH=\"$PREFIX:\$PATH\""
  fi
  if [ ${#NOT_ON_PATH_DIRS[@]} -gt 0 ]; then
    printf '%s\n' "Directories holding a tool this run found but a non-interactive shell cannot reach:"
    for d in "${NOT_ON_PATH_DIRS[@]}"; do printf '        %s\n' "$d"; done
    printf '%s\n' "Re-running this script links those into $PREFIX, which is the durable fix. Adding each"
    printf '%s\n' "one to PATH by hand also works and ages badly -- nvm's path carries a version number."
    printf '\n'
  fi
  cat <<EOPATH
Why ~/.profile and not ~/.bashrc: the audit runs every command through a NON-INTERACTIVE shell
('bash -c ...'), and a non-interactive shell reads no rc file. Ubuntu's ~/.bashrc opens with an
explicit early return for exactly that case, ahead of any PATH line an installer appended to it,
so what you added there is invisible to the audit even though your own terminal finds the tool.
A login shell reads ~/.profile once and EXPORTS the result, which every child process inherits.

  1. add the line above to ~/.profile
  2. log out and back in   (WSL: run 'wsl --shutdown' from Windows, then reopen the distro)
  3. re-check:  bash $0 --check

Ubuntu's stock ~/.profile already adds ~/.local/bin, but only 'if [ -d ... ]', evaluated at login.
If that directory did not exist when you last logged in, a fresh login is the entire fix.
EOPATH
  printf '%s\n' "$RULE"
}

print_summary() {
  local tool st ver cost tools=() after_error=() unusable=()
  tools=("${SEC_TOOLS[@]}")
  [ "$WITH_RUNTIMES" -eq 1 ] && tools+=("${RUNTIME_TOOLS[@]}")

  printf '\n'
  printf '%s\n' "$RULE"
  printf '%-13s %-22s %-18s %s\n' "TOOL" "STATUS" "VERSION" "WHAT ITS ABSENCE COSTS THE AUDIT"
  printf '%s\n' "$DASH"
  for tool in "${tools[@]}"; do
    st="${STATUS[$tool]:-MISSING}"
    ver="${FOUNDVER[$tool]:--}"
    cost="${COST[$tool]:-}"
    case "$st" in
      present|installed|upgraded) cost="(covered)" ;;
      *-after-error) cost="(covered -- but this run logged an error for it; see below)"
                     after_error+=("$tool") ;;
      installed-not-on-path|probe-failed) unusable+=("$tool") ;;
    esac
    printf '%-13s %-22s %-18s %s\n' "$tool" "$st" "$ver" "$cost"
  done
  if [ "$WITH_RUNTIMES" -eq 0 ]; then
    printf '%-13s %-22s %-18s %s\n' "node/bun/deno" "not requested" "-" \
      "Pass --with-runtimes if the project's own checks must be runnable."
  fi
  printf '%s\n' "$RULE"

  # C: never let the table be the last word when the log said otherwise.
  if [ ${#after_error[@]} -gt 0 ]; then
    printf '\n%s\n' "Installed DESPITE a logged failure -- both statements are true and both stand:"
    for tool in "${after_error[@]}"; do
      printf '  %-12s logged: %s\n' "$tool" "${STEP_ERROR[$tool]}"
      printf '  %-12s but a non-interactive shell now runs it: %s (%s)\n' \
        "" "${WHERE[$tool]}" "${FOUNDVER[$tool]}"
    done
    printf '%s\n' "  A fallback or a partial install can produce this. It is reported rather than resolved"
    printf '%s\n' "  silently, because the version you got may not be the version that was asked for."
  fi

  if [ ${#unusable[@]} -gt 0 ]; then
    printf '\n%s\n' "On disk but NOT USABLE by the audit:"
    for tool in "${unusable[@]}"; do
      case "${STATUS[$tool]}" in
        installed-not-on-path)
          printf '  %-12s at %s -- no non-interactive shell resolves it\n' "$tool" "${WHERE[$tool]}" ;;
        probe-failed)
          printf '  %-12s at %s -- reachable, but '\''%s'\'' failed: %s\n' \
            "$tool" "${WHERE[$tool]}" "${VERSION_CMD[$tool]}" "${FOUNDVER[$tool]}" ;;
      esac
    done
    printf '%s\n' "  These are counted as missing above, because that is what they are to the audit."
  fi

  local missing=0
  for tool in "${tools[@]}"; do
    case "${STATUS[$tool]:-MISSING}" in
      present|installed|upgraded|*-after-error|would\ install) ;;
      *) missing=$((missing + 1)) ;;
    esac
  done

  if [ "$missing" -gt 0 ]; then
    printf '\n%s\n' "$missing tool(s) still missing. Record them: absent tooling must be listed in the"
    printf '%s\n'   "run's 06-coverage-and-limitations.md whether or not it was ever installable."
  fi

  if [ "$DOWNLOAD_HAPPENED" -eq 1 ] && [ ${#OBSERVED_SHA[@]} -gt 0 ]; then
    printf '\nObserved SHA-256 of everything downloaded this run.\n'
    printf 'Confirm these independently, then paste them into the PIN_SHA256_* block at the top\n'
    printf 'of this script to convert same-origin checksum verification into a real pin.\n\n'
    local k
    for k in "${!OBSERVED_SHA[@]}"; do
      printf '  %s  %s\n' "${OBSERVED_SHA[$k]}" "$k"
    done
  fi

  print_path_requirements
}

# ---------------------------------------------------------------------------------------------
# Modes
# ---------------------------------------------------------------------------------------------
survey() { # fills STATUS/FOUNDVER/WHERE from what a non-interactive shell can actually run
  local tool tools=()
  tools=("${SEC_TOOLS[@]}" "${RUNTIME_TOOLS[@]}")
  for tool in "${tools[@]}"; do
    resolve_tool_status "$tool" present || true
    [ -n "${FOUNDVER[$tool]:-}" ] || FOUNDVER[$tool]="unknown"
  done
}

print_inventory_line() {
  local tool="$1" st="${STATUS[$tool]}"
  case "$st" in
    present)
      printf '    %-13s %-22s %s\n' "$tool" "present" "${FOUNDVER[$tool]}   (${WHERE[$tool]})" ;;
    installed-not-on-path)
      printf '    %-13s %-22s %s\n' "$tool" "$st" "on disk at ${WHERE[$tool]}"
      printf '    %-13s %-22s %s\n' "" "" "no non-interactive shell resolves it -- see the PATH block below" ;;
    probe-failed)
      printf '    %-13s %-22s %s\n' "$tool" "$st" \
        "at ${WHERE[$tool]}, but '${VERSION_CMD[$tool]}' -> ${FOUNDVER[$tool]}" ;;
    *)
      printf '    %-13s %-22s %s\n' "$tool" "MISSING" "${COST[$tool]}" ;;
  esac
}

do_check() {
  say "security-audit toolchain -- pre-flight check"
  say "host: $(uname -s) $(uname -m)  $(is_wsl && echo '(WSL)' || echo '(native)')  prefix: $PREFIX"

  step "Windows PATH interop"
  check_windows_path_shadowing

  step "Tool inventory"
  info "'present' means a NON-INTERACTIVE shell resolves it and it answered its version probe."
  info "Nothing here is inferred from a file existing at a known path."
  survey
  local tool present=0 absent=0
  for tool in "${SEC_TOOLS[@]}"; do
    print_inventory_line "$tool"
    if [ "${STATUS[$tool]}" = "present" ]; then
      present=$((present + 1))
    else
      absent=$((absent + 1))
    fi
  done
  step "Runtimes (optional)"
  for tool in "${RUNTIME_TOOLS[@]}"; do
    print_inventory_line "$tool"
  done

  printf '\n%s\n' "Security tools: $present usable, $absent not."
  if [ "$absent" -gt 0 ]; then
    printf '%s\n' "To provision:  bash $0 [--with-runtimes]"
    printf '%s\n' "Whatever remains missing at audit time must be recorded in the run's"
    printf '%s\n' "06-coverage-and-limitations.md -- thin coverage has to be visible, not silent."
  fi
  print_path_requirements
  exit 0   # --check is a report, never a gate. Always 0.
}

do_install() {
  say "security-audit toolchain -- provisioning"
  say "host: $(uname -s) $(uname -m)  $(is_wsl && echo '(WSL)' || echo '(native)')"
  say "prefix: $PREFIX   upgrade: $UPGRADE   runtimes: $WITH_RUNTIMES   dry-run: $DRY_RUN"

  for c in curl tar sha256sum install mktemp; do
    have "$c" || die "required command '$c' is missing. Install it first (apt-get install curl tar coreutils)."
  done

  step "Windows PATH interop"
  check_windows_path_shadowing

  step "Existing tools"
  survey
  for tool in "${SEC_TOOLS[@]}"; do
    print_inventory_line "$tool"
  done

  # Pre-flight the sudo question before touching anything, so we never stall mid-run.
  local needs_python=0
  for tool in semgrep checkov pip-audit; do
    case "${STATUS[$tool]}" in
      present) [ "$UPGRADE" -eq 1 ] && needs_python=1 ;;
      *) needs_python=1 ;;
    esac
  done
  if [ "$needs_python" -eq 1 ] && ! have pipx; then
    if ! python3 -c 'import venv' >/dev/null 2>&1; then
      require_sudo_for "apt-get install -y python3-venv"
    fi
    if ! python3 -m pip --version >/dev/null 2>&1; then
      require_sudo_for "apt-get install -y pipx"
    fi
  fi

  if [ ${#SUDO_STEPS[@]} -gt 0 ]; then
    step "Root privileges required"
    info "These steps cannot be done as an unprivileged user:"
    for s in "${SUDO_STEPS[@]}"; do info "  - $s"; done
    if sudo_usable; then
      info "sudo is available without a prompt; they will be run."
    elif [ "$DRY_RUN" -eq 1 ]; then
      info "(dry run: not checking whether sudo would succeed)"
    else
      printf '\n' >&2
      die "sudo is not available non-interactively, and this script will not prompt mid-run.
       Run the commands above yourself (or 'sudo -v' first to cache credentials), then
       re-run this script. Everything else it does is user-local and needs no root."
    fi
  fi

  step "Security tools"
  for tool in "${SEC_TOOLS[@]}"; do
    if [ "$UPGRADE" -eq 0 ]; then
      case "${STATUS[$tool]}" in
        present)
          info "$tool ${FOUNDVER[$tool]} already present -- skipping (use --upgrade to reinstall)"
          continue ;;
        installed-not-on-path)
          # Reinstalling would change nothing: the binary is fine, the PATH is not.
          info "$tool is on disk at ${WHERE[$tool]} but no non-interactive shell can reach it."
          info "  Not reinstalling -- fix PATH instead; the block at the end says how."
          continue ;;
      esac
    fi
    local was="${STATUS[$tool]}"
    printf '\n  -- %s --\n' "$tool"
    if install_one "$tool"; then
      if [ "$DRY_RUN" -eq 0 ]; then
        hash -r 2>/dev/null || true
        # The single gate: reachable from `bash -c` AND answers its version probe, or it does
        # not count. "install exited 0" is not evidence and never was.
        if ! resolve_tool_status "$tool" \
             "$([ "$was" = "present" ] && echo upgraded || echo installed)"; then
          case "${STATUS[$tool]}" in
            installed-not-on-path)
              warn "$tool: installed to ${WHERE[$tool]}, but a non-interactive shell cannot
         resolve it, so the audit cannot use it. See the PATH block at the end." ;;
            probe-failed)
              warn "$tool: installed and on PATH, but '${VERSION_CMD[$tool]}' did not succeed
         (${FOUNDVER[$tool]}). Not counting it as installed." ;;
            *)
              STATUS[$tool]="failed"
              fail_step "$tool" "$tool: install reported success but produced no runnable '$tool'" ;;
          esac
        fi
      fi
    else
      [ "${STATUS[$tool]:-}" = "failed" ] || STATUS[$tool]="failed"
    fi
  done

  if [ "$WITH_RUNTIMES" -eq 1 ]; then
    step "Runtimes"
    # Keyed off the resolved status, not `have`: a node that only this script's discovery PATH
    # can see is precisely the case that must NOT be skipped -- linking it is the fix.
    if [ "${STATUS[node]}" = "present" ] && [ "$UPGRADE" -eq 0 ]; then
      info "node ${FOUNDVER[node]} already present -- skipping"
    else
      install_nvm_and_node
    fi
    if [ "${STATUS[bun]}" = "present" ] && [ "$UPGRADE" -eq 0 ]; then
      info "bun ${FOUNDVER[bun]} already present -- skipping"
    else
      install_bun
    fi
    if [ "${STATUS[deno]}" = "present" ] && [ "$UPGRADE" -eq 0 ]; then
      info "deno ${FOUNDVER[deno]} already present -- skipping"
    else
      install_deno
    fi

    step "Linking runtimes into $PREFIX"
    link_runtimes

    if [ "$DRY_RUN" -eq 0 ]; then
      hash -r 2>/dev/null || true
      for tool in "${RUNTIME_TOOLS[@]}"; do
        local was_rt="${STATUS[$tool]}"
        resolve_tool_status "$tool" \
          "$([ "$was_rt" = "present" ] && echo present || echo installed)" || true
      done
    fi
  fi

  print_summary

  if [ "$DRY_RUN" -eq 1 ]; then
    printf '\n%s\n' "Dry run complete. Nothing was downloaded, written or modified."
  else
    printf '\n%s\n' "Done. Verify with:  bash $0 --check"
    printf '%s\n'   "Anything reported installed above was executed through a non-interactive shell to"
    printf '%s\n'   "earn that word, so it is already usable by the audit -- no new shell required."
  fi
}

case "$MODE" in
  check)   do_check ;;
  install) do_install ;;
esac
