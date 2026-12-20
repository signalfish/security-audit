#!/bin/bash
# Setup script for a Claude Code cloud environment that runs /security-audit.
#
# Paste this whole file into the environment's "Setup script" box (Claude app: Project
# settings, Environment, Add cloud environment). It runs as root before each new cloud
# session starts, and its result is cached, so the scanners are already on PATH when the
# audit's preflight looks for them. Network access must be Trusted or wider: it downloads
# from github.com (release binaries) and pypi.org (semgrep, checkov, pip-audit).
#
# This is the cloud counterpart of scripts/setup_toolchain.sh, which provisions WSL. It is
# self-contained because a setup script runs before any repository is available to it.
# The versions are the ones setup_toolchain.sh pins -- tests/test_preflight.py fails if the
# two drift -- and every download is checked against the checksums file its project
# publishes for the same tag.
#
# It always exits 0: a failed setup script stops the cloud session from starting at all,
# which would block every thread, not only audits. A tool that fails to install is reported
# here and then stopped on by the audit's preflight, which names it.

GITLEAKS_VERSION="8.30.1"
OSV_SCANNER_VERSION="2.5.1"
TRIVY_VERSION="0.74.0"
TRUFFLEHOG_VERSION="3.97.0"
SEMGREP_VERSION="1.173.0"
CHECKOV_VERSION="3.3.12"
PIP_AUDIT_VERSION="2.10.1"

BIN="${BIN:-/usr/local/bin}"
GH=https://github.com
export PIPX_HOME="${PIPX_HOME:-/opt/pipx}" PIPX_BIN_DIR="$BIN"

verify() { # file, checksums file, asset name
  local want
  want="$(grep -E "[[:space:]]\*?$3\$" "$2" | awk '{print $1}' | head -1)"
  [ -n "$want" ] && [ "$(sha256sum "$1" | awk '{print $1}')" = "$want" ]
}

release() { # name, url-dir, asset, checksums asset, member-in-tarball (empty = asset is the binary)
  local name="$1" dir="$2" asset="$3" sums="$4" member="$5" tmp
  if command -v "$name" >/dev/null 2>&1; then echo "ok   $name already present"; return; fi
  tmp="$(mktemp -d)"
  if curl -fsSL --proto =https -o "$tmp/$asset" "$GH/$dir/$asset" \
     && curl -fsSL --proto =https -o "$tmp/sums" "$GH/$dir/$sums" \
     && verify "$tmp/$asset" "$tmp/sums" "$asset"; then
    if [ -n "$member" ]; then
      tar -xzf "$tmp/$asset" -C "$tmp" "$member" && install -m 0755 "$tmp/$member" "$BIN/$name"
    else
      install -m 0755 "$tmp/$asset" "$BIN/$name"
    fi && echo "ok   $name installed" || echo "FAIL $name: unpack or install failed"
  else
    echo "FAIL $name: download or checksum verification failed"
  fi
  rm -rf "$tmp"
}

python_tool() { # name, version
  local name="$1" version="$2"
  if command -v "$name" >/dev/null 2>&1; then echo "ok   $name already present"; return; fi
  # uv is on the cloud image and installs these in about a minute; pipx takes several,
  # and a setup script that runs past roughly five minutes is not cached -- every new
  # session in the project would wait for it again.
  if command -v uv >/dev/null 2>&1; then
    UV_TOOL_BIN_DIR="$BIN" UV_TOOL_DIR="${UV_TOOL_DIR:-/opt/uv-tools}" \
      uv tool install --quiet "$name==$version" >/dev/null 2>&1 \
      && { echo "ok   $name installed"; return; }
  fi
  if ! command -v pipx >/dev/null 2>&1 && ! python3 -m pipx --version >/dev/null 2>&1; then
    python3 -m pip install --quiet --break-system-packages pipx >/dev/null 2>&1 \
      || python3 -m pip install --quiet pipx >/dev/null 2>&1
  fi
  python3 -m pipx install --quiet "$name==$version" >/dev/null 2>&1 \
    && echo "ok   $name installed" || echo "FAIL $name: could not be installed"
}

# In parallel: the downloads and the three Python installs are independent, and the
# total has to stay inside the cache limit above.
release gitleaks "gitleaks/gitleaks/releases/download/v$GITLEAKS_VERSION" \
  "gitleaks_${GITLEAKS_VERSION}_linux_x64.tar.gz" "gitleaks_${GITLEAKS_VERSION}_checksums.txt" gitleaks &
release trufflehog "trufflesecurity/trufflehog/releases/download/v$TRUFFLEHOG_VERSION" \
  "trufflehog_${TRUFFLEHOG_VERSION}_linux_amd64.tar.gz" "trufflehog_${TRUFFLEHOG_VERSION}_checksums.txt" trufflehog &
release osv-scanner "google/osv-scanner/releases/download/v$OSV_SCANNER_VERSION" \
  "osv-scanner_linux_amd64" "osv-scanner_SHA256SUMS" "" &
release trivy "aquasecurity/trivy/releases/download/v$TRIVY_VERSION" \
  "trivy_${TRIVY_VERSION}_Linux-64bit.tar.gz" "trivy_${TRIVY_VERSION}_checksums.txt" trivy &
python_tool semgrep "$SEMGREP_VERSION" &
python_tool checkov "$CHECKOV_VERSION" &
python_tool pip-audit "$PIP_AUDIT_VERSION" &
wait

exit 0
