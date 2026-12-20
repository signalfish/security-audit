#!/usr/bin/env python3
"""Fetch and cache the official OWASP ASVS 5.0.0 requirement catalogue.

Requirement IDs must be quoted from the real catalogue, never from memory. This
script discovers the CSV/JSON asset from the OWASP/ASVS GitHub release, caches it
under the skill directory, and prints the cache path.

Exit codes:
    0    catalogue available (freshly fetched or already cached)
    1    unavailable -- caller must fall back to chapter-level citations only. This
         includes a catalogue that was downloaded but could not be saved to the cache
         (a read-only skill directory): the message says which, and the fix
    70   internal error -- a defect in this script, not a finding about the repository
    130  interrupted

Usage:
    python3 fetch_asvs.py [--refresh]
"""
from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import sys
import traceback
import urllib.error
import urllib.request
from pathlib import Path

SCRIPT = "fetch_asvs.py"

SKILL_DIR = Path(__file__).resolve().parent.parent
CACHE = SKILL_DIR / "cache"
TIMEOUT = 30
UA = {"User-Agent": "claude-security-audit-skill"}

RELEASES_API = "https://api.github.com/repos/OWASP/ASVS/releases"
BASE = "https://raw.githubusercontent.com/OWASP/ASVS"
STEM = "OWASP_Application_Security_Verification_Standard_5.0.0_en"
FALLBACKS = [
    f"{BASE}/v5.0.0/5.0/docs_en/{STEM}.csv",
    f"{BASE}/v5.0.0/5.0/docs_en/{STEM}.json",
    f"{BASE}/v5.0.0/5.0/docs_en/{STEM}.flat.json",
    f"{BASE}/master/5.0/docs_en/{STEM}.csv",
    f"{BASE}/master/5.0/docs_en/{STEM}.json",
    f"{BASE}/master/5.0/{STEM}.csv",
]


def get(url: str) -> bytes | None:
    """urllib first; fall back to curl, which often succeeds where urllib is
    blocked by a corporate proxy."""
    try:
        req = urllib.request.Request(url, headers=UA)
        with urllib.request.urlopen(req, timeout=TIMEOUT) as r:
            if r.status == 200:
                return r.read()
    except (urllib.error.URLError, urllib.error.HTTPError, OSError, ValueError):
        pass
    if shutil.which("curl"):
        try:
            out = subprocess.run(
                ["curl", "-fsSL", "--max-time", str(TIMEOUT), url],
                capture_output=True, timeout=TIMEOUT + 10)
            if out.returncode == 0 and out.stdout:
                return out.stdout
        except (OSError, subprocess.SubprocessError):
            pass
    return None


def discover() -> list[str]:
    """Find 5.0.x CSV/JSON assets from the GitHub releases API."""
    raw = get(RELEASES_API)
    if not raw:
        return []
    try:
        releases = json.loads(raw)
    except (json.JSONDecodeError, UnicodeDecodeError):
        return []
    # A rate-limited or proxied API answers with an object, not a list of releases.
    if not isinstance(releases, list):
        return []
    urls: list[str] = []
    for rel in releases:
        if not isinstance(rel, dict):
            continue
        tag = str(rel.get("tag_name", ""))
        if not tag.lstrip("v").startswith("5.0"):
            continue
        assets = rel.get("assets")
        for asset in assets if isinstance(assets, list) else []:
            if not isinstance(asset, dict):
                continue
            name = str(asset.get("name", "")).lower()
            if name.endswith((".csv", ".json")) and "en" in name:
                url = asset.get("browser_download_url")
                if url:
                    urls.append(url)
    return urls


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--refresh", action="store_true", help="Re-download even if cached")
    args = ap.parse_args()

    if not args.refresh:
        for cached in sorted(CACHE.glob("asvs-5.0*")) if CACHE.is_dir() else []:
            if cached.is_file() and cached.stat().st_size > 1000:
                print(json.dumps({
                    "status": "cached", "path": str(cached),
                    "note": "ASVS requirement IDs may be cited from this file only.",
                }, indent=2))
                return 0

    candidates = discover() + FALLBACKS
    for url in candidates:
        data = get(url)
        if not data or len(data) < 1000:
            continue
        ext = ".json" if url.lower().endswith(".json") else ".csv"
        dest = CACHE / f"asvs-5.0.0{ext}"
        try:
            CACHE.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(data)
        except OSError as exc:
            # The download worked and the file still cannot be cited from: an ID is
            # citable only from a file the units can open. Unavailable, said plainly.
            print(json.dumps({
                "status": "unavailable",
                "reason": f"downloaded from {url} but could not save it to {dest}: {exc}",
                "action_required": (
                    "Cite ASVS at CHAPTER level only and mark every mapping "
                    "'chapter-level (ID unverified)'. Do NOT write requirement IDs "
                    "from memory."),
                "manual_fix": (f"Make {CACHE} writable, or save the file there by hand, "
                               "then re-run this script to confirm."),
            }, indent=2), file=sys.stderr)
            return 1
        print(json.dumps({
            "status": "fetched", "path": str(dest), "source": url,
            "bytes": len(data),
            "note": "ASVS requirement IDs may be cited from this file only.",
        }, indent=2))
        return 0

    print(json.dumps({
        "status": "unavailable",
        "action_required": (
            "Cite ASVS at CHAPTER level only (e.g. 'ASVS 5.0 V8 Authorization') and mark "
            "every mapping 'chapter-level (ID unverified)'. Do NOT write requirement IDs "
            "from memory."
        ),
        "manual_fix": (
            f"To enable ID-level citation, download the ASVS 5.0.0 CSV or JSON from "
            f"https://github.com/OWASP/ASVS/tree/v5.0.0/5.0/docs_en and save it as "
            f"{CACHE / 'asvs-5.0.0.csv'} (or .json). Re-run this script to confirm."
        ),
        "tried": len(candidates),
    }, indent=2), file=sys.stderr)
    return 1


def _guarded_main() -> int:
    """Exit 130 on Ctrl-C and 70 on anything unexpected, never a bare traceback that an
    orchestrator might read as a result. SystemExit (argparse, explicit exits) passes."""
    try:
        return main()
    except KeyboardInterrupt:
        print(f"{SCRIPT}: interrupted", file=sys.stderr)
        return 130
    except Exception as exc:  # noqa: BLE001 -- the whole point is to catch everything
        print(f"{SCRIPT}: INTERNAL ERROR ({type(exc).__name__}: {exc}). This is a defect "
              "in the security-audit skill, not a finding about the repository. Stop the "
              "run and report this message verbatim.", file=sys.stderr)
        traceback.print_exc()
        return 70


if __name__ == "__main__":
    sys.exit(_guarded_main())
