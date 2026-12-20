#!/usr/bin/env python3
"""Build a cryptographic inventory of the repository and classify each algorithm for
post-quantum readiness.

Before 2.9.0 the V11 review looked for broken primitives -- MD5, DES, ECB, short RSA
keys -- and had no position at all on algorithms that are sound today and will not be
once a cryptographically relevant quantum computer exists. RSA, elliptic-curve and
finite-field Diffie-Hellman key exchange and signatures all fall to Shor's algorithm.
NIST IR 8547 deprecates them after 2030 and disallows them after 2035, and the UK
NCSC's migration timeline ends in the same year. Key exchange is the urgent half:
traffic recorded today can be decrypted later ("harvest now, decrypt later"), so data
that must stay confidential past the mid-2030s is already exposed if its key exchange
is classical-only.

This script makes the first step mechanical: it finds every place the repository names
an asymmetric algorithm, a symmetric cipher, a hash or a key/certificate file, and
classifies each against the post-quantum baseline in references/standards.md. ASVS 5.0
asks for exactly this inventory (V11.1.3, and V11.1.4 for the migration plan), and the
SPEC-key-material unit reads it as a starting set.

THE OUTPUT IS A LEAD, NEVER A FINDING. It is text matching. It cannot see a TLS stack's
default key-exchange groups, a managed platform that terminates TLS before the
application, or an algorithm chosen at run time from configuration it cannot read. A
family absent here is not a family absent from the system, and the reviewer must say
which of those it established. A family present here may be a comment, a dead branch or
a test vector, and is a finding only once the reviewer has opened the line.

Profiles
--------
    nist   (default)  NIST FIPS 203/204/205 and NIST IR 8547. AES-128 and SHA-256 are
                      acceptable: Grover's algorithm does not break them in practice,
                      and NIST and the NCSC both retain them.
    cnsa2             NSA CNSA 2.0, for US national security systems and anyone who
                      has adopted it deliberately. Additionally reports AES-128/192,
                      SHA-256, SHA-3 as a general hash, ML-KEM-512/768,
                      ML-DSA-44/65, SLH-DSA, HSS and XMSS^MT, and hybrids NSA has not
                      named for the protocol, as below-profile.

The profile comes from --profile, else `crypto.profile` in
<root>/security-audit/config.yml, else nist. The output records which.

Statuses
--------
    quantum-vulnerable         RSA, ECDSA, EdDSA, DSA, ECDH, X25519/X448, DH
    pre-standard-pqc           Kyber, Dilithium, SPHINCS+, X25519Kyber768Draft00,
                               NTRU Prime -- not the published FIPS; a draft
                               implementation is not ML-KEM or ML-DSA
    pqc-not-yet-standardised   FN-DSA (Falcon), HQC -- selected by NIST, no final FIPS
    hybrid-pqc                 a classical and a NIST PQC algorithm combined, e.g. the
                               TLS group X25519MLKEM768
    pqc                        ML-KEM, ML-DSA, SLH-DSA, LMS/XMSS, or a PQC library
    classically-weak           broken today, quantum or not: MD5, SHA-1, DES, 3DES,
                               RC4, Blowfish, RSA keys under 2048 bits
    legacy-112-bit             SHA-224 and its variants: 112-bit strength, which NIST
                               IR 8547 disallows in 2030
    below-profile              acceptable under nist, not under cnsa2
    acceptable                 AES-256, SHA-384 and above, SHA-3, and (nist) AES-128
                               and SHA-256
    undetermined               a key or certificate file whose algorithm the header
                               does not name

Usage:
    python3 crypto_inventory.py --root <repo> --json-out <run_dir>/crypto-inventory.json
    python3 crypto_inventory.py --profile cnsa2
    python3 crypto_inventory.py                      # current directory, stdout only

What is read
------------
The same file set as detect_stack.py: `git ls-files --cached --others
--exclude-standard`, falling back to a bounded walk; vendored and generated trees,
lockfiles, minified files, files over 1 MB, lines over 2,000 characters, the audit's
own top-level security-audit/ output and this script are skipped. Prose (.md, .rst,
.txt, .adoc) is never scanned: a README saying "we use RSA" is not a call site. Key and
certificate files (.pem, .crt, .key, ...) are scanned for their header line only in
effect -- the match is the header, and no key material is ever copied.

Signals in tests and fixtures are counted under `test_only_*` and do not count towards
`summary`: a test vector for RSA is not the application using RSA.

Output (stdout, and --json-out if given) -- STABLE for the orchestrator:

    {
      "schema_version": "1.0",
      "generated":      "<UTC ISO-8601>",
      "root":           "<absolute path scanned>",
      "profile":        "nist" | "cnsa2",
      "profile_source": "--profile" | "security-audit/config.yml" | "default",
      "files_scanned":  <int>,
      "bytes_read":     <int>,
      "truncated":      <bool>,
      "summary": {"<status>": <int: families with that status>, ...},
      "quantum_vulnerable": ["<family>", ...],
      "pqc_present":        ["<family>", ...],
      "families": [
        {"family": "rsa", "purpose": "<key-establishment|signature|...>",
         "status": "<status>", "note": "<why, or ''>",
         "lines": <int>, "evidence": ["path:line: <match>", ...],
         "test_only_lines": <int>, "test_only_evidence": [...]},
        ...
      ],
      "notes": ["<sentence>", ...]
    }

`families` holds only families that were seen, application or test. `evidence` is
capped at EVIDENCE_CAP items; `lines` is the full count.

Exit codes:
    0    inventory written
    2    bad arguments -- --root is not a directory, --json-out's directory does not
         exist, or crypto.profile in config.yml names a profile this script does not
         know (it is never silently replaced by the default)
    70   internal error: a defect in this script, not a finding about the repository
    130  interrupted
"""
from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import traceback
from datetime import datetime, timezone
from pathlib import Path

SCHEMA_VERSION = "1.0"
SCRIPT_NAME = "crypto_inventory.py"

PROFILES = ("nist", "cnsa2")
EVIDENCE_CAP = 25
MAX_FILE_BYTES = 1_000_000
DEFAULT_MAX_BYTES = 50_000_000
MAX_WALK_FILES = 100_000
MAX_LINE_CHARS = 2000
MATCH_TEXT_CHARS = 80

# Kept in step with detect_stack.py: the two scripts must agree on what the
# repository's code is, or the stack profile and the crypto inventory describe
# different trees.
SKIP_DIRS = frozenset({
    ".git", "node_modules", "vendor", "dist", "build", "target", "out",
    "bower_components", "jspm_packages", "__pycache__", ".venv", "venv", "env",
    ".tox", ".nox", ".mypy_cache", ".pytest_cache", ".ruff_cache", ".next", ".nuxt",
    ".svelte-kit", ".turbo", ".parcel-cache", ".cache", "coverage", "htmlcov",
    "Pods", "DerivedData", ".gradle", ".dart_tool", ".terraform", "site-packages",
})
AUDIT_OUTPUT_PREFIXES = ("security-audit/", "security-review/")
LOCKFILES = frozenset({
    "package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml",
    "bun.lockb", "bun.lock", "poetry.lock", "pdm.lock", "uv.lock", "Pipfile.lock",
    "Cargo.lock", "go.sum", "composer.lock", "Gemfile.lock", "pubspec.lock",
    "Podfile.lock", "packages.lock.json", "gradle.lockfile",
})
PROSE_EXTS = frozenset({".md", ".markdown", ".rst", ".adoc", ".asciidoc", ".txt",
                        ".rtf", ".org"})
SCAN_EXTS = frozenset({
    ".py", ".pyi", ".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".mts", ".cts",
    ".vue", ".svelte", ".astro", ".go", ".rs", ".rb", ".erb", ".rake", ".php",
    ".java", ".kt", ".kts", ".scala", ".groovy", ".gradle", ".cs", ".fs", ".swift",
    ".m", ".mm", ".dart", ".json", ".yaml", ".yml", ".toml", ".xml", ".plist",
    ".properties", ".ini", ".cfg", ".conf", ".env", ".sh", ".bash", ".tf", ".ex",
    ".exs", ".lua", ".pl", ".c", ".cc", ".cpp", ".h", ".hpp", ".proto", ".sql",
    # Key and certificate files: the header names the algorithm.
    ".pem", ".crt", ".cer", ".key", ".pub", ".csr",
})
SCAN_NAMES = frozenset({"Dockerfile", "Makefile", "Caddyfile", "sshd_config",
                        "ssh_config", "Gemfile", "Procfile", ".env"})

_TEST_PATH = re.compile(
    r"(?:^|/)(?:tests?|__tests__|__mocks__|spec|specs|fixtures?|testdata|test-data|"
    r"e2e|cypress|mocks?)/|(?:^|/)test_[^/]+\.py$|_test\.(?:py|go|rb)$|"
    r"\.(?:test|spec)\.[cm]?[jt]sx?$|_spec\.rb$|Tests?\.(?:cs|java|kt)$")

# ---------------------------------------------------------------------------
# Statuses and purposes
# ---------------------------------------------------------------------------
VULN = "quantum-vulnerable"
PRE = "pre-standard-pqc"
NOT_FINAL = "pqc-not-yet-standardised"
HYBRID = "hybrid-pqc"
PQC = "pqc"
WEAK = "classically-weak"
BELOW = "below-profile"
OK = "acceptable"
UNDETERMINED = "undetermined"
LEGACY_112 = "legacy-112-bit"
STATUS_ORDER = (WEAK, VULN, LEGACY_112, PRE, NOT_FINAL, BELOW, UNDETERMINED, HYBRID,
                PQC, OK)

KEX = "key-establishment"
SIG = "signature"
KEX_OR_SIG = "key-establishment-or-signature"
SYM = "symmetric-encryption"
HASH = "hash-or-mac"
LIB = "library"
FILE = "key-or-certificate-file"

# ---------------------------------------------------------------------------
# Signal table. ORDER MATTERS: a signal marked consume=True blanks its match out of the
# line before later signals run, so the hybrid group X25519MLKEM768 is reported once
# as hybrid-pqc and not also as x25519 (quantum-vulnerable) and ml-kem (pqc). Hybrids
# and pre-standard names therefore come first.
#
# Each entry: (family, purpose, nist status, cnsa2 status, note, regex).
# ---------------------------------------------------------------------------
I = re.IGNORECASE

def _s(family, purpose, nist, cnsa2, note, pattern, flags=I, consume=True):
    return (family, purpose, nist, cnsa2, note, re.compile(pattern, flags), consume)


SIGNALS = [
    # --- Hybrids: classical + NIST PQC -------------------------------------------
    _s("hybrid-kem-768", KEX, HYBRID, BELOW,
       "Hybrid key exchange with ML-KEM-768 (e.g. TLS X25519MLKEM768, OpenSSH "
       "mlkem768x25519-sha256). Quantum-resistant under the nist profile; CNSA 2.0 "
       "requires ML-KEM-1024.",
       r"\b(?:x25519[-_]?mlkem[-_]?768|secp256r1[-_]?mlkem[-_]?768|"
       r"mlkem[-_]?768[-_]?x25519(?:[-_]sha256)?|x[-_]?wing)\b"),
    _s("hybrid-kem-1024", KEX, HYBRID, BELOW,
       "Hybrid key exchange with ML-KEM-1024 (e.g. TLS SecP384r1MLKEM1024). CNSA 2.0 "
       "FAQ v2.2 (Oct 2026): a hybrid is compliant only where NSA has published "
       "guidance for that protocol, so under cnsa2 confirm that before crediting it.",
       r"\bsecp384r1[-_]?mlkem[-_]?1024\b"),
    # --- Pre-standard PQC: drafts and non-NIST schemes ----------------------------
    _s("kyber-draft", KEX, PRE, PRE,
       "Pre-standard Kyber, or the draft TLS group X25519Kyber768Draft00. Not FIPS 203 "
       "ML-KEM: the final standard changed the algorithm, and the draft group is being "
       "withdrawn by browsers and servers.",
       r"\b(?:x25519[-_]?kyber[-_]?768[-_]?draft0?0?|(?:crystals[-_]?)?kyber[-_]?"
       r"(?:512|768|1024)?)\b"),
    _s("dilithium-draft", SIG, PRE, PRE,
       "Pre-standard Dilithium. Not FIPS 204 ML-DSA.",
       r"\b(?:crystals[-_]?)?dilithium[-_]?[235]?\b"),
    _s("sphincs-draft", SIG, PRE, PRE,
       "Pre-standard SPHINCS+. Not FIPS 205 SLH-DSA.",
       r"\bsphincs(?:\+|plus)?\b"),
    _s("ntru-or-frodo", KEX, PRE, PRE,
       "A post-quantum scheme NIST did not standardise (NTRU, NTRU Prime as in OpenSSH "
       "sntrup761x25519-sha512, FrodoKEM). Quantum-resistant by design but outside the "
       "NIST baseline.",
       r"\b(?:sntrup761x25519(?:-sha512)?(?:@openssh\.com)?|ntru(?:prime|hps\d*|"
       r"hrss\d*)?|frodo[-_]?kem\w*)\b"),
    # --- Selected by NIST, no final FIPS -----------------------------------------
    _s("fn-dsa", SIG, NOT_FINAL, NOT_FINAL,
       "FN-DSA (Falcon). Selected by NIST; FIPS 206 not yet final, so not an approved "
       "algorithm. The digits are required so the Falcon web framework does not match.",
       r"\b(?:fn[-_]?dsa(?:[-_]?(?:512|1024))?|falcon[-_]?(?:512|1024))\b"),
    _s("hqc", KEX, NOT_FINAL, NOT_FINAL,
       "HQC. Selected by NIST in March 2025 as a backup KEM; no final FIPS.",
       r"\bhqc[-_]?(?:128|192|256)\b"),
    # --- NIST PQC ------------------------------------------------------------------
    _s("ml-kem-1024", KEX, PQC, PQC, "FIPS 203 ML-KEM-1024.",
       r"\bml[-_]?kem[-_]?1024\b"),
    _s("ml-kem", KEX, PQC, BELOW,
       "FIPS 203 ML-KEM (512, 768 or unspecified). CNSA 2.0 requires ML-KEM-1024.",
       r"\bml[-_]?kem(?:[-_]?(?:512|768))?\b"),
    _s("ml-dsa-87", SIG, PQC, PQC, "FIPS 204 ML-DSA-87.",
       r"\bml[-_]?dsa[-_]?87\b"),
    _s("ml-dsa", SIG, PQC, BELOW,
       "FIPS 204 ML-DSA (44, 65 or unspecified). CNSA 2.0 requires ML-DSA-87.",
       r"\bml[-_]?dsa(?:[-_]?(?:44|65))?\b"),
    _s("slh-dsa", SIG, PQC, BELOW,
       "FIPS 205 SLH-DSA. Not in the CNSA 2.0 suite.",
       r"\bslh[-_]?dsa\w*"),
    # Multi-tree variants first, and consuming, so HSS/LMS is not also read as LMS.
    _s("hss-xmssmt", SIG, PQC, BELOW,
       "Multi-tree stateful hash-based signatures (HSS, XMSS^MT; NIST SP 800-208). "
       "Approved by NIST; CNSA 2.0 allows only single-tree LMS and XMSS.",
       r"\b(?:hss(?:[-_/]?lms)?|xmss[-_^]?mt)\b"),
    _s("lms-xmss", SIG, PQC, PQC,
       "Stateful hash-based signatures LMS or XMSS (NIST SP 800-208). Suited to "
       "firmware and software signing; state must never be reused.",
       r"\b(?:lms[-_]sha256\w*|xmss)\b"),
    _s("pqc-library", LIB, PQC, PQC,
       "A post-quantum library. Its presence is not its use: confirm which algorithms "
       "the code actually selects.",
       r"(?:\bliboqs\b|\boqs[-_]?provider\b|\bopen[-_]quantum[-_]safe\b|"
       r"@noble/post-quantum|\bpqcrypto\b|cloudflare/circl|\bliboqs[-_]python\b)"),
    # --- Classically weak: broken today --------------------------------------------
    _s("rsa-short-key", KEX_OR_SIG, WEAK, WEAK,
       "RSA key under 2048 bits: classically weak before quantum is considered.",
       r"(?:rsa:|key_?size\s*[=:]\s*|modulusLength\s*:\s*|RSA\.generate\(\s*|"
       r"genrsa\s+(?:-\S+\s+)*)(?:512|768|1024|1536)\b", consume=False),
    _s("md5", HASH, WEAK, WEAK, "MD5: collision-broken.", r"\bmd5\b"),
    _s("sha1", HASH, WEAK, WEAK, "SHA-1: collision-broken.",
       r"\bsha[-_]?1\b|\bsha1with"),
    _s("des-3des-rc4-blowfish", SYM, WEAK, WEAK,
       "DES, 3DES, RC4 or Blowfish: classically weak.",
       r"\b(?:3des|des[-_]ede3?\w*|triple[-_ ]?des|des[-_]cbc|rc4|arcfour|blowfish)\b"),
    _s("des-3des-rc4-blowfish", SYM, WEAK, WEAK,
       "DES, 3DES, RC4 or Blowfish: classically weak.", r"\bDES\b", flags=0),
    # --- Quantum-vulnerable asymmetric -----------------------------------------------
    _s("rsa", KEX_OR_SIG, VULN, VULN,
       "RSA. Broken by Shor's algorithm whatever the key size. NIST IR 8547: "
       "deprecated after 2030, disallowed after 2035.",
       r"\b(?:gen)?rsa(?:\b|_|ssa|es)|\bssh-rsa\b|\bwithrsa\b"),
    _s("rsa", KEX_OR_SIG, VULN, VULN,
       "RSA. Broken by Shor's algorithm whatever the key size. NIST IR 8547: "
       "deprecated after 2030, disallowed after 2035.",
       r"\b[RP]S(?:256|384|512)\b|withRSA\b", flags=0),
    _s("ecdsa", SIG, VULN, VULN,
       "ECDSA. Broken by Shor's algorithm.",
       r"\becdsa\w*|\bwithecdsa\b"),
    _s("ecdsa", SIG, VULN, VULN, "ECDSA. Broken by Shor's algorithm.",
       r"\bES(?:256K?|384|512)\b|withECDSA\b", flags=0),
    _s("eddsa", SIG, VULN, VULN,
       "EdDSA (Ed25519/Ed448). Broken by Shor's algorithm.",
       r"\b(?:ssh-)?ed(?:25519|448)\w*|\beddsa\b"),
    _s("dsa", SIG, VULN, VULN, "DSA. Broken by Shor's algorithm; already withdrawn "
       "for signature generation by FIPS 186-5.",
       r"(?<![-_])\bDSA\b|withDSA\b|\bssh-dss\b", flags=0),
    _s("ecdh-x25519", KEX, VULN, VULN,
       "Elliptic-curve key exchange (ECDH, X25519, X448) with no PQC component. The "
       "harvest-now-decrypt-later exposure.",
       # \w* so X25519PrivateKey matches; hybrids and Kyber drafts that start with
       # X25519 were consumed earlier in the table, so they cannot reach this row.
       r"\b(?:ecdhe?\w*|x(?:25519|448)\w*|curve25519(?:-sha256)?(?:@libssh\.org)?|"
       r"createecdh\b)"),
    _s("dh", KEX, VULN, VULN,
       "Finite-field Diffie-Hellman with no PQC component.",
       r"diffie[-_ ]?hellman\w*|\bffdhe\d+\b|\bdhparams?\b|createDiffieHellman|"
       r"\bdh\.generate_parameters|getInstance\(\s*[\"']DH[\"']"),
    _s("dh", KEX, VULN, VULN, "Finite-field Diffie-Hellman with no PQC component.",
       r"\bDHE?\b", flags=0),
    _s("ec-curve", KEX_OR_SIG, VULN, VULN,
       "A NIST elliptic curve named without its use. Whether it is ECDH or ECDSA, it "
       "is broken by Shor's algorithm.",
       r"\b(?:secp(?:256|384|521)[rk]1|prime256v1|nistp(?:256|384|521)|"
       r"p-?(?:256|384|521))\b"),
    # --- Symmetric and hash: acceptable or below-profile ----------------------------
    _s("aes-128-192", SYM, OK, BELOW,
       "AES-128/192. Acceptable to NIST and the NCSC against quantum attack; CNSA 2.0 "
       "requires AES-256.",
       r"\baes[-_]?(?:128|192)\w*"),
    _s("aes-256", SYM, OK, OK, "AES-256.", r"\baes[-_]?256\w*"),
    # SHA-224 before SHA-256, and consuming, so SHA-512/224 is not also read as SHA-512.
    _s("sha-224", HASH, LEGACY_112, LEGACY_112,
       "SHA-224, SHA-512/224 or SHA3-224: 112-bit collision strength, below NIST "
       "security category 1. NIST IR 8547 (final, Oct 2026): symmetric standards at the "
       "112-bit level will be disallowed in 2030.",
       r"\b(?:hmac[-_]?)?sha[-_]?(?:512/224|3[-_]224|224)\b"),
    _s("sha-256", HASH, OK, BELOW,
       "SHA-256 (and HMAC or JWT HS256 over it). NIST security category 2; acceptable "
       "to NIST. CNSA 2.0 requires SHA-384 or SHA-512.",
       r"\b(?:hmac[-_]?)?sha[-_]?(?:512/256|3[-_]256|256)\b"),
    _s("sha-256", HASH, OK, BELOW,
       "SHA-256 (and HMAC or JWT HS256 over it). NIST security category 2; acceptable "
       "to NIST. CNSA 2.0 requires SHA-384 or SHA-512.", r"\bHS256\b", flags=0),
    _s("sha3", HASH, OK, BELOW,
       "SHA3-384/512 or SHAKE. Acceptable to NIST. CNSA 2.0 does not approve SHA-3 or "
       "SHAKE as a general-purpose hash; SHA3-384/512 only for internal hardware "
       "integrity functions.",
       r"\bsha3[-_]?(?:384|512)?\b|\bshake[-_]?(?:128|256)\b"),
    _s("sha-384-512", HASH, OK, OK, "SHA-384 or SHA-512.",
       r"\b(?:hmac[-_]?)?sha[-_]?(?:384|512)\b|\bHS(?:384|512)\b"),
    # --- Key and certificate files ---------------------------------------------------
    _s("key-or-certificate-file", FILE, UNDETERMINED, UNDETERMINED,
       "A PEM header that does not name its algorithm (PKCS#8 key, certificate, public "
       "key or CSR). Belongs in the inventory; open it with a certificate tool, not by "
       "reading it into a report.",
       r"-----BEGIN (?:ENCRYPTED PRIVATE KEY|PRIVATE KEY|PUBLIC KEY|CERTIFICATE|"
       r"CERTIFICATE REQUEST)-----", flags=0),
]


# ---------------------------------------------------------------------------
# Profile
# ---------------------------------------------------------------------------
class ProfileError(Exception):
    pass


def profile_from_config(root: Path) -> str | None:
    """Read crypto.profile from <root>/security-audit/config.yml.

    A small line parser, because the skill has no install step: the config file's own
    header asks for a flat structure, one level beneath each top-level key. Returns
    None when the file or the key is absent. Raises ProfileError for a value that is
    present and unknown -- a misspelt 'cnsa-2' must not quietly become nist."""
    path = root / "security-audit" / "config.yml"
    try:
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError):
        return None
    in_crypto = False
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].rstrip()
        if not line.strip():
            continue
        if not raw[:1].isspace():
            in_crypto = line.strip() == "crypto:"
            continue
        if in_crypto:
            m = re.match(r"\s+profile\s*:\s*(.*)$", line)
            if m:
                value = m.group(1).strip().strip("\"'").lower()
                if value not in PROFILES:
                    raise ProfileError(
                        f"crypto.profile in {path} is {value!r}; expected one of "
                        f"{', '.join(PROFILES)}")
                return value
    return None


# ---------------------------------------------------------------------------
# Files
# ---------------------------------------------------------------------------
def list_files(root: Path) -> tuple[list[str], str, bool]:
    """(repo-relative paths, source, bounded). git first; a bounded walk otherwise."""
    try:
        proc = subprocess.run(
            ["git", "ls-files", "-z", "--cached", "--others", "--exclude-standard"],
            cwd=str(root), capture_output=True, timeout=60)
        if proc.returncode == 0:
            files = sorted({f.replace("\\", "/") for f in
                            proc.stdout.decode("utf-8", "replace").split("\0") if f})
            if files:
                return files, "git ls-files", False
    except (OSError, subprocess.SubprocessError):
        pass
    files: list[str] = []
    bounded = False
    for dirpath, dirnames, filenames in os.walk(str(root)):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
        for name in sorted(filenames):
            rel = os.path.relpath(os.path.join(dirpath, name), str(root))
            files.append(rel.replace("\\", "/"))
            if len(files) >= MAX_WALK_FILES:
                bounded = True
                break
        if bounded:
            break
    return sorted(files), "filesystem walk (no git checkout)", bounded


def skip_reason(rel: str) -> str | None:
    parts = rel.split("/")
    if any(p in SKIP_DIRS for p in parts[:-1]):
        return "vendored/generated tree"
    if rel.startswith(AUDIT_OUTPUT_PREFIXES):
        return "audit output"
    name = parts[-1]
    if name in LOCKFILES:
        return "lockfile"
    lower = name.lower()
    if ".min." in lower or lower.endswith((".map", "-bundle.js", ".bundle.js")):
        return "minified/generated"
    ext = os.path.splitext(name)[1].lower()
    if ext in PROSE_EXTS:
        return "prose"
    if not (ext in SCAN_EXTS or name in SCAN_NAMES or name.startswith(".env")):
        return "not a code, configuration or key file"
    return None


def is_test_path(rel: str) -> bool:
    return bool(_TEST_PATH.search(rel))


def _match_text(text: str) -> str:
    text = " ".join(text.split())
    return text if len(text) <= MATCH_TEXT_CHARS else text[:MATCH_TEXT_CHARS - 3] + "..."


# ---------------------------------------------------------------------------
# Scanning
# ---------------------------------------------------------------------------
class Family:
    def __init__(self, family: str, purpose: str, status: str, note: str) -> None:
        self.family, self.purpose, self.status, self.note = family, purpose, status, note
        self.lines = 0
        self.evidence: list[str] = []
        self.test_lines = 0
        self.test_evidence: list[str] = []

    def add(self, item: str, test_only: bool) -> None:
        if test_only:
            self.test_lines += 1
            if len(self.test_evidence) < EVIDENCE_CAP:
                self.test_evidence.append(item)
        else:
            self.lines += 1
            if len(self.evidence) < EVIDENCE_CAP:
                self.evidence.append(item)

    def as_dict(self) -> dict:
        return {"family": self.family, "purpose": self.purpose, "status": self.status,
                "note": self.note, "lines": self.lines, "evidence": self.evidence,
                "test_only_lines": self.test_lines,
                "test_only_evidence": self.test_evidence}


def scan_line(line: str) -> list[tuple[int, str]]:
    """(signal index, matched text) for every family on one line, each family once.
    Consuming signals blank their match so later, less specific signals do not
    re-report it."""
    work = line
    hits: list[tuple[int, str]] = []
    seen: set[str] = set()
    for idx, (family, _p, _n, _c, _note, rx, consume) in enumerate(SIGNALS):
        matches = list(rx.finditer(work))
        if not matches:
            continue
        if family not in seen:
            seen.add(family)
            hits.append((idx, matches[0].group(0)))
        if consume:
            for m in reversed(matches):
                work = work[:m.start()] + " " * (m.end() - m.start()) + work[m.end():]
    return hits


def inventory(root: Path, profile: str, profile_source: str,
              max_bytes: int = DEFAULT_MAX_BYTES) -> dict:
    root = root.resolve()
    notes: list[str] = []
    files, source, bounded = list_files(root)
    notes.append(f"Files listed by {source}: {len(files)}.")
    if bounded:
        notes.append(f"The filesystem walk stopped at {MAX_WALK_FILES} files; files "
                     "beyond that were not considered at all.")

    self_path = Path(__file__).resolve()
    skipped: dict[str, int] = {}
    order: list[str] = []
    for rel in files:
        reason = skip_reason(rel)
        if reason is None:
            try:
                if (root / rel).resolve() == self_path:
                    reason = "the inventory script itself"
            except OSError:
                pass
        if reason:
            skipped[reason] = skipped.get(reason, 0) + 1
            continue
        order.append(rel)
    for reason, n in sorted(skipped.items()):
        notes.append(f"Skipped {n} file(s): {reason}.")

    status_col = 2 if profile == "nist" else 3
    families: dict[str, Family] = {}
    bytes_read = files_scanned = binary = long_lines = unread = 0
    too_large: list[str] = []
    truncated = bounded
    for i, rel in enumerate(order):
        path = root / rel
        try:
            size = path.stat().st_size
        except OSError:
            continue
        if size > MAX_FILE_BYTES:
            too_large.append(rel)
            continue
        if bytes_read + size > max_bytes:
            truncated = True
            unread = len(order) - i
            break
        try:
            data = path.read_bytes()
        except OSError:
            continue
        bytes_read += len(data)
        if b"\0" in data[:8192]:
            binary += 1
            continue
        files_scanned += 1
        test_only = is_test_path(rel)
        for lineno, line in enumerate(data.decode("utf-8", "replace").splitlines(), 1):
            if len(line) > MAX_LINE_CHARS:
                long_lines += 1
                continue
            for idx, text in scan_line(line):
                sig = SIGNALS[idx]
                fam = families.get(sig[0])
                if fam is None:
                    fam = families[sig[0]] = Family(sig[0], sig[1], sig[status_col],
                                                    sig[4])
                fam.add(f"{rel}:{lineno}: {_match_text(text)}", test_only)

    if too_large:
        notes.append(f"{len(too_large)} file(s) over {MAX_FILE_BYTES} bytes were not "
                     "read, e.g. " + ", ".join(too_large[:3]) + ".")
    if binary:
        notes.append(f"{binary} binary file(s) were read and not scanned (a DER "
                     "certificate or a keystore is binary: list it by hand).")
    if long_lines:
        notes.append(f"{long_lines} line(s) over {MAX_LINE_CHARS} characters were "
                     "skipped as minified or data.")
    if unread:
        notes.append(f"TRUNCATED: the read budget of {max_bytes} bytes ran out with "
                     f"{unread} file(s) unread. An algorithm used only in those files "
                     "is missing from this inventory.")
    notes.append("Text matching cannot see library defaults (a TLS stack's default "
                 "key-exchange groups), TLS terminated by a managed platform before the "
                 "application, or algorithms chosen from configuration outside the "
                 "repository. A family absent here is not established as absent.")

    app = [f for f in families.values() if f.lines]
    summary: dict[str, int] = {}
    for f in app:
        summary[f.status] = summary.get(f.status, 0) + 1
    rank = {s: n for n, s in enumerate(STATUS_ORDER)}
    ordered = sorted(families.values(),
                     key=lambda f: (rank.get(f.status, 99), -f.lines, f.family))
    test_only_fams = sorted(f.family for f in families.values()
                            if f.test_lines and not f.lines)
    if test_only_fams:
        notes.append("Seen only in tests or fixtures, so NOT counted in the summary: "
                     + ", ".join(test_only_fams) + ".")
    return {
        "schema_version": SCHEMA_VERSION,
        "generated": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "root": str(root),
        "profile": profile,
        "profile_source": profile_source,
        "files_scanned": files_scanned,
        "bytes_read": bytes_read,
        "truncated": truncated,
        "summary": {s: summary[s] for s in STATUS_ORDER if s in summary},
        "quantum_vulnerable": sorted(f.family for f in app if f.status == VULN),
        "pqc_present": sorted(f.family for f in app
                              if f.status in (PQC, HYBRID)
                              or (profile == "cnsa2" and f.status == BELOW
                                  and f.family.startswith(("ml-", "slh-", "hybrid-")))),
        "families": [f.as_dict() for f in ordered],
        "notes": notes,
    }


def summary_lines(inv: dict) -> list[str]:
    out = [f"{SCRIPT_NAME}: profile {inv['profile']} ({inv['profile_source']}), "
           f"{inv['files_scanned']} file(s) scanned"
           + (", TRUNCATED" if inv["truncated"] else "") + "."]
    if inv["summary"]:
        out.append("  families by status: " + ", ".join(
            f"{s} {n}" for s, n in inv["summary"].items()))
    else:
        out.append("  no cryptographic algorithm named in application code.")
    if inv["quantum_vulnerable"]:
        out.append("  quantum-vulnerable: " + ", ".join(inv["quantum_vulnerable"]))
    if inv["pqc_present"]:
        out.append("  post-quantum present: " + ", ".join(inv["pqc_present"]))
    return out


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        description="Inventory the cryptographic algorithms a repository names and "
                    "classify each for post-quantum readiness. Prints JSON on stdout "
                    "and a summary on stderr.")
    ap.add_argument("--root", default=".", metavar="PATH",
                    help="Repository to scan (default: the current directory)")
    ap.add_argument("--json-out", default=None, metavar="PATH",
                    help="Also write the inventory here, e.g. "
                         "<run_dir>/crypto-inventory.json")
    ap.add_argument("--profile", choices=PROFILES, default=None,
                    help="nist (default) or cnsa2. Overrides crypto.profile in "
                         "security-audit/config.yml")
    ap.add_argument("--max-bytes", type=int, default=DEFAULT_MAX_BYTES, metavar="N",
                    help=f"Total bytes to read before stopping and marking the "
                         f"inventory truncated (default {DEFAULT_MAX_BYTES})")
    args = ap.parse_args(argv)

    root = Path(args.root).expanduser()
    if not root.is_dir():
        print(f"{SCRIPT_NAME}: --root {args.root} is not a directory", file=sys.stderr)
        return 2
    if args.max_bytes < 0:
        print(f"{SCRIPT_NAME}: --max-bytes must not be negative", file=sys.stderr)
        return 2
    out_path = None
    if args.json_out:
        out_path = Path(args.json_out).expanduser()
        if not out_path.parent.is_dir():
            print(f"{SCRIPT_NAME}: the directory for --json-out does not exist: "
                  f"{out_path.parent}", file=sys.stderr)
            return 2

    if args.profile:
        profile, source = args.profile, "--profile"
    else:
        try:
            configured = profile_from_config(root)
        except ProfileError as exc:
            print(f"{SCRIPT_NAME}: {exc}. Correct the config or pass --profile.",
                  file=sys.stderr)
            return 2
        profile, source = ((configured, "security-audit/config.yml") if configured
                           else ("nist", "default"))

    inv = inventory(root, profile, source, args.max_bytes)
    text = json.dumps(inv, indent=2) + "\n"
    if out_path is not None:
        out_path.write_text(text, encoding="utf-8")
    sys.stdout.write(text)
    for line in summary_lines(inv):
        print(line, file=sys.stderr)
    return 0


def cli(argv: list[str] | None = None) -> int:
    """main(), with the two failure modes an orchestrator must not misread. SystemExit
    is not caught: argparse uses it for --help and for bad arguments."""
    try:
        return main(argv)
    except KeyboardInterrupt:
        print(f"{SCRIPT_NAME}: interrupted", file=sys.stderr)
        return 130
    except SystemExit:
        raise
    except Exception as exc:  # noqa: BLE001 -- the whole point
        print(f"{SCRIPT_NAME}: INTERNAL ERROR ({type(exc).__name__}: {exc}). This is a "
              "defect in the security-audit skill, not a finding about the repository. "
              "Stop the run and report this message verbatim.", file=sys.stderr)
        traceback.print_exc(file=sys.stderr)
        return 70


if __name__ == "__main__":
    sys.exit(cli())
