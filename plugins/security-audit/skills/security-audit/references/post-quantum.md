# Post-quantum readiness review

Part (5) of the `SPEC-key-material` unit. Read `standards.md`, "Post-quantum cryptography
baseline", first: it pins the standards, the dates and what has and has not been verified.

## Why this exists

Until 2.9.0 the cryptography review asked whether an algorithm is broken today. RSA, ECDSA,
Ed25519, ECDH, X25519 and Diffie-Hellman all pass that test, and all of them are broken by Shor's
algorithm on a cryptographically relevant quantum computer. NIST IR 8547 deprecates them after 2030
and disallows them after 2035, and the UK NCSC's migration timeline ends in the same year. A review
that is silent on them tells the reader nothing about a migration every organisation is now on a
clock for.

The two halves are not equally urgent:

- **Key establishment** (TLS key exchange, ECDH, RSA key transport, envelope encryption with an RSA
  or EC key-encryption key) is exposed *now*. Traffic and ciphertext recorded today can be
  decrypted once the computer exists: "harvest now, decrypt later". Data whose confidentiality must
  outlast the mid-2030s is already at risk if its key exchange is classical-only.
- **Signatures** (code signing, JWT RS256/ES256, certificates, webhooks) are forged only once the
  computer exists. The risk is future and the migration can follow key establishment, except for
  long-lived roots of trust — firmware signing keys, CA roots, signatures that must verify for
  decades — which are hard to replace later.

Symmetric ciphers and hashes are not broken by a quantum computer. NIST IR 8547 places AES-128 in
security category 1 and SHA-256 in category 2, and keeps both; only the `cnsa2` profile requires
AES-256 and SHA-384. The exception is the 112-bit level: SHA-224, SHA-512/224 and SHA3-224 have
112-bit collision strength, below category 1, and IR 8547 disallows 112-bit symmetric standards in
2030. The inventory reports them as `legacy-112-bit`; band them P3, or as a V11 finding where a
collision would matter today.

## Procedure

### 1. Start from the inventory, not from a search

`crypto_inventory.py` writes `<run_dir>/crypto-inventory.json` (Step 1.5). It is a starting set
under the fourth evidence rule in `asvs-l2-guide.md`: its hits are leads and its silence proves
nothing. Open every application-code hit in a `quantum-vulnerable`, `pre-standard-pqc`,
`pqc-not-yet-standardised`, `classically-weak` or `below-profile` family. A hit in a comment, a
dead branch, a vendored test vector or a JSON data file is dismissed in the candidate ledger with
its reason, not silently.

Then cover what text matching cannot see, and say which of these you checked:

- **Library defaults.** A TLS client or server that sets no groups or curves uses its library's
  defaults. Establish the runtime and library versions from the manifests, lockfile or base image
  and state what that version negotiates by default. Known support points, each to be confirmed
  against the runtime's own release notes before it is cited: Go 1.24 and later offer
  X25519MLKEM768 by default in `crypto/tls` unless `CurvePreferences` overrides it; OpenSSL 3.5 and
  later provide ML-KEM, ML-DSA and SLH-DSA and the hybrid TLS groups; JDK 24 adds ML-KEM and
  ML-DSA (JEP 496 and 497). An unverified support claim is written as unverified.
- **Where TLS terminates.** If a managed platform, CDN or load balancer terminates TLS before the
  application, the repository does not choose the public key exchange. Record that as an
  environment limit with the question for the operator, not as a finding against the code — and
  still review any hop the application originates itself (database, queue, outbound API calls).
- **Configuration outside the repository.** Algorithms chosen from environment variables, a KMS
  key spec or a secrets manager. Name the setting and say it was not visible.

### 2. Classify each use by purpose and by what it protects

For every quantum-vulnerable use record, in one line each: the family, the purpose (key
establishment or signature), what it protects (which data, which trust decision), how long that
must stay protected, and who controls the choice (application code, library default, platform).
That line is the cryptographic inventory ASVS asks for; write the lines into the unit's output
under a heading **Post-quantum inventory** so the report can carry them.

### 3. Check the five things

1. **Classical-only key establishment** protecting data across a network the application does not
   control. A hybrid group (`X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`) or pure
   ML-KEM is quantum-resistant; X25519, ECDHE or FFDHE alone is not.
2. **Pre-standard PQC.** Kyber, Dilithium, SPHINCS+ and the draft TLS group
   `X25519Kyber768Draft00` are not FIPS 203/204/205. The final standards changed the algorithms, and
   the draft group is being withdrawn. Code that relies on them will stop interoperating and was
   never validated. FN-DSA (Falcon) and HQC are selected but have no final FIPS.
3. **Quantum-vulnerable signatures on long-lived trust.** Firmware or software signing keys, CA
   roots, document signatures that must verify after 2035. JWT and session signing with short-lived
   tokens is lower priority: the token expires long before the threat arrives, and the migration is
   a key and algorithm swap.
4. **Crypto agility.** Can the algorithm be changed without a code change at every call site? An
   algorithm name repeated as a literal across many call sites, keys with no algorithm identifier
   stored beside them, or a wire format with no version field are agility failures: they are what
   turns a migration into a rewrite.
5. **An inventory and a migration plan.** Does the repository, or documentation the operator
   points to, hold a cryptographic inventory and a migration plan? This is the one place where a
   document is the control: the plan's *existence* is what is asked. What the plan claims about the
   code is still not evidence (third evidence rule).

Then the `cnsa2` profile only: report each `below-profile` family once, as a single finding per
family rather than one per call site. Two CNSA 2.0 rules the inventory cannot see, both from the
FAQ Ver. 2.2: HashML-DSA (the pre-hash mode of ML-DSA) is not allowed, and a hybrid TLS group is
not compliant merely because it contains ML-KEM-1024 — NSA accepts a hybrid only where it has
published guidance for that protocol.

### 4. Map and band

- **Category:** A04:2025 Cryptographic Failures. TLS configuration findings carry V12 Secure
  Communication; everything else V11 Cryptography.
- **ASVS requirements.** ASVS 5.0 addresses this directly in V11 (a cryptographic inventory with a
  post-quantum migration plan, and crypto agility for a later move to PQC). Cite requirement IDs
  only from the fetched catalogue, quoting the text, per `standards.md`; otherwise chapter-level.
  Their ASVS *level* is not in the cached catalogue — do not state one. Where a requirement sits
  above the Level 2 target, report the finding as beyond-target rather than as a Level 2 failure.
- **No CVE, no EPSS.** Write `N/A (no CVE)`. `exploit_path_constructible` is `false`: no
  cryptographically relevant quantum computer exists, so no path can be constructed today. That
  rules out P0 by construction.
- **Bands.** Argue the band in prose, using these as the default and departing from them with a
  stated reason:

| Situation | Default band |
|---|---|
| Classical-only key establishment over an untrusted network, protecting data that must stay confidential beyond about 2030 (health, financial, identity documents, long-lived credentials or secrets) | P2 |
| Pre-standard PQC (Kyber, Dilithium, draft TLS groups) in production code | P2 |
| Quantum-vulnerable signature on a long-lived root of trust (firmware or software signing, a CA the application operates) | P2 |
| Any other quantum-vulnerable key establishment or signature; no crypto agility; no inventory or migration plan | P3 |
| `cnsa2` profile: a below-profile family | P3 |
| A platform-terminated hop the code does not configure | Not a finding: an environment limit with the operator question |

Classically weak primitives (MD5, SHA-1, DES, RC4, short RSA keys) are banded by the existing V11
rules on their present-day exploitability; the quantum angle adds nothing to them.

### 5. What the report says

`06-coverage-and-limitations.md` carries a **Post-quantum readiness** paragraph, whether or not
anything was found: the profile and where it came from; the quantum-vulnerable families in
application code and their purposes; whether each TLS endpoint the repository configures
negotiates a hybrid or PQC group, does not, or could not be determined and why; whether an
inventory and migration plan exist; and the dates that apply (NIST IR 8547: deprecated after 2030,
disallowed after 2035; NCSC: plan by 2028, priority systems by 2031, complete by 2035). A run that
found nothing says what it checked, so "no finding" is never read as "quantum-safe".
