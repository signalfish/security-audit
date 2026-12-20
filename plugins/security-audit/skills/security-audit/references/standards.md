# Standards baseline

**Last verified: 2026-08-19.** If today's date is materially later than this, spend one search
confirming no major edition has shipped, and state at the top of the report if the baseline moved.
Never silently substitute a version.

| Standard | Version | Released | Role |
|---|---|---|---|
| OWASP Top 10 | **2025** (8th edition) | Announced Nov 2025, final Jan 2026 | Risk-category lens; every finding gets a category |
| OWASP ASVS | **5.0.0** | May 2025 | Testable control catalogue; **target Level 2** |
| OWASP Top 10 for LLM Applications | **2026** | Aug 2026 | Only if LLM/GenAI components exist |
| OWASP Top 10 for Agentic Applications (ASI) | **2026** | Dec 2025 | Only if the model invokes tools, carries memory, or acts autonomously |
| OWASP MASVS | **2.1.0** | Jan 2024 | Only if a mobile client is in the repo |
| CVSS | **v4.0** | Nov 2023 | Severity scoring |
| EPSS | **v4** | 2025 | Exploit likelihood, CVE-linked findings only |

## OWASP Top 10:2025 categories

Use these exact labels. Do not use 2021 labels — several were renamed and reordered, and A10:2021
SSRF no longer exists as a separate category.

- **A01:2025 Broken Access Control** — *SSRF was absorbed into this category in 2025*
- **A02:2025 Security Misconfiguration**
- **A03:2025 Software Supply Chain Failures** — *new in 2025*
- **A04:2025 Cryptographic Failures**
- **A05:2025 Injection**
- **A06:2025 Insecure Design**
- **A07:2025 Authentication Failures**
- **A08:2025 Software or Data Integrity Failures**
- **A09:2025 Security Logging and Alerting Failures**
- **A10:2025 Mishandling of Exceptional Conditions** — *new in 2025*

Two categories being new in 2025 is not incidental — A03 and A10 are the categories most likely to
be under-reviewed because reviewers trained on the 2021 list do not look for them. Give them
deliberate attention.

## ASVS 5.0 chapters

Walk every chapter applicable to the application under review.

| | Chapter | | Chapter |
|---|---|---|---|
| V1 | Encoding and Sanitization | V10 | OAuth and OIDC |
| V2 | Validation and Business Logic | V11 | Cryptography |
| V3 | Web Frontend Security | V12 | Secure Communication |
| V4 | API and Web Service | V13 | Configuration |
| V5 | File Handling | V14 | Data Protection |
| V6 | Authentication | V15 | Secure Coding and Architecture |
| V7 | Session Management | V16 | Security Logging and Error Handling |
| V8 | Authorization | V17 | WebRTC |
| V9 | Self-contained Tokens | | |

V3, V9, V10 and V17 are new or substantially expanded in 5.0 relative to 4.0.3, covering SPAs,
JWT-style tokens, delegated authorisation and real-time media respectively.

## OWASP LLM Top 10:2026

Apply only if the application has LLM or GenAI components.

- **LLM01:2026 Prompt Injection** — scope now covers cross-modal attacks (instructions in images,
  audio, video), injection persisted to memory or a RAG corpus, and agentic blast radius
- **LLM02:2026 Sensitive Information Disclosure**
- **LLM03:2026 Excessive Agency** — up from #6; the largest move on the 2026 list
- **LLM04:2026 Supply Chain** — includes artifact-trust failure
- **LLM05:2026 Data and Model Poisoning** — absorbs fine-tuning subversion
- **LLM06:2026 Unbounded Consumption** — reframed around cost asymmetry, not just denial of service;
  request-count rate limiting alone is explicitly insufficient
- **LLM07:2026 Misinformation** — the entry where practitioner intuition and incident data diverge
  most; treat model output that drives a tool call or a decision as a security concern, not a
  quality concern
- **LLM08:2026 Hidden Context Exposure** — renamed and broadened from LLM07:2025 System Prompt
  Leakage; covers tool schemas, retrieved policy text, developer instructions, anything assembled
  into the context window. Design under the assumption that hidden context is discoverable.
- **LLM09:2026 Vector and Embedding Weaknesses**
- **LLM10:2026 Improper Output Handling** — now explicitly covers ANSI/terminal sinks and renderers
  that auto-fetch external resources referenced in model output

If the model is an *actor* rather than a component — it invokes tools, carries memory across
sessions, or sets consequences in motion downstream — the LLM Top 10 alone is insufficient. Consult
the OWASP Top 10 for Agentic Applications (ASI) as well; the two lists are complementary by design.

## MASVS 2.1.0

Apply only if a mobile client is present. MASVS 2.0.0 removed the L1/L2/R verification levels;
testing profiles now live in the MASTG. Categories: MASVS-STORAGE, MASVS-CRYPTO, MASVS-AUTH,
MASVS-NETWORK, MASVS-PLATFORM, MASVS-CODE, MASVS-RESILIENCE, MASVS-PRIVACY.

## Post-quantum cryptography baseline

**PQC baseline checked: 2026-12-19, against the primary texts** for every NIST, IETF and NCSC row
below: the CSRC publication pages, the NIST IR 8547 final PDF, the RFC Editor's page for RFC 10024
and the NCSC guidance page. NSA CNSA 2.0 was checked against the CNSA 2.0 FAQ, Ver. 2.2 (October
2026) and CNSSP 15 (December 2024), both supplied by the maintainer because media.defense.gov
refuses automated downloads. Re-check
a row before citing it if this date is materially in the past.

Applied by the `SPEC-key-material` unit; procedure in `post-quantum.md`. Default profile `nist`;
`cnsa2` when `security-audit/config.yml` sets `crypto.profile: cnsa2`.

| Standard | Status | Role |
|---|---|---|
| NIST FIPS 203 — ML-KEM | Final, 13 Aug 2024 | Approved post-quantum key establishment |
| NIST FIPS 204 — ML-DSA | Final, 13 Aug 2024 | Approved post-quantum signatures |
| NIST FIPS 205 — SLH-DSA | Final, 13 Aug 2024 | Approved hash-based signatures (stateless) |
| NIST SP 800-208 — LMS / XMSS | Final, 29 Oct 2020 | Approved stateful hash-based signatures, for firmware and software signing |
| NIST IR 8547 — Transition to PQC Standards | Final, 27 Oct 2026 (draft 12 Nov 2024) | RSA, ECDSA, EdDSA, DH and MQV: deprecated after 2030, disallowed after 2035. Symmetric standards at the 112-bit level (e.g. SHA-224): disallowed in 2030. SHA-1: disallowed in FIPS-validated modules after 2030. AES-128 and SHA-256 meet security categories 1 and 2 and stay acceptable |
| US federal dates (EO 14412, OMB M-26-15, cited by IR 8547) | In force | Most sensitive federal systems: PQC key establishment by 31 Dec 2030, signatures by 31 Dec 2031. Cite only for US federal systems |
| FN-DSA (Falcon) | IR 8547: "NIST is developing a FIPS"; no draft on CSRC | Not approved. Report as `pqc-not-yet-standardised` |
| HQC | Selected 11 Mar 2025; IR 8547: FIPS "under development" | Not approved. Report as `pqc-not-yet-standardised` |
| UK NCSC PQC migration timelines | Published 20 Mar 2025, version 1.0 | Plan by 2028, highest-priority migration by 2031, complete by 2035 |
| NSA CNSA 2.0 (FAQ Ver. 2.2, Oct 2026; CNSSP 15, Dec 2024) | In force for US national security systems. CNSSP 15: CNSA 2.0 required in all new products and services from 1 Jan 2027; equipment that cannot be updated replaced by 31 Dec 2030; mandated for all protocol use by 31 Dec 2031; transition complete by 2035 (NSM-10) | Opt-in `cnsa2` profile: AES-256, ML-KEM-1024, ML-DSA-87, SHA-384/512; LMS and XMSS (single-tree only) for firmware and software signing. Not approved: SLH-DSA, HSS, XMSS^MT, HashML-DSA, SHA-3/SHAKE as a general hash, FN-DSA. A hybrid is compliant only where NSA has published guidance for that protocol |
| RFC 10024 — PQ/T Hybrid Key Agreement for TLS 1.3 | Standards Track, Aug 2026 | Defines `X25519MLKEM768`, `SecP256r1MLKEM768` and `SecP384r1MLKEM1024` |

Rules specific to this section:

- **Draft names are not the standard.** Kyber, Dilithium and SPHINCS+ are the pre-standard
  submissions; ML-KEM, ML-DSA and SLH-DSA are the FIPS. An implementation of the former is not an
  implementation of the latter, and is reported as such.
- **An RFC number is an identifier.** RFC 10024 is confirmed for the three hybrid groups above. Any
  other RFC number is cited only after confirming it on rfc-editor.org or the IETF Datatracker;
  otherwise name the group or mechanism and write `RFC unverified`.
- **CNSA 2.0 is cited by FAQ version.** Write `CNSA 2.0 FAQ Ver. 2.2` beside a CNSA 2.0
  requirement, so a later revision is visible as one.
- **Dates are policy, not exploitability.** Quote them as the deadlines they are; they do not make
  a quantum-vulnerable algorithm exploitable today, and no band rests on them alone.

## Accuracy rules — non-negotiable

**ASVS requirement IDs must never be written from memory.** Run `scripts/fetch_asvs.py` first. Cite
a requirement ID only if it appears in the fetched catalogue, and quote the requirement text
verbatim from it. If the fetch failed, cite the **chapter only** — "ASVS 5.0 V6 Authentication" —
and append `chapter-level (ID unverified)`.

The same rule applies to **CWE IDs**. Verify against the fetched ASVS mapping or `cwe.mitre.org`,
or write `CWE unverified`.

A confidently wrong `V6.2.3` does more damage to the report's credibility than an honest
`V6 Authentication (ID unverified)`. There is no upside to guessing.

## Sources

- OWASP Top 10:2025 — https://owasp.org/Top10/2025/
- OWASP ASVS — https://owasp.org/www-project-application-security-verification-standard/
- OWASP GenAI LLM Top 10 2026 — https://genai.owasp.org/resource/owasp-genai-llm-top-10-2026/
- OWASP MASVS — https://mas.owasp.org/MASVS/
- CVSS v4.0 — https://www.first.org/cvss/v4-0/
- EPSS — https://www.first.org/epss/
- NIST FIPS 203 / 204 / 205 — https://csrc.nist.gov/pubs/fips/203/final (and /204, /205)
- NIST IR 8547 — https://csrc.nist.gov/pubs/ir/8547/final (PDF: https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf)
- RFC 10024 — https://www.rfc-editor.org/info/rfc10024
- NIST SP 800-208 — https://csrc.nist.gov/pubs/sp/800/208/final
- NCSC PQC migration timelines — https://www.ncsc.gov.uk/guidance/pqc-migration-timelines
- NSA CNSA 2.0 FAQ — https://media.defense.gov/2022/Sep/07/2003071836/-1/-1/0/CSI_CNSA_2.0_FAQ_.PDF (the URL is unchanged across revisions; Ver. 2.2 checked)
