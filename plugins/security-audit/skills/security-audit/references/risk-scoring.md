# Risk scoring and prioritisation

## What the score is for

The banding exists to sequence work, not to express precision. CVSS produced by a language model is
directionally useful and **not reproducible** — vector strings will vary between runs on the same
code. That is why every finding must carry per-metric reasoning: the reader audits the reasoning,
not the number. Never present a computed priority to two decimal places, and never let a CVSS score
override a judgement you can justify in prose.

## Inputs

**CVSS v4.0 base score.** Score the vulnerability as it exists in this application, not the abstract
class of weakness. Record the vector string and justify each metric you set. Be particularly careful
with `PR` (privileges required) and `AV` (attack vector) — these are where inflation enters.

**EPSS.** Applies only where a published CVE exists, which in a source review means dependency
findings almost exclusively. For everything else write `N/A (no CVE)` and give a qualitative
likelihood estimate with its justification. Do not fabricate an EPSS percentile.

**Reachability** — is the vulnerable code on a path an attacker can actually reach?

| Value | Factor | Meaning |
|---|---|---|
| `unauthenticated` | 1.0 | Reachable from an untrusted entry point |
| `authenticated` | 0.6 | Requires a valid session of any kind |
| `privileged` | 0.35 | Requires an elevated role |
| `unreachable` | 0.2 | Dead code, disabled feature flag, or no call path in current config |

**Exposure** — where the component sits.

| Value | Factor |
|---|---|
| `internet` | 1.0 |
| `internal` | 0.6 |
| `local` | 0.3 |

## Banding

Combine the inputs, then place each finding in a band and **justify the placement in prose**. The
arithmetic informs the band; it does not determine it, and a stated reason beats a computed number.

- **P0 — Act now.** Exploitable from an untrusted position with material impact. Fix before the
  next release. If you cannot describe the unauthenticated path in one sentence, it is not P0.
- **P1 — Act this cycle.** High impact, but gated by authentication, network position, or a
  non-trivial precondition.
- **P2 — Scheduled.** A real weakness with low exploitability or low impact.
- **P3 — Hygiene / defence in depth.** Reduces attack surface; no current exploit path.

**P0 is the one band with mechanical preconditions.** The validator rejects a P0 whose
`exploit_path_constructible` is not `true`, and a P0 carrying a non-empty `depends_on_hypotheses` —
that one is banded at what today's evidence supports, with the P0 recorded in `band_if_confirmed`.
P1, P2 and P3 are argued in prose and the validator takes the author's word for them. The asymmetry
is not a claim that P0 findings matter more than the rest; it is that **P0 is the band that gets
acted on out of hours**. It reads as "stop what you are doing", so it is the one placement where a
band assigned on a hunch costs somebody a night, and where a P0 that later turns out to have rested
on an unchecked assumption spends the credibility that gets the next one believed. A band with that
consequence should have to earn itself out of fields the reader can check, not out of the author's
conviction. Reachability other than `unauthenticated` on a P0 is warned about rather than rejected —
`finding-schema.md` gives the reasoning.

Common calibration errors, in order of frequency:

1. Scoring a weakness at its theoretical maximum rather than as configured here.
2. Treating a dependency CVE as P0 without establishing that the vulnerable function is called.
3. Promoting anything with "authentication" in the title regardless of actual impact.
4. Leaving a finding at P0 because it *feels* serious after the exploit path failed to materialise —
   now a validator error rather than a habit, since a P0 must carry `exploit_path_constructible: true`.

## Cross-cutting with effort

Produce two sequenced lists in `05-action-plan.md`.

**Quick wins** — P0 and P1 findings with S or M effort, in the order to do them. Order by risk
reduced per day of work, not by band alone. This is the list that actually gets executed.

**Structural work** — anything XL, plus any case where three or more findings share a root cause.
Name the architectural change rather than listing the patches. If the review has one genuinely
valuable output, it is usually here: twenty missing ownership checks is not twenty tickets, it is
one missing authorisation layer.

## Required narrative

Three paragraphs, each one paragraph, no lists:

1. **The top three systemic weaknesses** — the patterns, not the instances. If the same mistake
   appears in fifteen places, the finding is the absence of a mechanism that would have prevented
   it.
2. **What an unauthenticated attacker would most likely do first**, given these findings
   specifically. This is the paragraph a non-specialist reader will remember.
3. **The most significant thing this review could not determine**, and why. Naming the largest gap
   in your own coverage is more useful to the reader than one more P3.
