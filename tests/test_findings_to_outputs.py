"""findings_to_outputs.py -- the validator that stands between a run and its outputs.

Every rule here was written after a defect reached a reader. The docstrings say
which one; delete a test and you delete the only record of what it cost.
"""
from __future__ import annotations

import json
import unittest

from support import (SkillTestCase, FIXTURES, finding, findings_doc, hypothesis,
                     load_script, read_csv_rows, read_json, run_script, withdrawal,
                     write_json)

SCRIPT = "findings_to_outputs.py"


class ValidRun(SkillTestCase):

    def test_valid_run_writes_all_three_derived_files(self):
        """The positive case. Every other test here asserts a refusal; without this one
        the suite would pass just as happily against a validator that rejected
        everything, and the derived files -- which are what the CSV readers, GitHub
        code scanning and the Linear phase all consume -- would never be exercised."""
        self.make_repo()
        self.write_findings(findings_doc())
        self.write_metadata(skill_version="2.4.0")

        result = run_script(SCRIPT, self.run_dir)
        self.assertScriptOk(result)

        summary = json.loads(result.stdout)
        self.assertEqual(summary["findings"], 1)
        self.assertEqual(summary["bands"]["P1"], 1)
        self.assertTrue(summary["evidence_verified_against_repo"])
        self.assertEqual(summary["written"],
                         ["findings.csv", "evidence.csv", "findings.sarif"])

        rows = read_csv_rows(self.run_dir / "findings.csv")
        self.assertEqual(rows[0]["id"], "F-001")
        self.assertEqual(rows[0]["primary_file"], "src/handlers.py")
        evidence = read_csv_rows(self.run_dir / "evidence.csv")
        self.assertEqual(evidence[0]["symbol"], "get_user")

        sarif = read_json(self.run_dir / "findings.sarif")
        rule = sarif["runs"][0]["tool"]["driver"]["rules"][0]
        self.assertEqual(rule["id"], finding()["fingerprint"],
                         "ruleId must be the fingerprint, or GitHub closes and reopens "
                         "the alert on every run")
        self.assertEqual(sarif["runs"][0]["tool"]["driver"]["version"], "2.4.0")

    def test_no_derived_file_is_written_when_validation_fails(self):
        """findings.json is canonical and the derived files must never be hand-written.
        A validator that failed loudly but left a findings.sarif on disk would ship the
        previous attempt's numbers to code scanning, which is worse than shipping
        nothing: the run looks complete."""
        self.make_repo()
        self.write_findings(findings_doc([finding(band="not-a-band")]))

        result = run_script(SCRIPT, self.run_dir)
        self.assertScriptFailed(result, "band must be P0/P1/P2/P3")
        self.assertNoDerivedOutputs()


class EvidenceAgainstTheRepository(SkillTestCase):

    def test_evidence_path_must_exist_in_the_tree(self):
        """The first real run cited files that are not in the repository. The
        fingerprint is built from the path, so a path that is not in the tree produces
        a finding that can never be matched against a later run: delta matching reports
        it fixed-and-new forever."""
        self.make_repo()
        self.write_findings(findings_doc([finding(evidence=[
            {"path": "src/does_not_exist.py", "start_line": 1, "end_line": 3,
             "symbol": "get_user"}])]))

        result = run_script(SCRIPT, self.run_dir)
        self.assertErrorMentions(result, "does not exist under the repository root")
        self.assertNoDerivedOutputs()

    def test_evidence_path_may_not_escape_the_repository_root(self):
        """A path with '..' in it cannot be re-resolved on the next run, and on a
        different machine it points at a different file or at nothing. It is also the
        one shape of path that lets a finding cite something outside the tree under
        review."""
        self.make_repo()
        self.write_findings(findings_doc([finding(evidence=[
            {"path": "../outside/secrets.py", "start_line": 1, "end_line": 2,
             "symbol": "get_user"}])]))

        result = run_script(SCRIPT, self.run_dir)
        self.assertErrorMentions(result, "must be relative to the repository root")

    def test_line_numbers_beyond_the_end_of_file_are_rejected(self):
        """A citation past the end of the file was never read. src/wide.py is 40 lines;
        citing to 45 is the shape of a line number carried over from an earlier edit of
        the file, which no reader can detect by eye."""
        self.make_repo()
        self.write_findings(findings_doc([finding(
            fingerprint="a05|src/wide.py|wide_handler|raw-sql-string-concat",
            evidence=[{"path": "src/wide.py", "start_line": 39, "end_line": 45,
                       "symbol": "wide_handler"}])]))

        result = run_script(SCRIPT, self.run_dir)
        self.assertErrorMentions(result, "is outside src/wide.py, which has 40 line(s)")

    def test_symbol_must_occur_in_the_file(self):
        """The first run shipped eight evidence entries naming symbols that appear
        nowhere in the file cited -- `rateLimit` where the function is
        `checkRateLimit`. The fingerprint is category|path|symbol|slug and the SARIF
        ruleId is the fingerprint, so an invented symbol makes both irreproducible."""
        self.make_repo()
        self.write_findings(findings_doc([finding(evidence=[
            {"path": "src/handlers.py", "start_line": 11, "end_line": 13,
             "symbol": "getUserRecord"}])]))

        result = run_script(SCRIPT, self.run_dir)
        self.assertErrorMentions(result, "does not occur anywhere in src/handlers.py")

    def test_symbol_declared_above_the_cited_span_is_accepted(self):
        """The lookback rule's positive half, and the reason it exists at all. Evidence
        legitimately points at a line in a function body while the function's name
        appears only at the declaration above it. A validator that required the symbol
        inside the span would reject ordinary, correct evidence -- which is how a
        useful check gets switched off."""
        self.make_repo()
        self.write_findings(findings_doc([finding(evidence=[
            {"path": "src/handlers.py", "start_line": 12, "end_line": 13,
             "symbol": "get_user", "note": "the declaration is at line 11, above"}])]))

        result = run_script(SCRIPT, self.run_dir)
        self.assertScriptOk(result)
        self.assertNotIn("only at line(s)", result.stderr)

    def test_symbol_occurring_only_below_the_cited_span_warns(self):
        """A declaration precedes the body it encloses, so a symbol that appears only
        BELOW the citation means the cited lines sit inside something else. This is
        what catches the first run's citation that had drifted 370 lines from the code
        it described -- correctly quoted, and about different code."""
        self.make_repo()
        self.write_findings(findings_doc([finding(
            fingerprint="a02|src/late_symbol.py|declared-later|config-at-module-scope",
            evidence=[{"path": "src/late_symbol.py", "start_line": 1, "end_line": 2,
                       "symbol": "declared_later"}])]))

        result = run_script(SCRIPT, self.run_dir)
        self.assertWarningMentions(result, "only at line(s) 5")
        self.assertIn("probably inside some other", result.stderr)

    def test_span_of_exactly_twenty_five_lines_is_accepted(self):
        """The limit's other side. 25 is a boundary somebody has to be able to work up
        to; a validator that rejected 25 as well as 26 would push authors to split
        evidence arbitrarily and stop believing the number."""
        self.make_repo()
        self.write_findings(findings_doc([finding(
            fingerprint="a05|src/wide.py|wide_handler|raw-sql-string-concat",
            evidence=[{"path": "src/wide.py", "start_line": 1, "end_line": 25,
                       "symbol": "wide_handler"}])]))

        self.assertScriptOk(run_script(SCRIPT, self.run_dir))

    def test_span_over_twenty_five_lines_is_rejected(self):
        """The first run cited admin.functions.ts:203-379 -- 177 lines spanning six
        unrelated functions. A span that wide is a chapter reference: it hides how many
        unrelated constructs sit inside it and makes the reader locate the defect."""
        self.make_repo()
        self.write_findings(findings_doc([finding(
            fingerprint="a05|src/wide.py|wide_handler|raw-sql-string-concat",
            evidence=[{"path": "src/wide.py", "start_line": 1, "end_line": 26,
                       "symbol": "wide_handler"}])]))

        result = run_script(SCRIPT, self.run_dir)
        self.assertErrorMentions(result, "spans 26 lines (1-26)")

    def test_module_symbol_on_a_code_file_warns(self):
        """"module" gives the fingerprint nothing that survives line-number churn. The
        warning fires on every "module" in a code file on purpose: the obvious
        indentation heuristic waves through exactly the grep-hit citations it exists to
        catch, because an import and a closing brace both sit at column zero."""
        self.make_repo()
        self.write_findings(findings_doc([finding(
            fingerprint="a01|src/handlers.py|module|missing-object-ownership-check",
            evidence=[{"path": "src/handlers.py", "start_line": 3, "end_line": 3,
                       "symbol": "module"}])]))

        result = run_script(SCRIPT, self.run_dir)
        self.assertWarningMentions(result, 'uses symbol "module" on a code file')

    def test_module_symbol_on_a_file_that_names_nothing_is_silent(self):
        """A grant, a policy or an ignore file names nothing, and "module" is the
        correct answer there. A warning that also fired on SQL would be dismissed
        wholesale, taking the code-file case with it."""
        self.make_repo()
        self.write_findings(findings_doc([finding(
            fingerprint="a02|infra/policy.sql|module|public-column-grant",
            evidence=[{"path": "infra/policy.sql", "start_line": 2, "end_line": 3,
                       "symbol": "module"}])]))

        result = run_script(SCRIPT, self.run_dir)
        self.assertScriptOk(result)
        self.assertNotIn('symbol "module"', result.stderr)

    def test_no_repo_check_keeps_the_rules_that_need_no_tree(self):
        """--no-repo-check exists for validating a findings.json outside its own tree.
        It must not become a way to switch off the span limit, which needs no
        repository and is the rule most likely to be found inconvenient."""
        self.make_repo()
        self.write_findings(findings_doc([finding(evidence=[
            {"path": "nowhere/at/all.py", "start_line": 1, "end_line": 40,
             "symbol": "invented"}])]))

        result = run_script(SCRIPT, self.run_dir, "--no-repo-check")
        self.assertErrorMentions(result, "spans 40 lines")
        self.assertNotIn("does not exist under the repository root", result.stderr)
        self.assertNotIn("does not occur anywhere", result.stderr)


class ScoringBasis(SkillTestCase):

    def control_gap(self, **overrides):
        base = dict(scoring_basis="control-gap", cvss_v4=None,
                    severity_rationale="No security event is recorded for an admin "
                                       "role change, so the first evidence of misuse "
                                       "would be its consequence.")
        base.update(overrides)
        return finding(**base)

    def test_cvss_basis_requires_a_base_score(self):
        """scoring_basis "cvss" with no score is a finding nobody scored wearing the
        label of one that was. The honest answers are to score it or to declare a
        different basis."""
        self.make_repo()
        self.write_findings(findings_doc([finding(cvss_v4=None)]))

        result = run_script(SCRIPT, self.run_dir)
        self.assertErrorMentions(result, "cvss_v4.base_score is absent")

    def test_cvss_basis_rejects_a_zero_base_score(self):
        """The first run banded two findings at base_score 0.0 because CVSS models
        neither a missing detective control nor an inaccurate disclosure. A zero base
        score does not mean the finding is harmless; it means the model does not
        describe it -- and 0.0 reaches GitHub code scanning in the lowest severity
        bucket there is."""
        self.make_repo()
        self.write_findings(findings_doc([finding(
            cvss_v4={"vector": "CVSS:4.0/AV:N", "base_score": 0.0, "reasoning": "n/a"})]))

        result = run_script(SCRIPT, self.run_dir)
        self.assertErrorMentions(result, 'scoring_basis is "cvss" with base_score 0.0')

    def test_control_gap_must_not_retain_a_cvss_vector(self):
        """A vector kept beside a non-CVSS basis is read as a score by every downstream
        consumer -- the CSV, the SARIF and the Linear body all print whatever is
        there."""
        self.make_repo()
        self.write_findings(findings_doc([self.control_gap(
            cvss_v4={"vector": "CVSS:4.0/AV:N", "base_score": 0.0, "reasoning": "x"})]))

        result = run_script(SCRIPT, self.run_dir)
        self.assertErrorMentions(result, "cvss_v4 must be null")

    def test_control_gap_requires_a_severity_rationale(self):
        """Once CVSS is absent, nothing else carries the severity argument. A
        control-gap finding with no rationale is a band with no reasoning attached to
        it anywhere in the record."""
        self.make_repo()
        self.write_findings(findings_doc([self.control_gap(severity_rationale="")]))

        result = run_script(SCRIPT, self.run_dir)
        self.assertErrorMentions(result, "severity_rationale is required")

    def test_disclosure_accuracy_is_a_permitted_basis(self):
        """The third enum value, exercised so the set cannot quietly shrink to two. It
        exists because the first run banded a privacy notice that omitted two active
        data processors, which is a true statement about a published document and not a
        vulnerability CVSS can score."""
        self.make_repo()
        self.write_findings(findings_doc([self.control_gap(
            scoring_basis="disclosure-accuracy",
            severity_rationale="The published notice omits two active processors.")]))

        self.assertScriptOk(run_script(SCRIPT, self.run_dir))

    def test_p1_control_gap_publishes_seven_point_zero_to_code_scanning(self):
        """The exact defect: a P1 published at security-severity 0.0, below every
        informational alert GitHub has. Where the basis is not CVSS the severity is
        derived from the band -- P0 9.0, P1 7.0, P2 4.5, P3 2.0."""
        self.make_repo()
        self.write_findings(findings_doc([self.control_gap(band="P1")]))

        self.assertScriptOk(run_script(SCRIPT, self.run_dir))
        sarif = read_json(self.run_dir / "findings.sarif")
        rule = sarif["runs"][0]["tool"]["driver"]["rules"][0]
        self.assertEqual(rule["properties"]["security-severity"], "7.0")
        self.assertNotEqual(rule["properties"]["security-severity"], "0.0")

        row = read_csv_rows(self.run_dir / "findings.csv")[0]
        self.assertEqual(row["security_severity"], "7.0")
        self.assertEqual(row["cvss_v4_score"], "",
                         "a control gap is unscored, and the CSV must say so with an "
                         "empty cell rather than a number")

    def test_cvss_finding_publishes_its_own_score(self):
        """The other half of the same rule: a real CVSS score must not be overwritten
        by the band's default. A band-derived severity applied to everything would flatten
        every finding in a band to one number."""
        self.make_repo()
        self.write_findings(findings_doc())

        self.assertScriptOk(run_script(SCRIPT, self.run_dir))
        sarif = read_json(self.run_dir / "findings.sarif")
        self.assertEqual(
            sarif["runs"][0]["tool"]["driver"]["rules"][0]["properties"]["security-severity"],
            "8.7")

    def test_csv_distinguishes_a_computed_zero_from_an_unscored_finding(self):
        """The CSV wrote an empty cell for base_score 0.0 because 0.0 is falsy in
        Python and the code tested truthiness. None and 0.0 are different facts: one is
        a finding CVSS does not model, the other is a score somebody computed. The
        validator now blocks 0.0 under the cvss basis, so this is asserted at the writer
        -- which is where the bug was, and which still receives both shapes."""
        module = load_script(SCRIPT)
        out = self.tmp / "findings.csv"
        module.write_findings_csv(out, [
            finding(id="F-001", cvss_v4={"vector": "CVSS:4.0/AV:N", "base_score": 0.0}),
            finding(id="F-002", scoring_basis="control-gap", cvss_v4=None),
        ])
        rows = read_csv_rows(out)
        self.assertEqual(rows[0]["cvss_v4_score"], "0.0")
        self.assertEqual(rows[1]["cvss_v4_score"], "")


class SplitConfidence(SkillTestCase):

    def test_a_declared_dependency_forbids_high_claim_confidence(self):
        """High claim confidence means nothing outstanding could falsify the claim, and
        a declared dependency is exactly such a thing. The first run reported 22 High
        of 25 findings and withdrew two of them: the ratings were accurate answers to
        the other question, whether the code had been read correctly."""
        self.make_repo()
        self.write_findings(findings_doc(
            [finding(claim_confidence="High", depends_on_hypotheses=["H-001"],
                     exploit_path_constructible=False)],
            unverified_hypotheses=[hypothesis()]))

        result = run_script(SCRIPT, self.run_dir)
        self.assertErrorMentions(result, "is not available while the finding depends on")

    def test_constructible_exploit_plus_dependency_names_the_withdrawal_shape(self):
        """Asserting a constructible exploit while an unresolved assumption could remove
        it is the shape both findings withdrawn from the first run had. The message has
        to name the remedy, because the author's instinct is to delete the dependency
        rather than lower the confidence."""
        self.make_repo()
        self.write_findings(findings_doc(
            [finding(claim_confidence="High", depends_on_hypotheses=["H-001"],
                     exploit_path_constructible=True)],
            unverified_hypotheses=[hypothesis()]))

        result = run_script(SCRIPT, self.run_dir)
        self.assertErrorMentions(result, "Set claim_confidence to Medium or Low")

    def test_a_dependency_with_medium_confidence_is_accepted(self):
        """The rule's positive side. Declaring a dependency must remain the cheap,
        honest option -- if it also cost the finding its band or its confidence
        unconditionally, the incentive would be to leave hypotheses unlinked, which is
        the state the ids were introduced to end."""
        self.make_repo()
        self.write_findings(findings_doc(
            [finding(claim_confidence="Medium", depends_on_hypotheses=["H-001"])],
            unverified_hypotheses=[hypothesis()]))

        self.assertScriptOk(run_script(SCRIPT, self.run_dir))

    def test_dangling_hypothesis_id_is_an_error(self):
        """A finding that depends on H-004 when no H-004 exists reads as a checked
        dependency and is not one. The join is the whole point of giving hypotheses
        ids: the first run recorded eleven with no ids and no back-links, one of which
        would have gutted its only P0."""
        self.make_repo()
        self.write_findings(findings_doc(
            [finding(claim_confidence="Low", depends_on_hypotheses=["H-004"])],
            unverified_hypotheses=[hypothesis("H-001")]))

        result = run_script(SCRIPT, self.run_dir)
        self.assertErrorMentions(
            result, "references 'H-004', which is not an id in unverified_hypotheses")

    def test_orphan_hypothesis_warns_but_does_not_block(self):
        """A hypothesis no finding references is either a missing link or noise. It
        warns rather than errors because an assumption about the review as a whole is
        legitimate -- but unlinked, an assumption that would gut a finding reads to the
        reader as a caveat about the review rather than about that finding."""
        self.make_repo()
        self.write_findings(findings_doc(unverified_hypotheses=[hypothesis("H-007")]))

        result = run_script(SCRIPT, self.run_dir)
        self.assertWarningMentions(result, "referenced by no finding")
        self.assertIn("H-007", result.stderr)

    def test_both_confidence_reasons_are_required(self):
        """claim_confidence_reason must argue the claim rather than the reading. Every
        confidence_reason in the first run was a statement about whether the code had
        been read correctly, and every one of them was true -- while two of the findings
        were false."""
        self.make_repo()
        self.write_findings(findings_doc([finding(claim_confidence_reason="  ")]))

        result = run_script(SCRIPT, self.run_dir)
        self.assertErrorMentions(result, "claim_confidence_reason is required")


class P0Preconditions(SkillTestCase):

    def p0(self, **overrides):
        base = dict(band="P0", exploit_path_constructible=True,
                    depends_on_hypotheses=[],
                    context={"reachability": "unauthenticated", "exposure": "internet",
                             "data_sensitivity": "high"})
        base.update(overrides)
        return finding(**base)

    def test_p0_requires_a_constructible_exploit_path(self):
        """Calibration error #4: leaving a finding at P0 because it feels serious after
        the exploit path failed to materialise. P0 is the band that gets acted on out of
        hours, so it is the one band the validator gates on other fields."""
        self.make_repo()
        self.write_findings(findings_doc([self.p0(exploit_path_constructible=False)]))

        result = run_script(SCRIPT, self.run_dir)
        self.assertErrorMentions(result, "band P0 requires exploit_path_constructible: true")
        self.assertIn("band this P2/P3", result.stderr,
                      "the message has to name the honest alternative, or it will be "
                      "cleared by flipping the flag")

    def test_p0_missing_the_flag_entirely_is_still_rejected(self):
        """An absent flag is not a true one. Reporting 'it is absent' rather than
        'it is false' matters: the author's next move differs."""
        self.make_repo()
        f = self.p0()
        f.pop("exploit_path_constructible")
        self.write_findings(findings_doc([f]))

        result = run_script(SCRIPT, self.run_dir)
        self.assertErrorMentions(result, "and it is absent")

    def test_p0_may_not_depend_on_an_unresolved_hypothesis(self):
        """A P0 resting on something nobody has checked is a P1 with a band_if_confirmed
        of P0. This was a warning until the second run and is an error now, because the
        schema already has the field that says it correctly -- so there is no case where
        the warning was the right outcome."""
        self.make_repo()
        self.write_findings(findings_doc(
            [self.p0(claim_confidence="Medium", depends_on_hypotheses=["H-001"])],
            unverified_hypotheses=[hypothesis()]))

        result = run_script(SCRIPT, self.run_dir)
        self.assertErrorMentions(result, "band P0 depends on unresolved hypotheses")
        self.assertIn("band_if_confirmed", result.stderr,
                      "the message has to name the field that records a conditional P0")

    def test_p0_reachability_stays_a_warning(self):
        """Deliberately not an error. The two rules above are self-contradictions inside
        the finding; reachability is an argued claim about the world -- a privileged path
        whose privilege is self-service is honestly P0. Promoting it would mostly be
        cleared by relabelling reachability, which feeds the scoring factors, moving the
        falsehood somewhere harder to see."""
        self.make_repo()
        self.write_findings(findings_doc([self.p0(
            context={"reachability": "privileged", "exposure": "internet",
                     "data_sensitivity": "high"})]))

        result = run_script(SCRIPT, self.run_dir)
        self.assertWarningMentions(result, "band P0 with reachability 'privileged'")

    def test_a_clean_p0_passes(self):
        """The preconditions must be satisfiable. A P0 with a constructible path, no
        dependencies and unauthenticated reachability is the band working as designed,
        and the suite has to prove the gate opens as well as closes."""
        self.make_repo()
        self.write_findings(findings_doc([self.p0()]))

        result = run_script(SCRIPT, self.run_dir)
        self.assertScriptOk(result)
        self.assertEqual(json.loads(result.stdout)["bands"]["P0"], 1)


class AbsenceClaims(SkillTestCase):

    SCOPE = {"command": "rg -n --type py 'authorise\\(' src/",
             "paths_searched": ["src/", "infra/"],
             "exclusions": "none"}

    def test_absence_claim_in_the_title_requires_a_scope(self):
        """Both findings withdrawn from the first run were absence claims -- 'only 4 of
        9 writers validate' and 'no human step exists' -- asserted over a scope that was
        never written down. An absence claim is a universal quantifier, and one with an
        unstated domain cannot be checked by the reader or defended by the author."""
        self.make_repo()
        self.write_findings(findings_doc([finding(
            title="No ownership check exists on the user detail handler")]))

        result = run_script(SCRIPT, self.run_dir)
        self.assertErrorMentions(result, "negative_claim_scope")
        self.assertIn("absence claim", result.stderr)

    def test_absence_claim_in_the_description_requires_a_scope(self):
        """The trigger reads the description as well as the title, because the claim
        that generalises is usually in the prose: a neutral title over a description
        saying 'none of the writers validate' is the same universal quantifier."""
        self.make_repo()
        self.write_findings(findings_doc([finding(
            description="Nothing in the request path checks that the caller owns the row.")]))

        result = run_script(SCRIPT, self.run_dir)
        self.assertErrorMentions(result, "negative_claim_scope")

    def test_absence_claim_scope_requires_stated_exclusions(self):
        """"exclusions": "none" has to be written out. An omitted field is
        indistinguishable from an unconsidered one, and the difference is whether the
        author thought about the test directory before saying 'nowhere'."""
        self.make_repo()
        scope = dict(self.SCOPE)
        scope.pop("exclusions")
        self.write_findings(findings_doc([finding(
            title="No ownership check exists on the user detail handler",
            negative_claim_scope=scope)]))

        result = run_script(SCRIPT, self.run_dir)
        self.assertErrorMentions(result, "negative_claim_scope.exclusions is required")

    def test_absence_claim_with_a_full_scope_is_accepted(self):
        """The rule is satisfiable in one line of JSON. If it were not, the response
        would be to reword the finding until the regex stops matching -- which removes
        the scope statement and keeps the unquantified claim."""
        self.make_repo()
        self.write_findings(findings_doc([finding(
            title="No ownership check exists on the user detail handler",
            negative_claim_scope=self.SCOPE)]))

        self.assertScriptOk(run_script(SCRIPT, self.run_dir))


class Withdrawals(SkillTestCase):

    def test_withdrawn_is_a_required_key(self):
        """In the first run a retraction existed only as a paragraph in the coverage
        narrative, while findings.json still carried the live finding asserting the
        withdrawn claim. findings.json is what the CSV, the SARIF and the Linear phase
        read: a retraction that is not in it has not happened."""
        self.make_repo()
        doc = findings_doc()
        doc.pop("withdrawn")
        self.write_findings(doc)

        result = run_script(SCRIPT, self.run_dir)
        self.assertErrorMentions(result, "'withdrawn' is required")

    def test_a_live_finding_may_not_reference_a_withdrawn_id(self):
        """A retracted claim cannot be load-bearing for a live finding. The check walks
        every string in the finding, because the reference is as likely to be in the
        impact paragraph or a remediation as in the description."""
        self.make_repo()
        self.write_findings(findings_doc(
            [finding(impact="Same root cause as F-019, which established the pattern.")],
            withdrawn=[withdrawal("F-019")]))

        result = run_script(SCRIPT, self.run_dir)
        self.assertErrorMentions(result, "references F-019, which is withdrawn")

    def test_a_withdrawn_id_may_not_also_be_live(self):
        """A finding is either live or retracted. Reusing the id for a replacement
        finding leaves two records under one id, and every downstream consumer joins on
        it."""
        self.make_repo()
        self.write_findings(findings_doc([finding(id="F-019")],
                                         withdrawn=[withdrawal("F-019")]))

        result = run_script(SCRIPT, self.run_dir)
        self.assertErrorMentions(result, "also appears in 'withdrawn'")

    def test_rebuttal_evidence_is_checked_against_the_tree(self):
        """The rebuttal is the claim that now stands. Prose alone reproduces the
        original error in the opposite direction, so rebuttal_evidence is held to the
        same standard as finding evidence -- symbol present in the file included."""
        self.make_repo()
        bad = withdrawal("F-019")
        bad["rebuttal_evidence"] = [{"path": "src/handlers.py", "start_line": 6,
                                     "end_line": 8, "symbol": "checkRateLimit"}]
        self.write_findings(findings_doc(withdrawn=[bad]))

        result = run_script(SCRIPT, self.run_dir)
        self.assertErrorMentions(result, "does not occur anywhere in src/handlers.py")

    def test_original_evidence_is_checked_only_for_shape(self):
        """Deliberately loose. A finding is often withdrawn precisely because its
        evidence was wrong, and a withdrawal has to stay recordable -- a validator that
        demanded the bad citation resolve would make the retraction impossible to
        write."""
        self.make_repo()
        entry = withdrawal("F-019")
        entry["original_evidence"] = [{"path": "src/deleted_since.py", "start_line": 900,
                                       "symbol": "gone"}]
        self.write_findings(findings_doc(withdrawn=[entry]))

        self.assertScriptOk(run_script(SCRIPT, self.run_dir))

    def test_a_withdrawal_must_say_who_raised_it(self):
        """A withdrawal with no attribution cannot be audited or reversed. The three
        required fields are the claim as stated, what refutes it, and who objected."""
        self.make_repo()
        self.write_findings(findings_doc(withdrawn=[withdrawal("F-019", raised_by="")]))

        result = run_script(SCRIPT, self.run_dir)
        self.assertErrorMentions(result, "withdrawn[0].raised_by is required")


class Fingerprints(SkillTestCase):

    def test_duplicate_fingerprints_are_rejected(self):
        """Two findings with one fingerprint collapse to a single SARIF rule and a
        single Linear issue: the second is silently lost downstream. One finding with
        two evidence entries is the shape that survives."""
        self.make_repo()
        self.write_findings(findings_doc([finding(id="F-001"), finding(id="F-002")]))

        result = run_script(SCRIPT, self.run_dir)
        self.assertErrorMentions(result, "duplicate fingerprint")

    def test_duplicate_ids_are_rejected(self):
        """Every downstream consumer joins on the id -- the ledger, the delta's
        prior_art map, the Linear trailer. Two findings under one id make all three
        ambiguous."""
        self.make_repo()
        self.write_findings(findings_doc([
            finding(id="F-001"),
            finding(id="F-001", fingerprint="a02|infra/policy.sql|module|public-column-grant",
                    evidence=[{"path": "infra/policy.sql", "start_line": 2, "end_line": 2,
                               "symbol": "module"}])]))

        result = run_script(SCRIPT, self.run_dir)
        self.assertErrorMentions(result, "duplicate id")

    def test_fingerprint_format_is_enforced(self):
        """Four pipe-separated fields, with a lowercase category code and a lowercase
        kebab-case slug. The slug is what a rename-pair is detected on, so a slug that
        varies in case or word separator between runs breaks likely_rename as well as
        the exact match."""
        self.make_repo()
        for bad in ("a01|src/handlers.py|get_user",
                    "a01|src/handlers.py|get_user|missing|check",
                    "A01|src/handlers.py|get_user|missing-check",
                    "a01|src/handlers.py|get_user|Missing_Check"):
            with self.subTest(fingerprint=bad):
                self.write_findings(findings_doc([finding(fingerprint=bad)]))
                result = run_script(SCRIPT, self.run_dir)
                self.assertErrorMentions(result, "fingerprint must be")

    def test_line_numbers_in_the_path_segment_are_rejected(self):
        """A fingerprint whose path segment ends in a line number is rejected.

        delta-and-waivers.md says a fingerprint carries no line numbers, and the error
        message has always promised "no line numbers", but `FP` alone did not enforce
        it: the path segment is `[^|]+`, so `a01|src/handlers.py:11|get_user|slug`
        validated. This suite found that gap on its first run and it was fixed in 2.5.0.

        The cost of the gap: a fingerprint carrying a line number changes whenever
        anything above the finding is edited, so the same weakness is reported fixed and
        new on the following run, and its SARIF ruleId churns -- GitHub closes the alert
        and opens a fresh one every time. Line numbers belong in evidence[], which is
        checked against the file and is expected to move.

        Only the path segment is checked. The symbol segment legitimately carries digits
        (getUser2) and the slug is already constrained."""
        self.make_repo()
        self.write_findings(findings_doc([finding(
            fingerprint="a01|src/handlers.py:11|get_user|missing-object-ownership-check")]))

        result = run_script(SCRIPT, self.run_dir)
        self.assertErrorMentions(result, "ends in a line number")

        # A path with no line number, and one whose symbol carries digits, both pass.
        for fp in ("a01|src/handlers.py|get_user|missing-object-ownership-check",
                   "a01|src/handlers.py|getUser2|missing-object-ownership-check"):
            self.write_findings(findings_doc([finding(fingerprint=fp)]))
            self.assertScriptOk(run_script(SCRIPT, self.run_dir))


class PriorArt(SkillTestCase):
    """The remediation a previous run reached is inherited, not replaced silently."""

    PREV_REMEDIATION = ("revoke the blanket column grant on public.articles, then re-grant "
                        "only the columns the public site renders")

    def previous(self, remediation=None, fingerprint=None, fid="F-004"):
        return self.previous_run(findings_doc([finding(
            id=fid,
            fingerprint=fingerprint or finding()["fingerprint"],
            remediation=remediation or self.PREV_REMEDIATION)]))

    def test_materially_changed_remediation_without_a_reason_is_an_error(self):
        """On 2026-08-20 this skill re-derived the previous run's P0 and proposed a
        weaker instrument that silently does nothing, while the remediation that works
        sat in the tracker throughout. The delta matched the fingerprint and said
        Persisting: it compares fingerprints, and nothing compared understanding."""
        self.make_repo()
        self.previous()
        self.write_findings(findings_doc([finding(
            remediation="Add a row-level security policy on public.articles so the anon "
                        "role cannot select the internal notes column.")]))

        result = run_script(SCRIPT, self.run_dir)
        self.assertErrorMentions(result, "remediation differs materially")
        self.assertIn("That run said:", result.stderr,
                      "the error has to quote the previous remediation, or the author "
                      "has to go and find it to act on the message")
        self.assertNoDerivedOutputs()

    def test_a_reworded_remediation_passes(self):
        """Exact string equality would be unusable: a moved comma or a renamed file
        would demand a written justification, the rule would be read as noise, and it
        would be routed around inside one run. A reword keeps the nouns that name the
        instrument and its objects."""
        self.make_repo()
        self.previous()
        reword = read_json(FIXTURES / "remediation-pairs.json")["same_instrument"]["reword"]
        self.write_findings(findings_doc([finding(remediation=reword)]))

        result = run_script(SCRIPT, self.run_dir)
        self.assertScriptOk(result)
        self.assertNotIn("remediation differs materially", result.stderr)

    def test_a_stated_reason_permits_the_change(self):
        """The rule asks for one sentence, not for obedience. An author who has a reason
        to change the instrument records it and proceeds; the failure being prevented is
        the silent substitution, not the disagreement."""
        self.make_repo()
        self.previous()
        self.write_findings(findings_doc([finding(
            remediation="Add a row-level security policy on public.articles so the anon "
                        "role cannot select the internal notes column.",
            remediation_change_reason="The column grant was reverted by a later "
                                      "migration, so the previous instrument no longer "
                                      "applies.")]))

        self.assertScriptOk(run_script(SCRIPT, self.run_dir))

    def test_secondary_key_match_warns_rather_than_errors(self):
        """The weak join -- same category and file, different symbol or slug -- may not
        be the same finding at all. Two findings in one file under one category are
        ordinary, and erroring on that pairing would attribute a remediation to a
        finding that never had one. A question gets a warning."""
        self.make_repo()
        self.previous(fingerprint="a01|src/handlers.py|fetch_user|missing-ownership-guard")
        self.write_findings(findings_doc([finding(
            remediation="Add a row-level security policy on public.articles so the anon "
                        "role cannot select the internal notes column.")]))

        result = run_script(SCRIPT, self.run_dir)
        self.assertWarningMentions(result, "This join is category and file only")

    def test_supersedes_must_name_a_finding_in_the_previous_run(self):
        """A lineage that points at nothing is worse than none: it reads as a checked
        continuation and is not one. Lineage stated in the data survives a
        fingerprint-convention change -- lineage re-derived from the fingerprint does
        not, which is how every finding from the earlier run looked fixed between
        skill versions 1.2.0 and 2.2.0."""
        self.make_repo()
        self.previous(fid="F-004")
        self.write_findings(findings_doc([finding(supersedes="F-777")]))

        result = run_script(SCRIPT, self.run_dir)
        self.assertErrorMentions(result, "supersedes 'F-777' names no finding")

    def test_undeclared_lineage_is_reported_once_for_the_run(self):
        """Reported once rather than once per finding: on a second run it is true of
        every persisting finding, and thirty copies of one notice bury the warnings that
        fired once."""
        self.make_repo()
        self.previous()
        self.write_findings(findings_doc([finding(remediation=self.PREV_REMEDIATION)]))

        result = run_script(SCRIPT, self.run_dir)
        self.assertWarningMentions(result, "carry no 'supersedes'")
        self.assertEqual(result.stderr.count("carry no 'supersedes'"), 1)

    def test_an_unreadable_previous_run_degrades_silently(self):
        """The previous run adds rigour where it exists and must block nothing where it
        does not. A validator that failed on a truncated previous findings.json would
        make a corrupted old directory a reason this run cannot publish."""
        self.make_repo()
        prev = self.repo / "security-audit" / self.PREVIOUS_RUN
        prev.mkdir(parents=True)
        (prev / "findings.json").write_text("{ this is not json", encoding="utf-8")
        self.write_findings(findings_doc())

        result = run_script(SCRIPT, self.run_dir)
        self.assertScriptOk(result)
        self.assertIsNone(json.loads(result.stdout)["remediations_checked_against_run"])

    def test_materiality_threshold_sits_where_it_is_documented(self):
        """0.60, placed from measurement rather than taste, over content words scored
        with the Dice coefficient. The synthetic pairs make both edges exact: three
        shared tokens of five and five is 0.60 and passes; four of seven and seven is
        0.5714 and does not. A drift in the stemmer or the stopword list moves the line
        between 'reworded' and 'substituted' and shows up here."""
        module = load_script(SCRIPT)
        edges = read_json(FIXTURES / "remediation-pairs.json")["threshold_edges"]

        at_score = module.remediation_similarity(*edges["at_threshold"])
        below_score = module.remediation_similarity(*edges["below_threshold"])
        self.assertAlmostEqual(at_score, edges["at_threshold_score"], places=6)
        self.assertAlmostEqual(below_score, edges["below_threshold_score"], places=6)
        self.assertEqual(module.REMEDIATION_SIMILARITY, 0.60)
        self.assertGreaterEqual(at_score, module.REMEDIATION_SIMILARITY)
        self.assertLess(below_score, module.REMEDIATION_SIMILARITY)

    def test_reworded_and_substituted_remediations_stay_far_apart(self):
        """The two populations the threshold sits between, measured against the real
        2026-08-19 remediation. Rewording, shortening and elaborating the same
        instrument score high; an RLS policy, an application-side select list and a
        table split each retain only the object names. If these ever meet in the middle
        the threshold is no longer separating anything."""
        module = load_script(SCRIPT)
        pairs = read_json(FIXTURES / "remediation-pairs.json")
        base = pairs["baseline"]

        for name, text in pairs["same_instrument"].items():
            if name.startswith("_"):
                continue
            with self.subTest(same_instrument=name):
                self.assertGreaterEqual(module.remediation_similarity(base, text),
                                        module.REMEDIATION_SIMILARITY)
        for name, text in pairs["different_instrument"].items():
            if name.startswith("_"):
                continue
            with self.subTest(different_instrument=name):
                self.assertLess(module.remediation_similarity(base, text),
                                module.REMEDIATION_SIMILARITY)

    def test_threshold_edges_end_to_end(self):
        """The scorer's edges reaching the exit code, because the unit test above proves
        the arithmetic and not the wiring. Equal to the threshold passes; one step below
        it stops the run."""
        edges = read_json(FIXTURES / "remediation-pairs.json")["threshold_edges"]
        for label, (prev_text, cur_text), fails in (
                ("at", edges["at_threshold"], False),
                ("below", edges["below_threshold"], True)):
            with self.subTest(edge=label):
                self.setUp()
                self.make_repo()
                self.previous(remediation=prev_text)
                self.write_findings(findings_doc([finding(remediation=cur_text)]))
                result = run_script(SCRIPT, self.run_dir)
                if fails:
                    self.assertErrorMentions(result, "remediation differs materially")
                else:
                    self.assertScriptOk(result)


class BackCompatibility(SkillTestCase):

    def test_pre_2_0_findings_validate_with_deprecation_warnings(self):
        """A findings.json written by skill 1.2.0 carries one `confidence` field and no
        `scoring_basis`. It has to keep validating -- the previous run's file is read by
        this run's prior-art check -- but the mapping cannot be silent: the old
        confidence_reason was always a statement about whether the code had been read
        correctly, so copying it onto the claim side is almost certainly wrong."""
        self.make_repo()
        legacy = read_json(FIXTURES / "findings-pre-2.0.json")
        self.write_findings(legacy)

        result = run_script(SCRIPT, self.run_dir)
        self.assertScriptOk(result)
        self.assertWarningMentions(result, "DEPRECATED 'confidence'")
        self.assertWarningMentions(result, "DEPRECATED missing 'scoring_basis'")
        self.assertIn("F-001", result.stderr)
        self.assertTrue((self.run_dir / "findings.sarif").exists())

    def test_assumed_cvss_basis_does_not_change_the_published_severity(self):
        """The back-compat mapping assumes "cvss" for a file that predates the field.
        That must not silently re-score anything: the legacy finding carries a real base
        score and the SARIF has to publish it, not a band default."""
        self.make_repo()
        self.write_findings(read_json(FIXTURES / "findings-pre-2.0.json"))

        run_script(SCRIPT, self.run_dir)
        sarif = read_json(self.run_dir / "findings.sarif")
        self.assertEqual(
            sarif["runs"][0]["tool"]["driver"]["rules"][0]["properties"]["security-severity"],
            "8.7")


class RunLevelRules(SkillTestCase):

    def test_sound_controls_is_required(self):
        """Controls verified as correctly implemented tell the reader what was actually
        examined, and distinguish 'reviewed and fine' from 'not looked at'. Silence is
        ambiguous, and an ambiguous coverage claim is what makes a quiet chapter
        unreadable."""
        self.make_repo()
        doc = findings_doc()
        doc.pop("sound_controls")
        self.write_findings(doc)

        result = run_script(SCRIPT, self.run_dir)
        self.assertErrorMentions(result, "'sound_controls' is required")

    def test_unverified_hypotheses_is_required_even_when_empty(self):
        """Findings depend on these by id, so the list has to exist before a dependency
        can be declared. An empty list is a valid answer; an absent key is not."""
        self.make_repo()
        doc = findings_doc()
        doc.pop("unverified_hypotheses")
        self.write_findings(doc)

        result = run_script(SCRIPT, self.run_dir)
        self.assertErrorMentions(result, "'unverified_hypotheses' is required")

    def test_cost_words_in_a_band_justification_warn(self):
        """'P1 rather than P2 on effort-adjusted risk' is a category error: a band that
        has absorbed cost cannot be compared with one that has not, and the reader
        cannot tell which they are looking at. Cost enters twice -- in fix_effort, and in
        the ordering of the quick-wins list."""
        self.make_repo()
        self.write_findings(findings_doc([finding(
            band_justification="P1 rather than P2 on leverage: the fix is cheap.")]))

        result = run_script(SCRIPT, self.run_dir)
        self.assertWarningMentions(result, "band_justification mentions")

    def test_structural_work_may_not_name_a_finding_that_does_not_exist(self):
        """A structural theme pointing at a finding id from a previous run, or at a typo,
        claims coverage it does not have -- and the root-cause warning below then thinks
        the cause is addressed."""
        self.make_repo()
        self.write_findings(findings_doc(structural_work=[
            {"theme": "One authorisation layer for object reads",
             "change": "Route every object read through a single ownership predicate.",
             "effort": "L", "finding_ids": ["F-001", "F-404"]}]))

        result = run_script(SCRIPT, self.run_dir)
        self.assertErrorMentions(result, "references 'F-404'")

    def test_structural_work_is_never_small(self):
        """If the change takes under a day it is a finding's remediation, not an
        architectural theme. Twenty missing ownership checks is one missing
        authorisation layer, and calling that S loses the distinction the list exists
        to draw."""
        self.make_repo()
        self.write_findings(findings_doc(structural_work=[
            {"theme": "One authorisation layer", "change": "Add the predicate.",
             "effort": "S", "finding_ids": ["F-001"]}]))

        result = run_script(SCRIPT, self.run_dir)
        self.assertErrorMentions(result, "effort must be M/L/XL")

    def test_three_findings_sharing_a_root_cause_warn_without_structural_work(self):
        """In the first run four findings were one root cause with four fixes, and the
        only place that said so was a paragraph in the action plan -- invisible to
        anyone sorting the CSV or triaging the GitHub alerts. Left as separate tickets
        the shared cause is never fixed."""
        self.make_repo()
        findings = []
        for n, (path, symbol) in enumerate(
                (("src/handlers.py", "get_user"),
                 ("src/handlers.py", "update_user"),
                 ("src/wide.py", "wide_handler")), start=1):
            findings.append(finding(
                id=f"F-00{n}",
                fingerprint=f"a01|{path}|{symbol}|missing-ownership-check-{n}",
                root_cause_id="missing-authorisation-layer",
                evidence=[{"path": path, "start_line": 1, "end_line": 2,
                           "symbol": symbol}]))
        self.write_findings(findings_doc(findings))

        result = run_script(SCRIPT, self.run_dir)
        self.assertWarningMentions(result, "no structural_work entry names any of them")


class BadArguments(SkillTestCase):

    def test_missing_findings_json_exits_two(self):
        """Exit 2 is 'you pointed me at the wrong directory', and it must stay
        distinguishable from exit 1, which is 'the findings are wrong'. An orchestrator
        that conflated them would report a mistyped path as a failed review."""
        self.make_repo()
        result = run_script(SCRIPT, self.run_dir)
        self.assertEqual(result.returncode, 2)
        self.assertIn("missing", result.stderr)


if __name__ == "__main__":
    unittest.main()
