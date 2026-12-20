"""crypto_inventory.py -- the post-quantum cryptographic inventory.

Before 2.9.0 the review had no position on algorithms that are sound today and broken by
a quantum computer, so RSA and X25519 passed silently. Each test builds a tiny repository
in a temporary directory (not a git checkout, so the bounded walk lists it) and checks
one classification, in both directions where the negative case is the one that matters.
"""
from __future__ import annotations

import json
import unittest

from support import SkillTestCase, load_script, run_script

SCRIPT = "crypto_inventory.py"


class InventoryTestCase(SkillTestCase):

    def repo_with(self, files: dict) -> None:
        self.root = self.tmp / "target"
        self.root.mkdir()
        for rel, text in files.items():
            path = self.root / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text, encoding="utf-8")

    def inventory(self, files: dict, *args) -> dict:
        self.repo_with(files)
        result = run_script(SCRIPT, "--root", self.root, *args)
        self.assertEqual(result.returncode, 0,
                         f"STDOUT:\n{result.stdout}\nSTDERR:\n{result.stderr}")
        return json.loads(result.stdout)

    @staticmethod
    def family(inv: dict, name: str) -> dict | None:
        for f in inv["families"]:
            if f["family"] == name:
                return f
        return None


class Interface(InventoryTestCase):

    def test_the_output_shape_is_the_documented_one(self):
        """The orchestrator and the SPEC-key-material unit read this file by key. A
        renamed key would read as an empty inventory -- 'no quantum-vulnerable
        cryptography' -- which is the false assurance the inventory exists to prevent."""
        inv = self.inventory({"app.py": "import rsa\n"})
        for key in ("schema_version", "generated", "root", "profile", "profile_source",
                    "files_scanned", "bytes_read", "truncated", "summary",
                    "quantum_vulnerable", "pqc_present", "families", "notes"):
            self.assertIn(key, inv)
        fam = self.family(inv, "rsa")
        for key in ("family", "purpose", "status", "note", "lines", "evidence",
                    "test_only_lines", "test_only_evidence"):
            self.assertIn(key, fam)
        self.assertEqual(fam["evidence"], ["app.py:1: rsa"])

    def test_json_out_is_written_and_matches_stdout(self):
        """SKILL.md runs it with --json-out into the run directory; the unit reads the
        file, not stdout. A file that differed from what was printed would give the
        unit and the operator different inventories."""
        self.repo_with({"app.py": "import rsa\n"})
        out = self.tmp / "crypto-inventory.json"
        result = run_script(SCRIPT, "--root", self.root, "--json-out", out)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(out.read_text(encoding="utf-8"))["families"],
                         json.loads(result.stdout)["families"])

    def test_a_missing_root_is_exit_2(self):
        """Exit 2 means 'correct the invocation'. Scanning a non-existent root and
        reporting an empty inventory would read as a repository with no cryptography."""
        result = run_script(SCRIPT, "--root", self.tmp / "nope")
        self.assertEqual(result.returncode, 2)


class Classification(InventoryTestCase):

    def test_classical_asymmetric_algorithms_are_quantum_vulnerable(self):
        """The whole point of 2.9.0: RSA, ECDSA, Ed25519 and X25519 are not broken
        today, and each must still be reported as quantum-vulnerable."""
        inv = self.inventory({"app.py": (
            "k = rsa.generate_private_key(public_exponent=65537, key_size=3072)\n"
            "jwt.encode(p, key, algorithm='ES256')\n"
            "sk = Ed25519PrivateKey.generate()\n"
            "peer = X25519PublicKey.from_public_bytes(b)\n")})
        self.assertEqual(sorted(inv["quantum_vulnerable"]),
                         ["ecdh-x25519", "ecdsa", "eddsa", "rsa"])

    def test_a_hybrid_tls_group_is_hybrid_and_not_also_its_parts(self):
        """X25519MLKEM768 contains both 'X25519' and 'MLKEM768'. Reported as its parts,
        a quantum-resistant configuration would show up as a quantum-vulnerable X25519
        finding -- the exact opposite of the truth."""
        inv = self.inventory({"tls.conf": "ssl_ecdh_curve X25519MLKEM768;\n"})
        self.assertEqual(self.family(inv, "hybrid-kem-768")["status"], "hybrid-pqc")
        self.assertIsNone(self.family(inv, "ecdh-x25519"))
        self.assertIsNone(self.family(inv, "ml-kem"))
        self.assertEqual(inv["quantum_vulnerable"], [])

    def test_a_hybrid_beside_a_classical_fallback_reports_both(self):
        """A groups list offering X25519MLKEM768 and plain X25519 still lets a client
        negotiate classical-only key exchange. Consuming the hybrid must not hide the
        fallback on the same line."""
        inv = self.inventory({"tls.conf": "groups = X25519MLKEM768:X25519\n"})
        self.assertIsNotNone(self.family(inv, "hybrid-kem-768"))
        self.assertIn("ecdh-x25519", inv["quantum_vulnerable"])

    def test_pre_standard_kyber_is_not_reported_as_ml_kem(self):
        """Kyber and the draft group X25519Kyber768Draft00 are not FIPS 203. Reporting
        them as PQC would tell the operator a migration was done when it must be
        redone."""
        inv = self.inventory({"app.go": 'groups := "X25519Kyber768Draft00"\n'
                                        "k := kyber768.New()\n"})
        self.assertEqual(self.family(inv, "kyber-draft")["status"], "pre-standard-pqc")
        self.assertEqual(inv["pqc_present"], [])

    def test_fips_pqc_algorithms_are_pqc(self):
        """ML-KEM and ML-DSA are the approved algorithms; a repository that uses them
        must see them credited."""
        inv = self.inventory({"app.py": 'kem = oqs.KeyEncapsulation("ML-KEM-768")\n'
                                        'sig = oqs.Signature("ML-DSA-65")\n'})
        self.assertEqual(sorted(inv["pqc_present"]), ["ml-dsa", "ml-kem"])

    def test_the_falcon_web_framework_is_not_fn_dsa(self):
        """Falcon is also a Python web framework. Matching the bare word would credit
        every Falcon app with a post-quantum signature scheme."""
        inv = self.inventory({"app.py": "import falcon\napp = falcon.App()\n"})
        self.assertIsNone(self.family(inv, "fn-dsa"))
        inv = self.inventory_again({"sig.py": 'alg = "Falcon-512"\n'})
        self.assertEqual(self.family(inv, "fn-dsa")["status"],
                         "pqc-not-yet-standardised")

    def inventory_again(self, files: dict) -> dict:
        root = self.tmp / "second"
        root.mkdir()
        for rel, text in files.items():
            (root / rel).write_text(text, encoding="utf-8")
        result = run_script(SCRIPT, "--root", root)
        self.assertEqual(result.returncode, 0, result.stderr)
        return json.loads(result.stdout)

    def test_ml_dsa_is_not_reported_as_dsa(self):
        """'ML-DSA' contains 'DSA' after a hyphen, which is a word boundary. Without the
        guard every ML-DSA use would also appear as quantum-vulnerable DSA."""
        inv = self.inventory({"app.py": 'sig = "ML-DSA-87"\n'})
        self.assertIsNone(self.family(inv, "dsa"))

    def test_a_short_rsa_key_is_classically_weak_as_well(self):
        """A 1024-bit RSA key is broken today. Filing it only as a future quantum
        problem would under-band a present-day weakness."""
        inv = self.inventory({"gen.sh": "openssl req -newkey rsa:1024 -nodes\n"})
        self.assertEqual(self.family(inv, "rsa-short-key")["status"], "classically-weak")
        self.assertIn("rsa", inv["quantum_vulnerable"])

    def test_a_pem_header_is_inventoried_without_its_contents(self):
        """ASVS asks for keys and certificates in the inventory. The match must be the
        header only: copying a private key into crypto-inventory.json would publish it
        with the run."""
        inv = self.inventory({"certs/server.key": (
            "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASC\n"
            "-----END PRIVATE KEY-----\n")})
        fam = self.family(inv, "key-or-certificate-file")
        self.assertEqual(fam["evidence"], ["certs/server.key:1: -----BEGIN PRIVATE KEY-----"])
        self.assertNotIn("MIIEvQ", json.dumps(inv))


class Scope(InventoryTestCase):

    def test_tests_and_fixtures_do_not_count(self):
        """A test vector for Ed25519 is not the application using Ed25519. Counted, it
        would raise a quantum-vulnerable signature finding against a product that has
        none -- the same trap detect_stack.py fell into on this repository."""
        inv = self.inventory({"tests/test_sig.py": "Ed25519PrivateKey.generate()\n"})
        self.assertEqual(inv["quantum_vulnerable"], [])
        self.assertEqual(self.family(inv, "eddsa")["test_only_lines"], 1)

    def test_prose_is_never_scanned(self):
        """A README saying 'we will migrate off RSA' is a plan, not a call site."""
        inv = self.inventory({"README.md": "We use RSA today.\n"})
        self.assertEqual(inv["families"], [])

    def test_the_audits_own_output_is_skipped(self):
        """security-audit/ holds last run's report, which names every algorithm it
        reviewed. Reading it would re-raise last run's findings as this run's leads."""
        inv = self.inventory({"security-audit/2026-12-01/notes.json": '{"a": "RSA"}\n'})
        self.assertEqual(inv["families"], [])


class Profiles(InventoryTestCase):

    def test_nist_accepts_aes_128_and_sha_256(self):
        """NIST and the NCSC both keep AES-128 and SHA-256. Flagging them by default
        would bury the real migration work under findings nobody needs to act on --
        the reason the maintainer chose nist as the default on 2026-12-19."""
        inv = self.inventory({"app.py": "c = 'aes-128-gcm'\nh = hashlib.sha256(x)\n"})
        self.assertEqual(inv["profile"], "nist")
        self.assertEqual(inv["profile_source"], "default")
        self.assertEqual(self.family(inv, "aes-128-192")["status"], "acceptable")
        self.assertEqual(self.family(inv, "sha-256")["status"], "acceptable")

    def test_sha_224_is_not_acceptable_even_under_nist(self):
        """2.9.0 grouped SHA-224 with SHA-256 as acceptable. Checked against the primary
        text of NIST IR 8547 on 2026-12-19, SHA-224's 112-bit collision strength is
        below security category 1 and 112-bit symmetric standards are disallowed in
        2030; grouping it with SHA-256 told the operator a hash with a deadline had
        none. SHA-512/224 must not be read as SHA-512 either."""
        inv = self.inventory({"app.py": "a = hashlib.sha224(x)\nb = 'SHA-512/224'\n"
                                        "c = hashlib.sha3_224(x)\n"})
        fam = self.family(inv, "sha-224")
        self.assertEqual(fam["status"], "legacy-112-bit")
        self.assertEqual(fam["lines"], 3)
        self.assertIsNone(self.family(inv, "sha-384-512"))
        self.assertIsNone(self.family(inv, "sha-256"))

    def test_cnsa2_from_config_reports_below_profile(self):
        """A repository that adopted CNSA 2.0 sets it once in config.yml. If the setting
        were ignored, AES-128 and ML-KEM-768 would pass a review held to a standard
        that forbids them."""
        inv = self.inventory({
            "security-audit/config.yml": "version: 1\ncrypto:\n  profile: cnsa2\n",
            "app.py": "c = 'aes-128-gcm'\nk = 'ML-KEM-768'\nk2 = 'ML-KEM-1024'\n"})
        self.assertEqual(inv["profile"], "cnsa2")
        self.assertEqual(inv["profile_source"], "security-audit/config.yml")
        self.assertEqual(self.family(inv, "aes-128-192")["status"], "below-profile")
        self.assertEqual(self.family(inv, "ml-kem")["status"], "below-profile")
        self.assertEqual(self.family(inv, "ml-kem-1024")["status"], "pqc")

    def test_cnsa2_rules_checked_against_the_nsa_faq(self):
        """2.9.0 wrote the cnsa2 profile from secondary sources, and credited SHA-3,
        HSS/XMSS^MT and the SecP384r1MLKEM1024 hybrid as compliant. The CNSA 2.0 FAQ
        v2.2 (Oct 2026), read on 2026-12-19, approves none of them for general use: a
        review held to CNSA 2.0 would have passed three things the standard rejects.
        Under nist all three stay credited."""
        files = {"app.py": "h = hashlib.sha3_384(x)\nsig = 'HSS/LMS'\n"
                           "g = 'SecP384r1MLKEM1024'\nfw = 'LMS_SHA256_M24_H10'\n"}
        inv = self.inventory(files, "--profile", "cnsa2")
        self.assertEqual(self.family(inv, "sha3")["status"], "below-profile")
        self.assertEqual(self.family(inv, "hss-xmssmt")["status"], "below-profile")
        self.assertEqual(self.family(inv, "hybrid-kem-1024")["status"], "below-profile")
        self.assertEqual(self.family(inv, "lms-xmss")["status"], "pqc")
        self.assertEqual(self.family(inv, "lms-xmss")["lines"], 1,
                         "HSS/LMS must not also count as single-tree LMS")
        nist = self.inventory_again(files)
        self.assertEqual(self.family(nist, "sha3")["status"], "acceptable")
        self.assertEqual(self.family(nist, "hss-xmssmt")["status"], "pqc")
        self.assertEqual(self.family(nist, "hybrid-kem-1024")["status"], "hybrid-pqc")

    def inventory_again(self, files: dict) -> dict:
        root = self.tmp / "second"
        root.mkdir()
        for rel, text in files.items():
            (root / rel).write_text(text, encoding="utf-8")
        result = run_script(SCRIPT, "--root", root)
        self.assertEqual(result.returncode, 0, result.stderr)
        return json.loads(result.stdout)

    def test_an_unknown_profile_in_config_stops_rather_than_defaulting(self):
        """A misspelt 'cnsa-2' silently becoming nist would apply a weaker standard than
        the repository asked for, and nothing in the output would say so."""
        self.repo_with({"security-audit/config.yml": "crypto:\n  profile: cnsa-2\n"})
        result = run_script(SCRIPT, "--root", self.root)
        self.assertEqual(result.returncode, 2)
        self.assertIn("cnsa-2", result.stderr)

    def test_the_command_line_profile_overrides_config(self):
        """--profile is how an operator runs one review to a different standard without
        editing a committed file."""
        inv = self.inventory({"security-audit/config.yml": "crypto:\n  profile: cnsa2\n",
                              "app.py": "x = 1\n"}, "--profile", "nist")
        self.assertEqual(inv["profile"], "nist")
        self.assertEqual(inv["profile_source"], "--profile")


class Wiring(unittest.TestCase):

    def test_the_key_material_brief_carries_the_post_quantum_pass(self):
        """The guide is only applied if the unit is told to apply it. A brief edit that
        dropped part (5) would silently remove the post-quantum review from every run."""
        plan_run = load_script("plan_run.py")
        unit = next(u for u in plan_run.UNITS if u["id"] == "SPEC-key-material")
        text = unit["brief"]
        self.assertIn("POST-QUANTUM READINESS", text)
        self.assertIn("references/post-quantum.md", text)
        self.assertIn("crypto-inventory.json", text)


if __name__ == "__main__":
    unittest.main()
