import csv
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from identity import jml_reconcile, metrics, nhi_inventory, run  # noqa: E402
from identity.common import load_policy  # noqa: E402

FIX = os.path.join(ROOT, "tests", "fixtures")
POLICY = load_policy()


def load(name):
    with open(os.path.join(FIX, name), encoding="utf-8") as fh:
        return json.load(fh)


class FindingFormatTests(unittest.TestCase):
    def test_every_rule_has_severity_and_nist_mapping(self):
        for rule_id, rule in POLICY["rules"].items():
            self.assertIn(rule["severity"], ("high", "medium", "low"), rule_id)
            self.assertTrue(rule["nist_800_53"], rule_id)


class NhiTests(unittest.TestCase):
    def test_each_rule_fires(self):
        found = nhi_inventory.findings(load("service_accounts.json"), POLICY)
        rules = {(f["subject"], f["rule"]) for f in found}
        self.assertIn(("svc-legacy-report", "NHI-01"), rules)
        self.assertIn(("svc-legacy-report", "NHI-02"), rules)
        self.assertIn(("api-key-claims-sync", "NHI-03"), rules)
        self.assertIn(("svc-db-admin-automation", "NHI-04"), rules)
        self.assertEqual({f["nist_800_53"][0] for f in found if f["rule"] == "NHI-03"}, {"IA-5"})

    def test_compliant_identity_has_no_findings(self):
        found = nhi_inventory.findings(load("service_accounts.json"), POLICY)
        self.assertFalse([f for f in found if f["subject"] == "bot-ticket-triage"])


class MetricsTests(unittest.TestCase):
    def test_fixture_metrics(self):
        m = metrics.compute(load("users.json"), POLICY["metrics"]["dormant_days"])
        self.assertEqual(m["mfa_coverage_pct"], 66.7)
        self.assertEqual(m["privileged_without_mfa"], 1)
        self.assertEqual(m["dormant_enabled_accounts"], 1)
        self.assertEqual(m["accounts_without_hr_record"], 1)

    def test_thresholds_carry_nist_controls(self):
        rows = metrics.evaluate(metrics.compute(load("users.json"), 90), POLICY)
        self.assertFalse(any(r["pass"] for r in rows))
        self.assertTrue(all(r["nist_800_53"] for r in rows))


class JmlTests(unittest.TestCase):
    def test_fixture_reconciliation(self):
        with open(os.path.join(FIX, "hr_roster.csv"), newline="", encoding="utf-8") as fh:
            hr_rows = list(csv.DictReader(fh))
        found = {(f["subject"], f["rule"]) for f in jml_reconcile.reconcile(
            hr_rows, load("users.json"), load("directory_groups.json"), POLICY)}
        self.assertIn(("c.ortiz@example.org", "JML-01"), found)
        self.assertIn(("b.khan@example.org", "JML-02"), found)
        self.assertIn(("f.contractor@example.org", "JML-03"), found)
        self.assertNotIn(("a.lee@example.org", "JML-02"), found)


class RunTests(unittest.TestCase):
    def setUp(self):
        self.ev = tempfile.mkdtemp()

    def tearDown(self):
        shutil.rmtree(self.ev, ignore_errors=True)

    def test_evidence_is_sealed_and_history_grows(self):
        out, found, rows = run.run(FIX, self.ev, POLICY, stamp="2026-12-19T000000Z")
        run.run(FIX, self.ev, POLICY, stamp="2026-12-20T000000Z")
        self.assertTrue(found)
        if shutil.which("sha256sum"):
            check = subprocess.run(["sha256sum", "-c", "SHA256SUMS"], cwd=out, capture_output=True)
            self.assertEqual(check.returncode, 0, check.stdout)
        with open(os.path.join(self.ev, "metrics_history.csv"), encoding="utf-8") as fh:
            self.assertEqual(len(list(csv.DictReader(fh))), 2)

    def test_edited_evidence_fails_the_seal(self):
        out, _, _ = run.run(FIX, self.ev, POLICY, stamp="2026-12-19T000000Z")
        with open(os.path.join(out, "findings.json"), "a", encoding="utf-8") as fh:
            fh.write(" ")
        if shutil.which("sha256sum"):
            check = subprocess.run(["sha256sum", "-c", "SHA256SUMS"], cwd=out, capture_output=True)
            self.assertNotEqual(check.returncode, 0)


class GeneratorTests(unittest.TestCase):
    def test_generator_is_deterministic(self):
        sys.path.insert(0, os.path.join(ROOT, "tools"))
        import generate_sample
        self.assertEqual(generate_sample.generate(50), generate_sample.generate(50))


if __name__ == "__main__":
    unittest.main()
