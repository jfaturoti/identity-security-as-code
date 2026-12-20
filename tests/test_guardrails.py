"""Guardrail tests: missing data never passes, and untrusted input stops the run."""
import json
import os
import shutil
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from identity import jml_reconcile, metrics, nhi_inventory, run  # noqa: E402
from identity.common import InputError, load_policy  # noqa: E402

POLICY = load_policy()
FIX = os.path.join(ROOT, "tests", "fixtures")


def rules_for(identity):
    return {f["rule"] for f in nhi_inventory.findings([identity], POLICY)}


class MissingDataFailsClosed(unittest.TestCase):
    def test_missing_secret_age_is_a_finding(self):
        self.assertIn("NHI-05", rules_for({"name": "svc-x", "owner": "a", "last_used_days": 1,
                                           "privileged": False, "vaulted": True}))

    def test_missing_last_use_is_a_finding(self):
        self.assertIn("NHI-06", rules_for({"name": "svc-x", "owner": "a", "secret_age_days": 1,
                                           "privileged": False, "vaulted": True}))

    def test_missing_vault_status_is_a_finding(self):
        self.assertIn("NHI-07", rules_for({"name": "svc-x", "owner": "a", "last_used_days": 1,
                                           "secret_age_days": 1, "privileged": True}))

    def test_complete_compliant_record_passes(self):
        self.assertEqual(rules_for({"name": "svc-x", "owner": "a", "last_used_days": 1,
                                    "secret_age_days": 1, "privileged": False, "vaulted": True}), set())

    def test_unknown_mfa_counts_as_not_registered(self):
        m = metrics.compute([{"upn": "a@example.org", "enabled": True, "last_sign_in_days": 1,
                              "privileged_roles": ["Global Administrator"], "hr_id": "1"}], 90)
        self.assertEqual(m["mfa_coverage_pct"], 0.0)
        self.assertEqual(m["privileged_without_mfa"], 1)

    def test_unknown_sign_in_counts_as_dormant(self):
        m = metrics.compute([{"upn": "a@example.org", "enabled": True, "mfa_registered": True,
                              "hr_id": "1"}], 90)
        self.assertEqual(m["dormant_enabled_accounts"], 1)

    def test_unknown_enabled_state_counts_as_enabled(self):
        m = metrics.compute([{"upn": "a@example.org", "mfa_registered": True, "last_sign_in_days": 1,
                              "hr_id": "1"}], 90)
        self.assertEqual(m["enabled_accounts"], 1)


class UntrustedInputStopsTheRun(unittest.TestCase):
    def test_wrong_type_raises(self):
        with self.assertRaises(InputError):
            nhi_inventory.findings([{"name": "svc-x", "secret_age_days": "90"}], POLICY)

    def test_boolean_is_not_accepted_as_a_number(self):
        with self.assertRaises(InputError):
            nhi_inventory.findings([{"name": "svc-x", "secret_age_days": True}], POLICY)

    def test_missing_name_raises(self):
        with self.assertRaises(InputError):
            nhi_inventory.findings([{"owner": "a"}], POLICY)

    def test_non_list_input_raises(self):
        with self.assertRaises(InputError):
            metrics.compute({"upn": "a@example.org"}, 90)

    def test_roster_missing_column_raises(self):
        d = tempfile.mkdtemp()
        try:
            path = os.path.join(d, "hr.csv")
            with open(path, "w", encoding="utf-8") as fh:
                fh.write("hr_id,name\n1,A\n")
            with self.assertRaises(InputError):
                jml_reconcile.load_roster(path)
        finally:
            shutil.rmtree(d)

    def test_bad_input_writes_no_evidence(self):
        data, ev = tempfile.mkdtemp(), tempfile.mkdtemp()
        try:
            for name in ("users.json", "directory_groups.json", "hr_roster.csv"):
                shutil.copy(os.path.join(FIX, name), data)
            with open(os.path.join(data, "service_accounts.json"), "w", encoding="utf-8") as fh:
                fh.write("{not json")
            code = run.main(["--data", data, "--evidence-dir", ev])
            self.assertEqual(code, 2)
            self.assertEqual(os.listdir(ev), [])
        finally:
            shutil.rmtree(data)
            shutil.rmtree(ev)


if __name__ == "__main__":
    unittest.main()
