import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "labs", "jit-access"))
import jit_access as jit  # noqa: E402


class Clock:
    def __init__(self):
        self.now = 1000.0

    def __call__(self):
        return self.now


class JitTests(unittest.TestCase):
    def setUp(self):
        self.clock = Clock()
        self.j = jit.JitAccess(clock=self.clock)

    def test_access_expires(self):
        self.j.grant("d.nguyen", "db-admin", 30, "patch window CHG-1234", "it-manager")
        self.assertTrue(self.j.has_access("d.nguyen", "db-admin"))
        self.clock.now += 31 * 60
        self.assertFalse(self.j.has_access("d.nguyen", "db-admin"))
        self.assertEqual([r["event"] for r in self.j.audit], ["grant", "revoke"])

    def test_self_approval_refused(self):
        with self.assertRaises(jit.JitError):
            self.j.grant("d.nguyen", "db-admin", 30, "reason", "d.nguyen")

    def test_duration_capped(self):
        with self.assertRaises(jit.JitError):
            self.j.grant("d.nguyen", "db-admin", 600, "reason", "it-manager")

    def test_audit_tamper_detected(self):
        self.j.grant("d.nguyen", "db-admin", 30, "reason", "it-manager")
        self.assertEqual(jit.verify(self.j.audit), (True, "ok"))
        self.j.audit[0]["minutes"] = 240
        self.assertFalse(jit.verify(self.j.audit)[0])

    def test_state_survives_save_and_load(self):
        self.j.grant("d.nguyen", "db-admin", 30, "patch window", "it-manager")
        path = os.path.join(tempfile.mkdtemp(), "jit_state.json")
        self.j.save(path)
        again = jit.JitAccess.load(path, clock=self.clock)
        self.assertTrue(again.has_access("d.nguyen", "db-admin"))
        self.assertEqual(len(again.audit), 1)

    def test_tampered_state_refused_on_load(self):
        self.j.grant("d.nguyen", "db-admin", 30, "patch window", "it-manager")
        path = os.path.join(tempfile.mkdtemp(), "jit_state.json")
        self.j.save(path)
        with open(path, encoding="utf-8") as fh:
            text = fh.read().replace('"minutes": 30', '"minutes": 240')
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(text)
        with self.assertRaises(jit.JitError):
            jit.JitAccess.load(path, clock=self.clock)


if __name__ == "__main__":
    unittest.main()
