"""Shared policy loading and finding format."""
import json
import os

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEFAULT_POLICY = os.path.join(ROOT, "policy.json")


def load_policy(path=DEFAULT_POLICY):
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def load_json(path):
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def finding(policy, rule_id, subject, detail):
    """One finding in the shared format: rule, severity, NIST 800-53 controls, subject, detail."""
    rule = policy["rules"][rule_id]
    return {"rule": rule_id, "severity": rule["severity"], "title": rule["title"],
            "nist_800_53": rule["nist_800_53"], "subject": subject, "detail": detail}


def print_findings(found):
    for f in found:
        print("%s  %-6s %-30s %s  [%s]" % (f["rule"], f["severity"], f["subject"], f["detail"],
                                          ", ".join(f["nist_800_53"])))
    print("%d finding(s)" % len(found))
