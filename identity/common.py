"""Shared policy loading, input validation and finding format.

Validation fails closed: a field that is present but has the wrong type stops the run
(InputError, exit code 2) instead of being guessed at. Fields that are simply missing are
handled by each check as a finding or as the worse case, never as a pass.
"""
import json
import os

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEFAULT_POLICY = os.path.join(ROOT, "policy.json")


class InputError(Exception):
    """Input that cannot be trusted. The run stops with exit code 2."""


def load_policy(path=DEFAULT_POLICY):
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def load_json(path):
    try:
        with open(path, encoding="utf-8") as fh:
            return json.load(fh)
    except json.JSONDecodeError as exc:
        raise InputError("%s is not valid JSON: %s" % (path, exc)) from exc


def check_types(records, fields, kind):
    """records must be a list of objects; any field present must have the expected type.

    fields maps a field name to a type or tuple of types. bool is rejected where a number is
    expected, because JSON true/false would otherwise pass as 1/0.
    """
    if not isinstance(records, list):
        raise InputError("%s: expected a list of records" % kind)
    for n, rec in enumerate(records):
        if not isinstance(rec, dict):
            raise InputError("%s record %d: expected an object" % (kind, n))
        for name, types in fields.items():
            if name not in rec or rec[name] is None:
                continue
            value = rec[name]
            numeric = types in (int, (int, float))
            if (numeric and isinstance(value, bool)) or not isinstance(value, types):
                raise InputError("%s record %d: field %r has the wrong type (%r)" % (kind, n, name, value))


def require(rec, field, kind, n):
    if not rec.get(field):
        raise InputError("%s record %d: required field %r is missing" % (kind, n, field))
    return rec[field]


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
