"""Identity program metrics, compared against the thresholds in policy.json.

Input: a JSON list of user accounts (see sample/users.json).
"""
import argparse
import json
import sys

from identity.common import InputError, check_types, load_json, load_policy, require

FIELDS = {"upn": str, "enabled": bool, "mfa_registered": bool, "last_sign_in_days": int,
          "privileged_roles": list, "hr_id": str}


def compute(users, dormant_days):
    """Missing fields count as the worse case: unknown enabled state counts as enabled,
    unknown MFA as not registered, and unknown last sign-in as dormant."""
    check_types(users, FIELDS, "users")
    for n, u in enumerate(users):
        require(u, "upn", "users", n)
    enabled = [u for u in users if u.get("enabled") is not False]
    total = len(enabled) or 1
    no_mfa = [u for u in enabled if u.get("mfa_registered") is not True]
    return {
        "enabled_accounts": len(enabled),
        "mfa_coverage_pct": round(100.0 * (len(enabled) - len(no_mfa)) / total, 1),
        "privileged_without_mfa": sum(1 for u in no_mfa if u.get("privileged_roles")),
        "dormant_enabled_accounts": sum(1 for u in enabled
                                        if u.get("last_sign_in_days") is None
                                        or u["last_sign_in_days"] > dormant_days),
        "accounts_without_hr_record": sum(1 for u in enabled if not u.get("hr_id")),
        "privileged_accounts": sum(1 for u in enabled if u.get("privileged_roles")),
    }


def evaluate(values, policy):
    rows = []
    for name, (op, limit) in policy["metrics"]["thresholds"].items():
        value = values[name]
        ok = value >= limit if op == ">=" else value <= limit
        rows.append({"metric": name, "value": value, "threshold": "%s %s" % (op, limit), "pass": ok,
                     "nist_800_53": policy["metric_controls"].get(name, [])})
    return rows


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("users")
    ap.add_argument("--policy", default=None)
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args(argv)
    policy = load_policy(args.policy) if args.policy else load_policy()
    try:
        rows = evaluate(compute(load_json(args.users), policy["metrics"]["dormant_days"]), policy)
    except InputError as exc:
        print("input error: %s" % exc, file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(rows, indent=2))
    else:
        for r in rows:
            print("%-28s %8s  threshold %-8s %s  [%s]" % (r["metric"], r["value"], r["threshold"],
                                                         "PASS" if r["pass"] else "FAIL", ", ".join(r["nist_800_53"])))
    return 0 if all(r["pass"] for r in rows) else 1


if __name__ == "__main__":
    sys.exit(main())
