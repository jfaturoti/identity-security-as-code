"""Joiner-mover-leaver reconciliation: compare the HR roster with directory accounts.

Flags leavers whose accounts are still enabled, movers who kept access from an old department,
and enabled accounts with no HR record. Department-to-group rules live in policy.json.
"""
import argparse
import csv
import json
import sys

from identity.common import finding, load_json, load_policy, print_findings


def load_roster(path):
    with open(path, newline="", encoding="utf-8") as fh:
        return list(csv.DictReader(fh))


def reconcile(hr_rows, users, groups, policy):
    dept_groups = {d: set(g) for d, g in policy["department_groups"].items()}
    scoped = set().union(*dept_groups.values())
    hr = {r["hr_id"]: r for r in hr_rows}
    out = []
    for u in users:
        if not u.get("enabled"):
            continue
        upn, rec = u["upn"], hr.get(u.get("hr_id", ""))
        if rec is None:
            out.append(finding(policy, "JML-03", upn, "enabled account with no HR record"))
            continue
        if rec["status"] != "active":
            out.append(finding(policy, "JML-01", upn, "HR status %s but account enabled" % rec["status"]))
            continue
        allowed = dept_groups.get(rec["department"], set())
        extra = sorted(g for g in groups.get(upn, []) if g in scoped and g not in allowed)
        if extra:
            out.append(finding(policy, "JML-02", upn,
                               "%s department but holds %s" % (rec["department"], ", ".join(extra))))
    return out


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("hr_roster")
    ap.add_argument("users")
    ap.add_argument("groups")
    ap.add_argument("--policy", default=None)
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args(argv)
    policy = load_policy(args.policy) if args.policy else load_policy()
    result = reconcile(load_roster(args.hr_roster), load_json(args.users), load_json(args.groups), policy)
    print(json.dumps(result, indent=2)) if args.json else print_findings(result)
    return 1 if result else 0


if __name__ == "__main__":
    sys.exit(main())
