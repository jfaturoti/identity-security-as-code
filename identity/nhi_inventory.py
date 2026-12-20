"""Non-human identity inventory: flag service accounts, API keys and bots that break policy.

Input: a JSON list of non-human identities (see sample/service_accounts.json).
"""
import argparse
import json
import sys

from identity.common import InputError, check_types, finding, load_json, load_policy, print_findings, require

FIELDS = {"name": str, "owner": str, "last_used_days": int, "secret_age_days": int,
          "privileged": bool, "vaulted": bool}


def findings(identities, policy):
    """Missing fields never pass: unknown secret age, last use or privilege status is a finding."""
    check_types(identities, FIELDS, "service_accounts")
    cfg = policy["nhi"]
    out = []
    for n, i in enumerate(identities):
        name = require(i, "name", "service_accounts", n)
        if not i.get("owner"):
            out.append(finding(policy, "NHI-01", name, "no accountable owner"))
        if i.get("last_used_days") is None:
            out.append(finding(policy, "NHI-06", name, "last use not recorded"))
        elif i["last_used_days"] > cfg["stale_days"]:
            out.append(finding(policy, "NHI-02", name, "unused for %d days" % i["last_used_days"]))
        if i.get("secret_age_days") is None:
            out.append(finding(policy, "NHI-05", name, "secret age not recorded"))
        elif i["secret_age_days"] > cfg["rotation_days"]:
            out.append(finding(policy, "NHI-03", name, "secret is %d days old" % i["secret_age_days"]))
        if i.get("privileged") is None or i.get("vaulted") is None:
            out.append(finding(policy, "NHI-07", name, "privileged or vaulted flag not recorded"))
        elif i["privileged"] and not i["vaulted"]:
            out.append(finding(policy, "NHI-04", name, "privileged credential not vaulted"))
    return out


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("inventory")
    ap.add_argument("--policy", default=None)
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args(argv)
    policy = load_policy(args.policy) if args.policy else load_policy()
    try:
        result = findings(load_json(args.inventory), policy)
    except InputError as exc:
        print("input error: %s" % exc, file=sys.stderr)
        return 2
    print(json.dumps(result, indent=2)) if args.json else print_findings(result)
    return 1 if result else 0


if __name__ == "__main__":
    sys.exit(main())
