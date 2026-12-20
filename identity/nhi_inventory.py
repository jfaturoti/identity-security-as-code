"""Non-human identity inventory: flag service accounts, API keys and bots that break policy.

Input: a JSON list of non-human identities (see sample/service_accounts.json).
"""
import argparse
import json
import sys

from identity.common import finding, load_json, load_policy, print_findings


def findings(identities, policy):
    cfg = policy["nhi"]
    out = []
    for i in identities:
        name = i["name"]
        if not i.get("owner"):
            out.append(finding(policy, "NHI-01", name, "no accountable owner"))
        if i.get("last_used_days", 0) > cfg["stale_days"]:
            out.append(finding(policy, "NHI-02", name, "unused for %d days" % i["last_used_days"]))
        if i.get("secret_age_days", 0) > cfg["rotation_days"]:
            out.append(finding(policy, "NHI-03", name, "secret is %d days old" % i["secret_age_days"]))
        if i.get("privileged") and not i.get("vaulted"):
            out.append(finding(policy, "NHI-04", name, "privileged credential not vaulted"))
    return out


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("inventory")
    ap.add_argument("--policy", default=None)
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args(argv)
    policy = load_policy(args.policy) if args.policy else load_policy()
    result = findings(load_json(args.inventory), policy)
    print(json.dumps(result, indent=2)) if args.json else print_findings(result)
    return 1 if result else 0


if __name__ == "__main__":
    sys.exit(main())
