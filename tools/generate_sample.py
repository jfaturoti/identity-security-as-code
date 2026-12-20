"""Generate a larger, made-up sample dataset with a known number of planted problems.

Deterministic (fixed seed), so the same command always produces the same files.
Usage: python tools/generate_sample.py --users 500 --out sample
"""
import argparse
import csv
import json
import os
import random

DEPTS = {"Finance": "finance-users", "Engineering": "engineering-users",
         "Operations": "operations-users", "IT": "it-users"}


def generate(n_users, seed=7):
    rnd = random.Random(seed)
    roster, users, groups = [], [], {}
    for i in range(n_users):
        hr_id = str(10000 + i)
        dept = rnd.choice(sorted(DEPTS))
        upn = "user%04d@example.org" % i
        status = "terminated" if rnd.random() < 0.02 else "active"
        roster.append({"hr_id": hr_id, "name": "User %04d" % i, "status": status, "department": dept})
        privileged = ["User Administrator"] if dept == "IT" and rnd.random() < 0.1 else []
        users.append({"upn": upn, "enabled": True, "mfa_registered": rnd.random() > 0.03,
                      "last_sign_in_days": rnd.choice([rnd.randint(0, 30)] * 19 + [rnd.randint(91, 400)]),
                      "privileged_roles": privileged, "hr_id": hr_id})
        g = [DEPTS[dept]] + (["it-admins"] if privileged else [])
        if rnd.random() < 0.02:
            g.append(DEPTS[rnd.choice([d for d in sorted(DEPTS) if d != dept])])
        groups[upn] = g
    for j in range(5):
        upn = "contractor%02d@example.org" % j
        users.append({"upn": upn, "enabled": True, "mfa_registered": True, "last_sign_in_days": 5,
                      "privileged_roles": [], "hr_id": ""})
        groups[upn] = ["engineering-users"]
    nhis = []
    for k in range(60):
        nhis.append({"name": "svc-%03d" % k,
                     "type": rnd.choice(["service_account", "api_key", "bot"]),
                     "owner": "" if rnd.random() < 0.05 else rnd.choice(["data-eng", "it-ops", "integrations"]),
                     "last_used_days": rnd.choice([rnd.randint(0, 20)] * 9 + [rnd.randint(120, 500)]),
                     "secret_age_days": rnd.choice([rnd.randint(1, 80)] * 4 + [rnd.randint(100, 900)]),
                     "privileged": rnd.random() < 0.15, "vaulted": rnd.random() > 0.1})
    return roster, users, groups, nhis


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--users", type=int, default=500)
    ap.add_argument("--out", default="sample")
    args = ap.parse_args(argv)
    roster, users, groups, nhis = generate(args.users)
    os.makedirs(args.out, exist_ok=True)
    with open(os.path.join(args.out, "hr_roster.csv"), "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=["hr_id", "name", "status", "department"])
        w.writeheader()
        w.writerows(roster)
    for name, data in (("users.json", users), ("directory_groups.json", groups), ("service_accounts.json", nhis)):
        with open(os.path.join(args.out, name), "w", encoding="utf-8") as fh:
            json.dump(data, fh, indent=1)
    print("wrote %d users, %d non-human identities to %s" % (len(users), len(nhis), args.out))


if __name__ == "__main__":
    main()
