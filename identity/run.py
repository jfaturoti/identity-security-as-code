"""Run every check, save timestamped evidence sealed with SHA-256, and append to the metrics history.

Each run gets its own folder under --evidence-dir, so no run overwrites another. SHA256SUMS
detects edits made after the run; keep a copy somewhere the runner cannot write to, or the seal
only detects accidents. metrics_history.csv gains one row per run so trends can be charted.
Exits 1 when there are findings or failed thresholds, so the run can gate a pipeline.
Exits 2 and writes no evidence when the input cannot be trusted.
"""
import argparse
import csv
import datetime
import hashlib
import json
import os
import sys

from identity import jml_reconcile, metrics, nhi_inventory
from identity.common import InputError, load_json, load_policy

HISTORY_FIELDS = ["run", "enabled_accounts", "mfa_coverage_pct", "privileged_without_mfa",
                  "dormant_enabled_accounts", "accounts_without_hr_record", "privileged_accounts",
                  "findings_high", "findings_medium"]


def run(data_dir, evidence_dir, policy, stamp=None):
    stamp = stamp or datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H%M%SZ")
    users = load_json(os.path.join(data_dir, "users.json"))
    found = (nhi_inventory.findings(load_json(os.path.join(data_dir, "service_accounts.json")), policy)
             + jml_reconcile.reconcile(jml_reconcile.load_roster(os.path.join(data_dir, "hr_roster.csv")), users,
                                       load_json(os.path.join(data_dir, "directory_groups.json")), policy))
    values = metrics.compute(users, policy["metrics"]["dormant_days"])
    rows = metrics.evaluate(values, policy)

    out = os.path.join(evidence_dir, stamp)
    os.makedirs(out)
    files = {
        "findings.json": json.dumps(found, indent=2),
        "metrics.json": json.dumps(rows, indent=2),
        "run.txt": "run: %s\ndata: %s\nfindings: %d\nfailed thresholds: %d\n" % (
            stamp, os.path.abspath(data_dir), len(found), sum(1 for r in rows if not r["pass"])),
    }
    sums = []
    for name, text in files.items():
        with open(os.path.join(out, name), "w", encoding="utf-8") as fh:
            fh.write(text)
        sums.append("%s  ./%s" % (hashlib.sha256(text.encode("utf-8")).hexdigest(), name))
    with open(os.path.join(out, "SHA256SUMS"), "w", encoding="utf-8") as fh:
        fh.write("\n".join(sums) + "\n")

    history = os.path.join(evidence_dir, "metrics_history.csv")
    new = not os.path.exists(history)
    with open(history, "a", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=HISTORY_FIELDS)
        if new:
            w.writeheader()
        row = {k: values[k] for k in HISTORY_FIELDS if k in values}
        row.update(run=stamp,
                   findings_high=sum(1 for f in found if f["severity"] == "high"),
                   findings_medium=sum(1 for f in found if f["severity"] == "medium"))
        w.writerow(row)
    return out, found, rows


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--data", default="sample")
    ap.add_argument("--evidence-dir", default="evidence")
    ap.add_argument("--policy", default=None)
    args = ap.parse_args(argv)
    policy = load_policy(args.policy) if args.policy else load_policy()
    try:
        out, found, rows = run(args.data, args.evidence_dir, policy)
    except InputError as exc:
        print("input error, no evidence written: %s" % exc, file=sys.stderr)
        return 2
    failed = [r for r in rows if not r["pass"]]
    print("evidence: %s" % out)
    print("findings: %d (high %d, medium %d)  failed thresholds: %d" % (
        len(found), sum(1 for f in found if f["severity"] == "high"),
        sum(1 for f in found if f["severity"] == "medium"), len(failed)))
    return 1 if found or failed else 0


if __name__ == "__main__":
    sys.exit(main())
