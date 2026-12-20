"""LAB: just-in-time privileged access with automatic expiry and a hash-chained audit log.

Grants are time-limited and must name an approver who is not the requester. expire() revokes
anything past its end time. Every grant and revoke is appended to an audit log in which each
record carries the hash of the one before it, so an edited record is detectable.
save() and load() keep state in a local JSON file between runs; a real deployment would call the
identity provider's API instead.
"""
import hashlib
import json
import os
import time

GENESIS = "0" * 64


class JitError(Exception):
    pass


class JitAccess:
    def __init__(self, max_minutes=240, clock=time.time):
        self.max_minutes = max_minutes
        self.clock = clock
        self.active = {}
        self.audit = []

    def _log(self, event):
        prev = self.audit[-1]["hash"] if self.audit else GENESIS
        body = dict(event, ts=round(self.clock(), 3), prev=prev)
        body["hash"] = hashlib.sha256(json.dumps(body, sort_keys=True).encode()).hexdigest()
        self.audit.append(body)

    def grant(self, user, role, minutes, reason, approver):
        if not reason:
            raise JitError("a reason is required")
        if approver == user:
            raise JitError("requester cannot approve their own access")
        if minutes <= 0 or minutes > self.max_minutes:
            raise JitError("duration must be between 1 and %d minutes" % self.max_minutes)
        key = (user, role)
        self.active[key] = self.clock() + minutes * 60
        self._log({"event": "grant", "user": user, "role": role, "minutes": minutes,
                   "reason": reason, "approver": approver})

    def expire(self):
        now = self.clock()
        for key in [k for k, end in self.active.items() if end <= now]:
            del self.active[key]
            self._log({"event": "revoke", "user": key[0], "role": key[1], "why": "expired"})

    def has_access(self, user, role):
        self.expire()
        return (user, role) in self.active


    def save(self, path):
        state = {"active": [{"user": u, "role": r, "expires": end} for (u, r), end in self.active.items()],
                 "audit": self.audit}
        tmp = path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(state, fh, indent=2)
        os.replace(tmp, path)

    @classmethod
    def load(cls, path, **kwargs):
        j = cls(**kwargs)
        if os.path.exists(path):
            with open(path, encoding="utf-8") as fh:
                state = json.load(fh)
            ok, why = verify(state["audit"])
            if not ok:
                raise JitError("audit log failed verification: %s" % why)
            j.audit = state["audit"]
            j.active = {(a["user"], a["role"]): a["expires"] for a in state["active"]}
        return j


def verify(audit):
    prev = GENESIS
    for i, rec in enumerate(audit):
        body = {k: v for k, v in rec.items() if k != "hash"}
        if rec["prev"] != prev:
            return False, "record %d: chain broken" % i
        if hashlib.sha256(json.dumps(body, sort_keys=True).encode()).hexdigest() != rec["hash"]:
            return False, "record %d: altered" % i
        prev = rec["hash"]
    return True, "ok"
