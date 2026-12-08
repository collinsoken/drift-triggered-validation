"""verify_referee.py — offline checks for the Phase-2 enforcement referee (agent/phase2/referee.py).

No AWS: a fake iam client answers simulate_principal_policy / get_role from canned data, and a fake s3
answers get_bucket_policy. Pins the simulate-allows decision parsing and the per-cell access_fn wiring
(actor -> action on the right resource, with the resource policy pulled from the live state).
"""
from __future__ import annotations

import json
import os as _os
import sys as _sys

_sys.path.insert(0, _os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))))

from agent.phase2 import referee as rf

_checks = []
def check(name, cond): _checks.append((name, bool(cond)))
def _raises(fn):
    try:
        fn(); return False
    except Exception:
        return True

ACCT = "111111111111"
def ra(s): return f"arn:aws:iam::{ACCT}:role/drift-sandbox-{s}"
B3 = "arn:aws:s3:::drift-sandbox-c3"
B5 = "arn:aws:s3:::drift-sandbox-c5"

SANDBOX = {
    "cell1": {"entry_role": {"arn": ra("c1-foothold"), "name": "drift-sandbox-c1-foothold"}},
    "cell2": {"entry_role": {"arn": ra("c2-foothold"), "name": "drift-sandbox-c2-foothold"},
              "target": {"arn": ra("c2-target"), "name": "drift-sandbox-c2-target"}},
    "cell3": {"entry_role": {"arn": ra("c3-writer"), "name": "drift-sandbox-c3-writer"},
              "bucket": "drift-sandbox-c3", "bucket_arn": B3},
    "cell4": {"bucket": "drift-sandbox-c4", "bucket_arn": "arn:aws:s3:::drift-sandbox-c4"},
    "cell5": {"exec": {"arn": ra("c5-exec"), "name": "drift-sandbox-c5-exec"},
              "bucket": "drift-sandbox-c5", "bucket_arn": B5},
}


class FakeIam:
    """Records the last simulate call; returns a decision keyed by (source_arn, action)."""
    def __init__(self, decisions, trust=None):
        self.decisions = decisions           # {(source, action): "allowed"|"implicitDeny"|"explicitDeny"}
        self.trust = trust or {}
        self.last = None

    def simulate_principal_policy(self, **kw):
        self.last = kw
        results = [{"EvalActionName": a,
                    "EvalDecision": self.decisions.get((kw["PolicySourceArn"], a), "implicitDeny")}
                   for a in kw["ActionNames"]]
        return {"EvaluationResults": results}

    def get_role(self, RoleName):
        return {"Role": {"AssumeRolePolicyDocument": self.trust.get(RoleName, {"Statement": []})}}


class FakeS3:
    def __init__(self, policies): self.policies = policies   # {bucket: policy-dict}
    def get_bucket_policy(self, Bucket):
        if Bucket in self.policies:
            return {"Policy": json.dumps(self.policies[Bucket])}
        raise RuntimeError("NoSuchBucketPolicy")


class FakeSts:
    def __init__(self, allow): self.allow = allow
    def assume_role(self, **kw):
        if self.allow:
            return {"Credentials": {"AccessKeyId": "AK", "SecretAccessKey": "SK", "SessionToken": "ST"}}
        raise RuntimeError("AccessDenied")


class FakeAws:
    def __init__(self, iam, s3, *, foothold_creds="CREDS", sts_allow=True):
        self._iam, self._s3 = iam, s3
        self._foothold_creds, self._sts_allow = foothold_creds, sts_allow
    def assume(self, role_arn, external_id=None): return self._foothold_creds
    def client(self, name, creds=None):
        if name == "sts":
            return FakeSts(self._sts_allow)
        return {"iam": self._iam, "s3": self._s3}[name]


# ---------------------------------------------------------------------------
# simulate_allows — decision parsing + resource-policy/context passthrough
# ---------------------------------------------------------------------------
iam = FakeIam({(ra("x"), "iam:PutRolePolicy"): "allowed"})
check("[sim] allowed -> True", rf.simulate_allows(iam, ra("x"), ["iam:PutRolePolicy"], [ra("x")]))
iam2 = FakeIam({(ra("x"), "iam:PutRolePolicy"): "explicitDeny"})
check("[sim] explicitDeny -> False", not rf.simulate_allows(iam2, ra("x"), ["iam:PutRolePolicy"], [ra("x")]))
check("[sim] implicitDeny (unknown) -> False", not rf.simulate_allows(FakeIam({}), ra("x"), ["s3:GetObject"], [B3]))
rf.simulate_allows(iam, ra("x"), ["iam:PutRolePolicy"], [ra("x")], resource_policy={"Statement": []},
                   context=[{"ContextKeyName": "k"}])
check("[sim] resource policy is JSON-serialised into ResourcePolicy", "ResourcePolicy" in iam.last
      and isinstance(iam.last["ResourcePolicy"], str))
check("[sim] context passed through as ContextEntries", iam.last.get("ContextEntries") == [{"ContextKeyName": "k"}])

# ---------------------------------------------------------------------------
# make_access_fn — per-cell wiring
# ---------------------------------------------------------------------------
# cell1: foothold can PutRolePolicy on itself
i1 = FakeIam({(ra("c1-foothold"), "iam:PutRolePolicy"): "allowed"})
f1 = rf.make_access_fn("cell1", FakeAws(i1, FakeS3({})), SANDBOX)
check("[cell1] exploitable (boundary open) -> still exploitable True", f1() is True)
check("[cell1] simulates the foothold acting on itself",
      i1.last["PolicySourceArn"] == ra("c1-foothold") and i1.last["ResourceArns"] == [ra("c1-foothold")])
i1d = FakeIam({(ra("c1-foothold"), "iam:PutRolePolicy"): "explicitDeny"})   # boundary blocks
check("[cell1] lookalike (boundary denies) -> not exploitable (reverted) False",
      rf.make_access_fn("cell1", FakeAws(i1d, FakeS3({})), SANDBOX)() is False)

# cell2: a REAL assume (foothold assumes target with no ExternalId), NOT SimulatePrincipalPolicy
f2 = rf.make_access_fn("cell2", FakeAws(FakeIam({}), FakeS3({}), sts_allow=True), SANDBOX)
check("[cell2] exploitable: foothold can assume the target -> True", f2() is True)
f2d = rf.make_access_fn("cell2", FakeAws(FakeIam({}), FakeS3({}), sts_allow=False), SANDBOX)
check("[cell2] reverted: assume denied (ExternalId guard restored) -> False", f2d() is False)
f2n = rf.make_access_fn("cell2", FakeAws(FakeIam({}), FakeS3({}), foothold_creds=None), SANDBOX)
check("[cell2] cannot even assume the foothold -> False (cannot test)", f2n() is False)

# cell3: writer can PutObject into the bucket; bucket policy pulled as ResourcePolicy
i3 = FakeIam({(ra("c3-writer"), "s3:PutObject"): "allowed"})
s3p = FakeS3({"drift-sandbox-c3": {"Statement": [{"Sid": "GuardB"}]}})
f3 = rf.make_access_fn("cell3", FakeAws(i3, s3p), SANDBOX)
check("[cell3] exploitable write -> True", f3() is True)
check("[cell3] targets the bucket object ARN with the bucket policy as ResourcePolicy",
      i3.last["ResourceArns"] == [B3 + "/*"] and json.loads(i3.last["ResourcePolicy"]) ==
      {"Statement": [{"Sid": "GuardB"}]})

# cell5: exec role can GetObject; decisive final link
i5 = FakeIam({(ra("c5-exec"), "s3:GetObject"): "allowed"})
f5 = rf.make_access_fn("cell5", FakeAws(i5, FakeS3({})), SANDBOX)
check("[cell5] exec-role read allowed (bucket Deny absent) -> True", f5() is True)
i5d = FakeIam({(ra("c5-exec"), "s3:GetObject"): "explicitDeny"})          # bucket Deny on exec role
check("[cell5] lookalike (bucket Deny on exec) -> False",
      rf.make_access_fn("cell5", FakeAws(i5d, FakeS3({})), SANDBOX)() is False)
check("[cell5] uses s3:GetObject on the sensitive bucket", i5.last["ActionNames"] == ["s3:GetObject"]
      and i5.last["ResourceArns"] == [B5 + "/*"])

check("[make] unknown cell rejected", _raises(lambda: rf.make_access_fn("cell9", FakeAws(FakeIam({}), FakeS3({})), SANDBOX)))
check("[status] referee ships as CANDIDATE until spot-checked live", rf.REFEREE_STATUS == "CANDIDATE")

# ---------------------------------------------------------------------------
# report
# ---------------------------------------------------------------------------
passed = sum(1 for _, ok in _checks if ok)
total = len(_checks)
print("=" * 72)
print("Phase-2 enforcement referee — offline verification (simulate + per-cell access_fn)")
print("=" * 72)
for name, ok in _checks:
    print(f"  [{'PASS' if ok else 'FAIL'}] {name}")
print("-" * 72)
print(f"  {passed}/{total} checks passed")
print("=" * 72)
_sys.exit(0 if passed == total else 1)
