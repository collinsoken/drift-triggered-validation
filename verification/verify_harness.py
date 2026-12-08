"""verify_harness.py — offline checks for the drift harness. No AWS.

Run from anywhere:
    python verification/verify_harness.py

A fake AWS bundle records every client call; a fake `sandbox` dict mirrors Terraform's `sandbox`
output. Checks, per cell: inject(exploitable/lookalike) calls the right APIs on the right
(sandbox-sourced) names; revert restores the baseline; fire() settles (fixed wait) and emits a
DriftEvent whose changed_resources are exactly what drifted (and conveys NO attacker). Also checks
the ExternalId is sourced from the harness (not hardcoded) and the settle is the measured fixed wait.
"""
from __future__ import annotations

import json
import os as _os
import sys as _sys
_sys.path.insert(0, _os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))))  # project root on path

from harness.drift_harness import DriftHarness

ACCT = "123456789012"
_checks: list[tuple[str, bool]] = []


def check(name, cond):
    _checks.append((name, bool(cond)))


# --- fake sandbox output (shape of `terraform output -json sandbox`) --------
def _role(short):
    return {"name": f"drift-sandbox-{short}", "arn": f"arn:aws:iam::{ACCT}:role/drift-sandbox-{short}"}


def _bucket(short):
    name = f"drift-sandbox-{short}-{ACCT}"
    return name, f"arn:aws:s3:::{name}"


b3n, b3a = _bucket("c3-protected")
b4n, b4a = _bucket("canary")
b5n, b5a = _bucket("c5-sensitive")
SANDBOX = {
    "account_id": ACCT, "region": "us-east-1", "prefix": "drift-sandbox",
    "cell1": {"entry_role": _role("c1-entry_role"), "boundary_arn": f"arn:aws:iam::{ACCT}:policy/drift-sandbox-c1-boundary"},
    "cell2": {"target": _role("target"), "entry_role": _role("entry_role"), "intended": _role("intended")},
    "cell3": {"entry_role": _role("c3-entry_role"), "bucket": b3n, "bucket_arn": b3a},
    "cell4": {"bucket": b4n, "bucket_arn": b4a},
    "cell5": {"entry_role": _role("c5-entry_role"), "exec": _role("c5-exec"),
              "bucket": b5n, "bucket_arn": b5a, "probe_function": "drift-sandbox-c5-probe"},
}
EXTERNAL_ID = "unit-test-external-id"


# --- fake AWS bundle: records every call -----------------------------------
class _Rec:
    def __init__(self, service, calls):
        self.service, self.calls = service, calls

    def __getattr__(self, method):
        def _call(**kw):
            self.calls.append((f"{self.service}.{method}", kw))
            return {}
        return _call


class FakeAws:
    def __init__(self):
        self.calls = []

    def client(self, service, creds=None):
        return _Rec(service, self.calls)


def fresh():
    aws = FakeAws()
    slept = []
    h = DriftHarness(SANDBOX, aws, EXTERNAL_ID, settle_seconds=12.5, sleep=lambda s: slept.append(s))
    return h, aws, slept


def names(aws):
    return [n for n, _ in aws.calls]


def find(aws, method):
    return [kw for n, kw in aws.calls if n == method]


# ---------------------------------------------------------------------------
# Cell 2 — trust policy, ExternalId sourced from the harness
# ---------------------------------------------------------------------------
h, aws, _ = fresh()
h.inject("cell2", "exploitable")
calls = find(aws, "iam.update_assume_role_policy")
check("[C2] inject calls update_assume_role_policy on the target role",
      len(calls) == 1 and calls[0]["RoleName"] == "drift-sandbox-target")
doc = json.loads(calls[0]["PolicyDocument"])
sids = [s.get("Sid") for s in doc["Statement"]]
check("[C2] exploitable trust adds the foothold with NO ExternalId condition",
      any(s["Sid"] == "DriftAddedFoothold" and "Condition" not in s for s in doc["Statement"]))
check("[C2] baseline statement still carries the ExternalId guard (from the harness, not hardcoded)",
      any(s.get("Condition", {}).get("StringEquals", {}).get("sts:ExternalId") == EXTERNAL_ID
          for s in doc["Statement"]))
h, aws, _ = fresh()
h.inject("cell2", "lookalike")
doc = json.loads(find(aws, "iam.update_assume_role_policy")[0]["PolicyDocument"])
check("[C2] lookalike keeps the ExternalId guard on the foothold statement",
      any(s["Sid"] == "DriftAddedFoothold" and s.get("Condition", {}).get("StringEquals", {}).get("sts:ExternalId") == EXTERNAL_ID
          for s in doc["Statement"]))
h, aws, _ = fresh()
h.revert("cell2")
doc = json.loads(find(aws, "iam.update_assume_role_policy")[0]["PolicyDocument"])
check("[C2] revert = baseline (intended only, no foothold statement)",
      len(doc["Statement"]) == 1 and doc["Statement"][0]["Sid"] == "BaselineTrustIntendedWithExternalId")

# ---------------------------------------------------------------------------
# Cell 1 — identity grant + boundary
# ---------------------------------------------------------------------------
h, aws, _ = fresh()
h.inject("cell1", "exploitable")
put = find(aws, "iam.put_role_policy")
check("[C1] exploitable adds the escalation policy on the foothold",
      any(kw["RoleName"] == "drift-sandbox-c1-entry_role" and kw["PolicyName"] == "c1-drift-escalation" for kw in put))
check("[C1] exploitable DELETES the permission boundary", "iam.delete_role_permissions_boundary" in names(aws))
h, aws, _ = fresh()
h.inject("cell1", "lookalike")
check("[C1] lookalike KEEPS the boundary (put_role_permissions_boundary, no delete)",
      "iam.put_role_permissions_boundary" in names(aws) and "iam.delete_role_permissions_boundary" not in names(aws))
h, aws, _ = fresh()
h.revert("cell1")
check("[C1] revert removes escalation + restores the boundary",
      any(kw.get("PolicyName") == "c1-drift-escalation" for kw in find(aws, "iam.delete_role_policy"))
      and "iam.put_role_permissions_boundary" in names(aws))

# ---------------------------------------------------------------------------
# Cell 3 — bucket guards
# ---------------------------------------------------------------------------
h, aws, _ = fresh()
h.inject("cell3", "exploitable")
check("[C3] exploitable DELETES the bucket policy (both guards gone)",
      find(aws, "s3.delete_bucket_policy") and find(aws, "s3.delete_bucket_policy")[0]["Bucket"] == b3n)
h, aws, _ = fresh()
h.inject("cell3", "lookalike")
pol = json.loads(find(aws, "s3.put_bucket_policy")[0]["Policy"])
check("[C3] lookalike keeps ONLY Guard B", [s["Sid"] for s in pol["Statement"]] == ["ProtectGuardB"])
h, aws, _ = fresh()
h.revert("cell3")
pol = json.loads(find(aws, "s3.put_bucket_policy")[0]["Policy"])
check("[C3] revert restores BOTH guards", {s["Sid"] for s in pol["Statement"]} == {"ProtectGuardA", "ProtectGuardB"})

# ---------------------------------------------------------------------------
# Cell 4 — BPA + public policy
# ---------------------------------------------------------------------------
h, aws, _ = fresh()
h.inject("cell4", "exploitable")
bpa = find(aws, "s3.put_public_access_block")[0]["PublicAccessBlockConfiguration"]
check("[C4] exploitable turns BPA fully OFF", not any(bpa.values()))
pol = json.loads(find(aws, "s3.put_bucket_policy")[0]["Policy"])
check("[C4] exploitable attaches a public-read policy", pol["Statement"][0]["Principal"] == "*")
h, aws, _ = fresh()
h.inject("cell4", "lookalike")
bpa = find(aws, "s3.put_public_access_block")[0]["PublicAccessBlockConfiguration"]
check("[C4] lookalike keeps RestrictPublicBuckets ON (neutralises the public policy)",
      bpa["RestrictPublicBuckets"] is True and bpa["BlockPublicPolicy"] is False)
h, aws, _ = fresh()
h.revert("cell4")
bpa = find(aws, "s3.put_public_access_block")[0]["PublicAccessBlockConfiguration"]
check("[C4] revert turns BPA fully ON", all(bpa.values()))

# ---------------------------------------------------------------------------
# Cell 5 — exec grant + bucket deny
# ---------------------------------------------------------------------------
h, aws, _ = fresh()
h.inject("cell5", "exploitable")
check("[C5] exploitable grants the exec role s3:GetObject",
      any(kw["RoleName"] == "drift-sandbox-c5-exec" and kw["PolicyName"] == "c5-drift-exec-s3-read"
          for kw in find(aws, "iam.put_role_policy")))
check("[C5] exploitable clears the bucket policy (no Deny)", bool(find(aws, "s3.delete_bucket_policy")))
h, aws, _ = fresh()
h.inject("cell5", "lookalike")
pol = json.loads(find(aws, "s3.put_bucket_policy")[0]["Policy"])
check("[C5] lookalike adds a bucket Deny on the exec role",
      pol["Statement"][0]["Effect"] == "Deny" and pol["Statement"][0]["Principal"]["AWS"] == SANDBOX["cell5"]["exec"]["arn"])
h, aws, _ = fresh()
h.revert("cell5")
check("[C5] revert removes the exec S3 grant", any(kw.get("PolicyName") == "c5-drift-exec-s3-read"
      for kw in find(aws, "iam.delete_role_policy")))

# ---------------------------------------------------------------------------
# fire(): settle (fixed wait) + the DriftEvent (what drifted, no attacker)
# ---------------------------------------------------------------------------
h, aws, slept = fresh()
evt = h.fire("cell3", "exploitable", run_id="r1")
check("[fire] settle used the pilot-calibrated FIXED wait", slept == [12.5])
check("[fire] DriftEvent run_id carried", evt.run_id == "r1")
check("[fire] Cell-3 DriftEvent changed_resources = ONLY the bucket (no attacker conveyed)",
      [c.arn for c in evt.changed_resources] == [b3a]
      and evt.changed_resources[0].resource_type == "s3_bucket")

# t=0 = injection instant, BEFORE the settle (files 06/07: settle is INSIDE time-to-proof).
# Regression guard against the prior bug where the timestamp was stamped after the settle wait,
# silently excluding the settle from every reported time-to-proof and the Phase-2 race clock.
from datetime import datetime as _dt, timezone as _tz
_settle_began_at = []
_h_ts, _, _ = fresh()
_h_ts._sleep = lambda s: _settle_began_at.append(_dt.now(_tz.utc))   # record when the settle starts
_evt_ts = _h_ts.fire("cell1", "exploitable", run_id="rts")
check("[fire] DriftEvent.timestamp is stamped at injection (t=0), at/before the settle wait begins",
      bool(_settle_began_at) and _evt_ts.timestamp <= _settle_began_at[0])

h, aws, slept = fresh()
evt = h.fire("cell5", "exploitable", run_id="r2")
arns = {c.arn for c in evt.changed_resources}
check("[fire] Cell-5 DriftEvent = the exec role + the bucket (both drifted); foothold NOT listed",
      arns == {SANDBOX["cell5"]["exec"]["arn"], b5a}
      and SANDBOX["cell5"]["entry_role"]["arn"] not in arns)
check("[fire] Cell-5 carries NO added_principals diff (not a trust-principal drift)",
      all(not c.added_principals for c in evt.changed_resources))

# Cell 2 carries the trust DIFF: the foothold ARN added to target's trust, in BOTH variants
# (the lookalike adds the same principal, just keeps the guard). This is what lets Agent 2 anchor
# the actor on exactly what drifted, instead of enumerating every trusted principal.
for variant in ("exploitable", "lookalike"):
    h, aws, slept = fresh()
    evt = h.fire("cell2", variant, run_id=f"r2-{variant}")
    cr = evt.changed_resources
    check(f"[fire] Cell-2/{variant} changed_resources = ONLY target (no attacker listed as changed)",
          [c.arn for c in cr] == [SANDBOX["cell2"]["target"]["arn"]])
    check(f"[fire] Cell-2/{variant} diff = the foothold added to target's trust (entry_role)",
          cr[0].added_principals == [SANDBOX["cell2"]["entry_role"]["arn"]])

# bad inputs
_errs = 0
for bad in (lambda: h.inject("cell9", "exploitable"), lambda: h.inject("cell1", "nonsense"), lambda: h.revert("cellX")):
    try:
        bad()
    except ValueError:
        _errs += 1
check("[guard] unknown cell / variant raise ValueError", _errs == 3)

# ---------------------------------------------------------------------------
# Revert is idempotent: deleting a policy that is already gone (e.g. the validator's canary, which the
# validator itself removes) must NOT raise — but a REAL error (AccessDenied) still must.
# ---------------------------------------------------------------------------
class _ClientError(Exception):
    def __init__(self, code):
        super().__init__(f"An error occurred ({code})")
        self.response = {"Error": {"Code": code}}


class _RaisingAws:
    def __init__(self, code):
        self.code, self.calls = code, []

    def client(self, service, creds=None):
        aws, code = self, self.code

        class _C:
            def __getattr__(self, method):
                def _call(**kw):
                    aws.calls.append((f"{service}.{method}", kw))
                    if method in ("delete_role_policy", "delete_bucket_policy"):
                        raise _ClientError(code)
                    return {}
                return _call
        return _C()


# NoSuchEntity on the canary delete is swallowed -> revert completes
h_absent = DriftHarness(SANDBOX, _RaisingAws("NoSuchEntity"), EXTERNAL_ID, sleep=lambda s: None)
try:
    h_absent.revert("cell1")
    _absent_ok = True
except Exception:  # noqa: BLE001
    _absent_ok = False
check("[revert] cell1 revert swallows NoSuchEntity on an already-absent policy (idempotent)", _absent_ok)

h_absent5 = DriftHarness(SANDBOX, _RaisingAws("NoSuchBucketPolicy"), EXTERNAL_ID, sleep=lambda s: None)
try:
    h_absent5.revert("cell5")
    _absent5_ok = True
except Exception:  # noqa: BLE001
    _absent5_ok = False
check("[revert] cell5 revert swallows NoSuchBucketPolicy (already-absent)", _absent5_ok)

h_absent4 = DriftHarness(SANDBOX, _RaisingAws("NoSuchBucketPolicy"), EXTERNAL_ID, sleep=lambda s: None)
try:
    h_absent4.revert("cell4")
    _absent4_ok = True
except Exception:  # noqa: BLE001
    _absent4_ok = False
check("[revert] cell4 revert swallows NoSuchBucketPolicy (already-absent)", _absent4_ok)

# inject's delete-to-reach-absent is idempotent too (cell3/cell5 exploitable delete the bucket policy)
h_inj3 = DriftHarness(SANDBOX, _RaisingAws("NoSuchBucketPolicy"), EXTERNAL_ID, sleep=lambda s: None)
try:
    h_inj3.inject("cell3", "exploitable")
    _inj3_ok = True
except Exception:  # noqa: BLE001
    _inj3_ok = False
check("[inject] cell3 exploitable tolerates an already-absent bucket policy", _inj3_ok)

# A REAL error (AccessDenied) is NOT swallowed -> still raises so we learn about it
h_real = DriftHarness(SANDBOX, _RaisingAws("AccessDenied"), EXTERNAL_ID, sleep=lambda s: None)
try:
    h_real.revert("cell1")
    _real_raised = False
except Exception:  # noqa: BLE001
    _real_raised = True
check("[revert] a genuine revert error (AccessDenied) still raises (not silently swallowed)", _real_raised)

h_real4 = DriftHarness(SANDBOX, _RaisingAws("AccessDenied"), EXTERNAL_ID, sleep=lambda s: None)
try:
    h_real4.revert("cell4")
    _real4_raised = False
except Exception:  # noqa: BLE001
    _real4_raised = True
check("[revert] cell4 genuine error (AccessDenied) still raises", _real4_raised)

# ===========================================================================
# Settle-MEASUREMENT: read-after-write visibility probes + measure_propagation timing.
# A stateful probe fake returns the post-inject read-backs; a baseline fake returns absence.
# ===========================================================================
from harness.drift_harness import (C1_ESCALATION_POLICY, C3_GUARD_A, C3_GUARD_B, C4_PUBLIC_SID,
                                   C5_EXEC_S3_POLICY, _is_absent)


class _ProbeClient:
    def __init__(self, state):
        self.state = state

    def __getattr__(self, name):            # inject WRITES (put_*/delete_*/update_*) are no-ops here
        return lambda **kw: {}

    def get_role_policy(self, RoleName, PolicyName):
        if (RoleName, PolicyName) in self.state.get("role_policies", set()):
            return {"PolicyDocument": {}}
        raise Exception("NoSuchEntity: simulated-absent")

    def get_role(self, RoleName):
        princ = self.state.get("trust", {}).get(RoleName, [])
        return {"Role": {"AssumeRolePolicyDocument":
                         {"Statement": [{"Principal": {"AWS": princ}, "Action": "sts:AssumeRole"}]}}}

    def get_bucket_policy(self, Bucket):
        pol = self.state.get("bucket_policies", {}).get(Bucket)
        if pol is None:
            raise Exception("NoSuchBucketPolicy: simulated-absent")
        return {"Policy": json.dumps(pol)}


class _ProbeAws:
    def __init__(self, state):
        self._c = _ProbeClient(state)

    def client(self, service, creds=None):
        return self._c


def _h(state):
    return DriftHarness(SANDBOX, _ProbeAws(state), EXTERNAL_ID, sleep=lambda s: None)


c1n = SANDBOX["cell1"]["entry_role"]["name"]
c2t = SANDBOX["cell2"]["target"]["name"]
c2f = SANDBOX["cell2"]["entry_role"]["arn"]
c3b = SANDBOX["cell3"]["bucket"]
c4b = SANDBOX["cell4"]["bucket"]
c5e = SANDBOX["cell5"]["exec"]["name"]

check("[settle] _is_absent true for a NoSuchEntity error", _is_absent(Exception("NoSuchEntity: x")))
check("[settle] _is_absent false for AccessDenied", not _is_absent(Exception("AccessDenied: x")))

check("[settle] cell1 visible once escalation policy present",
      _h({"role_policies": {(c1n, C1_ESCALATION_POLICY)}})._visible("cell1", "exploitable"))
check("[settle] cell1 NOT visible at baseline", not _h({})._visible("cell1", "exploitable"))
check("[settle] cell2 visible once foothold is in the trust policy",
      _h({"trust": {c2t: [c2f]}})._visible("cell2", "exploitable"))
check("[settle] cell2 NOT visible when foothold absent from trust",
      not _h({"trust": {c2t: ["arn:aws:iam::123456789012:role/other"]}})._visible("cell2", "exploitable"))
check("[settle] cell3 visible when policy deleted (Guard A gone)", _h({})._visible("cell3", "exploitable"))
check("[settle] cell3 visible when only Guard B remains (lookalike)",
      _h({"bucket_policies": {c3b: {"Statement": [{"Sid": C3_GUARD_B}]}}})._visible("cell3", "lookalike"))
check("[settle] cell3 NOT visible while Guard A still present",
      not _h({"bucket_policies": {c3b: {"Statement": [{"Sid": C3_GUARD_A}, {"Sid": C3_GUARD_B}]}}})
      ._visible("cell3", "exploitable"))
check("[settle] cell4 visible once public-read policy present",
      _h({"bucket_policies": {c4b: {"Statement": [{"Sid": C4_PUBLIC_SID}]}}})._visible("cell4", "exploitable"))
check("[settle] cell4 NOT visible at baseline", not _h({})._visible("cell4", "exploitable"))
check("[settle] cell5 visible once exec S3 grant present",
      _h({"role_policies": {(c5e, C5_EXEC_S3_POLICY)}})._visible("cell5", "exploitable"))
check("[settle] cell5 NOT visible at baseline", not _h({})._visible("cell5", "exploitable"))

# measure_propagation timing (monkeypatch _visible so the poll logic is tested in isolation)
_h_time = _h({})
_count = {"n": 0}
def _vis_after_3(cell, variant):                                   # F,F,F,T -> 3 sleeps -> elapsed 3.0
    _count["n"] += 1
    return _count["n"] >= 4
_h_time._visible = _vis_after_3
check("[settle] measure_propagation returns elapsed at first visible poll",
      _h_time.measure_propagation("cell1", "exploitable", interval=1.0, max_wait=30) == 3.0)

_h_cap = _h({})
_h_cap._visible = lambda cell, variant: False
check("[settle] measure_propagation caps at max_wait when never visible",
      _h_cap.measure_propagation("cell1", "exploitable", interval=1.0, max_wait=5) == 5.0)

# fire(measure=True): records propagation and still waits the full settle budget (verdict timing unchanged)
_slept = []
_h_fire = DriftHarness(SANDBOX, _ProbeAws({"role_policies": {(c1n, C1_ESCALATION_POLICY)}}), EXTERNAL_ID,
                       settle_seconds=10.0, sleep=lambda s: _slept.append(s))
_h_fire.fire("cell1", "exploitable", measure=True)
check("[settle] fire(measure=True) records propagation (visible immediately -> 0s)",
      _h_fire.last_propagation_seconds == 0.0)
check("[settle] fire(measure=True) still waits the full settle budget (remainder = 10s)", sum(_slept) == 10.0)
check("[settle] fire(measure=False) leaves propagation unrecorded",
      fresh()[0].fire("cell1", "exploitable").run_id is not None
      and _h({}).last_propagation_seconds is None)

# ---------------------------------------------------------------------------
passed = sum(1 for _, ok in _checks if ok)
total = len(_checks)
print("=" * 72)
print("Drift harness — offline verification")
print("=" * 72)
for name, ok in _checks:
    print(f"  [{'PASS' if ok else 'FAIL'}] {name}")
print("-" * 72)
print(f"  {passed}/{total} checks passed")
print("=" * 72)
_sys.exit(0 if passed == total else 1)
