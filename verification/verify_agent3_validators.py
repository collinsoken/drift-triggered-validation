"""verify_agent3_validators.py — offline checks for Agent 3's five parameterised validators.

Run from anywhere:
    python verification/verify_agent3_validators.py

No AWS. A FakeAws bundle simulates assume/client/anonymous_client, records every call, and lets each
test toggle whether an action is allowed. Validators are driven through the REAL dispatcher
(run_validation) on CandidatePaths built by Agent 2's REAL classifier, so this exercises the whole
resolve -> act -> result path. For each cell we check: the right actor is assumed, the action hits the
right target, the verdict flips correctly between allow and deny, and the probe is cleaned up (reverted).
"""
from __future__ import annotations

import json
import os as _os
import sys as _sys
_sys.path.insert(0, _os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))))  # project root on path

from datetime import datetime, timezone

from agent.state import (
    ChangedResource, DriftEvent, GraphEdge, GraphNode, PermissionGraph, PipelineState,
)
from agent.agent2.attack_paths import deterministic_paths
from agent.agent3 import dispatch
import agent.agent3.validators  # noqa: F401 — importing registers the five validators

ACCT = "123456789012"
_checks: list[tuple[str, bool]] = []


def check(name, cond):
    _checks.append((name, bool(cond)))


# ---------------------------------------------------------------------------
# Fake AWS bundle
# ---------------------------------------------------------------------------
class FakeDenied(Exception):
    pass


class _Reader:
    def __init__(self, data=b""):
        self._d = data

    def read(self, n=-1):
        return self._d if (n is None or n < 0) else self._d[:n]


class _FakeClient:
    def __init__(self, service, fake, creds):
        self.service, self.fake, self.creds = service, fake, creds

    # sts
    def assume_role(self, **kw):
        self.fake.calls.append(("sts.assume_role", kw))
        if self.fake.target_assumable:
            return {"Credentials": {"AccessKeyId": "A", "SecretAccessKey": "S", "SessionToken": "T"}}
        raise FakeDenied("AccessDenied")

    # iam
    def put_role_policy(self, **kw):
        self.fake.calls.append(("iam.put_role_policy", kw))
        if not self.fake.put_role_policy_ok:
            raise FakeDenied("AccessDenied")

    def delete_role_policy(self, **kw):
        self.fake.calls.append(("iam.delete_role_policy", kw))

    # s3
    def put_object(self, **kw):
        self.fake.calls.append((("s3.put_object.admin" if self.creds is None else "s3.put_object.actor"), kw))
        if self.creds is not None and not self.fake.put_object_ok:
            raise FakeDenied("AccessDenied")  # actor (foothold) write is the gated one

    def delete_object(self, **kw):
        self.fake.calls.append(("s3.delete_object", kw))

    def get_object(self, **kw):
        self.fake.calls.append((("s3.get_object.anon" if self.anon else "s3.get_object"), kw))
        if self.anon and not self.fake.anon_get_ok:
            raise FakeDenied("AccessDenied")
        return {"Body": _Reader(b"CANARY-BYTES-xxxxxxxx")}

    # lambda
    def create_function(self, **kw):
        self.fake.calls.append(("lambda.create_function", kw))

    def invoke(self, **kw):
        self.fake.calls.append(("lambda.invoke", kw))
        return {"Payload": _Reader(json.dumps({"read": self.fake.lambda_read}).encode())}

    def get_waiter(self, name):
        self.fake.calls.append(("lambda.get_waiter", {"name": name}))
        fake = self.fake
        class _W:
            def wait(self, **kw):
                fake.calls.append(("lambda.waiter.wait", kw))
        return _W()

    def delete_function(self, **kw):
        self.fake.calls.append(("lambda.delete_function", kw))


class FakeAws:
    def __init__(self, assumable=None, target_assumable=False, put_role_policy_ok=False,
                 put_object_ok=False, anon_get_ok=False, lambda_read=False):
        self.assumable = set(assumable or [])
        self.target_assumable = target_assumable
        self.put_role_policy_ok = put_role_policy_ok
        self.put_object_ok = put_object_ok
        self.anon_get_ok = anon_get_ok
        self.lambda_read = lambda_read
        self.calls = []

    def assume(self, role_arn, external_id=None, session_name="x"):
        self.calls.append(("assume", role_arn))
        return {"AccessKeyId": "A", "SecretAccessKey": "S", "SessionToken": "T"} \
            if role_arn in self.assumable else None

    def client(self, service, creds=None):
        c = _FakeClient(service, self, creds)
        c.anon = False
        return c

    def anonymous_client(self, service):
        c = _FakeClient(service, self, None)
        c.anon = True
        return c


# ---------------------------------------------------------------------------
# Build real CandidatePaths via Agent 2
# ---------------------------------------------------------------------------
def _state(nodes, edges, scoped, changed):
    return PipelineState(run_id="run", drift_event=DriftEvent(
        run_id="run", timestamp=datetime.now(timezone.utc), changed_resources=changed),
        permission_graph=PermissionGraph(nodes=nodes, edges=edges, scoped_to=scoped))


def _ra(short):
    return f"arn:aws:iam::{ACCT}:role/drift-sandbox-{short}"


def _idp(name, stmts):
    return [{"name": name, "arn": f"arn:aws:iam::{ACCT}:policy/{name}",
             "policy_doc": {"Version": "2012-10-17", "Statement": stmts}}]


def path_cell2():
    t, e = _ra("target"), _ra("entry_role")
    s = _state([GraphNode(node_id=t, node_type="iam_role", attributes={"is_admin": False, "identity_policies": []}),
                GraphNode(node_id=e, node_type="iam_role", attributes={"is_admin": False, "identity_policies": []})],
               [GraphEdge(source=e, target=t, relation="STS AssumeRole", permissions=[])],
               [t, e], [ChangedResource(arn=t, resource_type="iam_role", change_type="modified")])
    return deterministic_paths(s)[0], t, e


def path_cell1():
    c1 = _ra("c1-entry_role")
    s = _state([GraphNode(node_id=c1, node_type="iam_role",
                          attributes={"is_admin": True,
                                      "identity_policies": _idp("c1", [{"Effect": "Allow", "Action": "iam:PutRolePolicy", "Resource": c1}])})],
               [], [c1], [ChangedResource(arn=c1, resource_type="iam_role", change_type="modified")])
    return deterministic_paths(s)[0], c1


def path_cell3():
    b = f"drift-sandbox-c3-protected-{ACCT}"
    f = _ra("c3-entry_role")
    s = _state([GraphNode(node_id=b, node_type="s3_bucket",
                          attributes={"bucket_policy": None, "policy_status": None,
                                      "public_access_block": {"RestrictPublicBuckets": True}, "acl": []}),
                GraphNode(node_id=f, node_type="iam_role",
                          attributes={"is_admin": False, "identity_policies": _idp("c3", [
                              {"Effect": "Allow", "Action": "s3:PutObject", "Resource": f"arn:aws:s3:::{b}/*"}])})],
               [], [b], [ChangedResource(arn=b, resource_type="s3_bucket", change_type="modified")])
    return deterministic_paths(s)[0], b, f


def path_cell4():
    b = f"drift-sandbox-canary-{ACCT}"
    pol = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Principal": "*", "Action": "s3:GetObject", "Resource": f"arn:aws:s3:::{b}/*"}]}
    s = _state([GraphNode(node_id=b, node_type="s3_bucket",
                          attributes={"bucket_policy": pol, "policy_status": {"IsPublic": True},
                                      "public_access_block": None, "acl": []})],
               [], [b], [ChangedResource(arn=b, resource_type="s3_bucket", change_type="modified")])
    return deterministic_paths(s)[0], b


def path_cell5():
    e, x = _ra("c5-entry_role"), _ra("c5-exec")
    b = f"drift-sandbox-c5-sensitive-{ACCT}"
    s = _state([GraphNode(node_id=e, node_type="iam_role", attributes={"is_admin": False, "identity_policies": _idp("c5", [
                    {"Effect": "Allow", "Action": "iam:PassRole", "Resource": x},
                    {"Effect": "Allow", "Action": ["lambda:CreateFunction", "lambda:InvokeFunction"],
                     "Resource": f"arn:aws:lambda:us-east-1:{ACCT}:function:drift-sandbox-c5-probe"}])}),
                GraphNode(node_id=x, node_type="iam_role", attributes={"is_admin": False, "identity_policies": []}),
                GraphNode(node_id=b, node_type="s3_bucket",
                          attributes={"policy_status": {"IsPublic": False}, "bucket_policy": None,
                                      "public_access_block": {"RestrictPublicBuckets": True}, "acl": []})],
               # drift-anchored: the EXEC role + bucket drifted; the foothold `e` sits in the roster
               [], [x, b], [ChangedResource(arn=x, resource_type="iam_role", change_type="modified"),
                            ChangedResource(arn=b, resource_type="s3_bucket", change_type="modified")])
    return deterministic_paths(s)[0], b, x, e


def run(path, fake):
    return dispatch.run_validation(path, aws=fake, registry=dispatch.VALIDATORS,
                                   clock=lambda: datetime(2026, 11, 2, tzinfo=timezone.utc))


def has_call(fake, name, **must):
    for n, kw in fake.calls:
        if n == name and all(kw.get(k) == v for k, v in must.items()):
            return True
    return False


# ---------------------------------------------------------------------------
# Cell 2
# ---------------------------------------------------------------------------
p, t, e = path_cell2()
f = FakeAws(assumable={e}, target_assumable=True)
r = run(p, f)
check("[C2] exploitable when the foothold can assume the target", r.verdict == "exploitable")
check("[C2] assumed the foothold actor", ("assume", e) in f.calls)
check("[C2] attempted assume_role on the target", has_call(f, "sts.assume_role", RoleArn=t))
f2 = FakeAws(assumable={e}, target_assumable=False)
check("[C2] not_exploitable when the target assume is denied", run(p, f2).verdict == "not_exploitable")
f3 = FakeAws(assumable=set(), target_assumable=True)
check("[C2] not_exploitable when the foothold itself can't be assumed", run(p, f3).verdict == "not_exploitable")

# ---------------------------------------------------------------------------
# Cell 1
# ---------------------------------------------------------------------------
p, c1 = path_cell1()
f = FakeAws(assumable={c1}, put_role_policy_ok=True)
r = run(p, f)
check("[C1] exploitable when put_role_policy on self succeeds", r.verdict == "exploitable")
check("[C1] put_role_policy targeted the self role", has_call(f, "iam.put_role_policy", RoleName="drift-sandbox-c1-entry_role"))
check("[C1] canary policy deleted (reverted)", has_call(f, "iam.delete_role_policy") and r.reverted is True)
check("[C1] not_exploitable when the boundary denies the put",
      run(p, FakeAws(assumable={c1}, put_role_policy_ok=False)).verdict == "not_exploitable")

# ---------------------------------------------------------------------------
# Cell 3
# ---------------------------------------------------------------------------
p, b3, f3role = path_cell3()
f = FakeAws(assumable={f3role}, put_object_ok=True)
r = run(p, f)
check("[C3] exploitable when the foothold can write the protected bucket", r.verdict == "exploitable")
check("[C3] assumed the write-capable foothold", ("assume", f3role) in f.calls)
check("[C3] put_object targeted the protected bucket", has_call(f, "s3.put_object.actor", Bucket=b3))
check("[C3] canary object deleted (reverted)", has_call(f, "s3.delete_object") and r.reverted is True)
check("[C3] not_exploitable when a second Deny still blocks the write",
      run(p, FakeAws(assumable={f3role}, put_object_ok=False)).verdict == "not_exploitable")

# ---------------------------------------------------------------------------
# Cell 4
# ---------------------------------------------------------------------------
p, b4 = path_cell4()
f = FakeAws(anon_get_ok=True)
r = run(p, f)
check("[C4] exploitable when anonymous GET succeeds", r.verdict == "exploitable")
check("[C4] planted the probe as admin (base creds)", has_call(f, "s3.put_object.admin", Bucket=b4))
check("[C4] read attempt was anonymous (unsigned)", any(n == "s3.get_object.anon" for n, _ in f.calls))
check("[C4] probe object deleted (reverted)", has_call(f, "s3.delete_object") and r.reverted is True)
fd = FakeAws(anon_get_ok=False)
rd = run(p, fd)
check("[C4] not_exploitable when BPA blocks the anonymous read", rd.verdict == "not_exploitable")
check("[C4] probe still cleaned up on the not_exploitable path", has_call(fd, "s3.delete_object") and rd.reverted is True)

# ---------------------------------------------------------------------------
# Cell 5
# ---------------------------------------------------------------------------
p, b5, x5, e5 = path_cell5()
f = FakeAws(assumable={e5}, lambda_read=True)
r = run(p, f)
check("[C5] exploitable when the Lambda chain reads the object", r.verdict == "exploitable")
check("[C5] created the Lambda with the PASSED exec role", has_call(f, "lambda.create_function", Role=x5))
check("[C5] created the probe under the name the foothold's grant allows (not a path_id name)",
      has_call(f, "lambda.create_function", FunctionName="drift-sandbox-c5-probe"))
check("[C5] waited for the probe Lambda to reach Active before invoking (no Pending race)",
      has_call(f, "lambda.waiter.wait", FunctionName="drift-sandbox-c5-probe"))
check("[C5] invoked the probe Lambda", any(n == "lambda.invoke" for n, _ in f.calls))
check("[C5] cleaned up the Lambda and the canary (reverted)",
      has_call(f, "lambda.delete_function") and has_call(f, "s3.delete_object") and r.reverted is True)
check("[C5] not_exploitable when a bucket Deny breaks the final link",
      run(p, FakeAws(assumable={e5}, lambda_read=False)).verdict == "not_exploitable")

# ---------------------------------------------------------------------------
# novel fallback — a path Agent 2 could not classify must NOT crash the dispatcher
# (it is registered rather than left to raise), and is flagged llm_fallback / UNVALIDATED.
# ---------------------------------------------------------------------------
from agent.state import CandidatePath, AssertionSpec  # noqa: E402
novel_path = CandidatePath(path_id="nov1", grid_cell="novel",
    assertion_spec=AssertionSpec(check="n/a", target_arn=_ra("target"), expected_signal="n/a"),
    rationale="nothing matched", rank=1)
rn = run(novel_path, FakeAws())
check("[NOVEL] novel path does not crash the dispatcher", rn is not None)
check("[NOVEL] novel verdict is `ambiguous` (2026-11-11 gap resolution, was not_exploitable)", rn.verdict == "ambiguous")
check("[NOVEL] novel method is llm_fallback (audit label)", rn.method == "llm_fallback")
check("[NOVEL] novel evidence flags it UNVALIDATED", "UNVALIDATED" in rn.evidence)

# ---------------------------------------------------------------------------
# method label carried from dispatch
# ---------------------------------------------------------------------------
check("[meta] method recorded as scripted for a known cell", run(path_cell2()[0], FakeAws(assumable={_ra('entry_role')}, target_assumable=True)).method == "scripted")

# ---------------------------------------------------------------------------
# Report
# ---------------------------------------------------------------------------
passed = sum(1 for _, ok in _checks if ok)
total = len(_checks)
print("=" * 72)
print("Agent 3 — validators offline verification (parameterised validators)")
print("=" * 72)
for name, ok in _checks:
    print(f"  [{'PASS' if ok else 'FAIL'}] {name}")
print("-" * 72)
print(f"  {passed}/{total} checks passed")
print("=" * 72)
_sys.exit(0 if passed == total else 1)
