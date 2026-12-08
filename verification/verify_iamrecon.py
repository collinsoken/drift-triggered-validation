"""verify_iamrecon.py — offline verification for the revised Agent-1 IAM recon (Discover model). No AWS.

Run from anywhere:
    python verification/verify_iamrecon.py

Builds a synthetic PMapper graph (a tiny fake account mixing sandbox + non-sandbox principals) and
checks that Agent 1:
  * returns the FULL sandbox roster (every prefix-matched principal), each with its identity policies;
  * EXCLUDES principals that aren't in the sandbox (the guardrail), by name prefix;
  * keeps the edges among roster members;
  * merges the drifted S3 bucket's facts and records scoped_to;
  * does NOT pre-select the attacker — for the Cell-3 / Cell-5 shapes, the entry-point role is simply
    present in the roster alongside the others, for Agent 2 to discover (we assert it's THERE, and that
    nothing marks it as "the attacker").
"""
from __future__ import annotations

import os as _os
import sys as _sys
_sys.path.insert(0, _os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))))  # project root on path

from datetime import datetime, timezone

from botocore.exceptions import ClientError

from principalmapper.common import Graph, Node, Edge
from principalmapper.common.policies import Policy

from agent.state import ChangedResource, DriftEvent
from agent.agent1.iam_recon import build_agent1_graph, in_sandbox, _is_throttle, _run_with_retry

ACCT = "111122223333"
PREFIX = "drift-sandbox"
_checks: list[tuple[str, bool]] = []


def check(label, cond):
    _checks.append((label, bool(cond)))


def arn(name):
    return f"arn:aws:iam::{ACCT}:role/{name}"


def role(name, admin=False, boundary=None, policies=None):
    return Node(arn=arn(name), id_value=f"AROA-{name}", attached_policies=policies or [],
                group_memberships=[], trust_policy={"Version": "2012-10-17"}, instance_profile=None,
                num_access_keys=0, active_password=False, is_admin=admin,
                permissions_boundary=boundary, has_mfa=False, tags=None)


def pol(name, statements):
    return Policy(arn=f"arn:aws:iam::{ACCT}:policy/{name}", name=name,
                  policy_doc={"Version": "2012-10-17", "Statement": statements})


# --- a fake account: sandbox principals (prefix drift-sandbox-*) + two outsiders ---
bucket_c3 = f"{PREFIX}-c3-protected-{ACCT}"
c3_writer = role(f"{PREFIX}-c3-entry_role", policies=[pol("c3-grants", [
    {"Effect": "Allow", "Action": "s3:PutObject", "Resource": f"arn:aws:s3:::{bucket_c3}/*"}])])
c5_foothold = role(f"{PREFIX}-c5-entry_role", policies=[pol("c5-grants", [
    {"Sid": "PassExecRole", "Effect": "Allow", "Action": "iam:PassRole", "Resource": arn(f"{PREFIX}-c5-exec")},
    {"Effect": "Allow", "Action": ["lambda:CreateFunction", "lambda:InvokeFunction"], "Resource": "*"}])])
c5_exec = role(f"{PREFIX}-c5-exec")
target = role(f"{PREFIX}-target", admin=True)
entry = role(f"{PREFIX}-entry_role")
intended = role(f"{PREFIX}-intended")
# Non-sandbox principals that must be EXCLUDED by the guardrail:
admin_user = role("OrgAdminRole", admin=True)
ci_role = role("github-ci-deployer")

nodes = [c3_writer, c5_foothold, c5_exec, target, entry, intended, admin_user, ci_role]
edges = [Edge(source=entry, destination=target, reason="STS AssumeRole", short_reason="STS AssumeRole"),
         Edge(source=ci_role, destination=target, reason="STS AssumeRole", short_reason="STS AssumeRole")]  # from an outsider -> must be dropped
graph = Graph(nodes=nodes, edges=edges, policies=[], groups=[],
              metadata={"account_id": ACCT, "pmapper_version": "1.1.5"})


class FakeS3:
    def get_bucket_policy(self, Bucket):
        raise ClientError({"Error": {"Code": "NoSuchBucketPolicy", "Message": "x"}}, "op")

    def get_public_access_block(self, Bucket):
        return {"PublicAccessBlockConfiguration": {"BlockPublicAcls": True, "IgnorePublicAcls": True,
                "BlockPublicPolicy": True, "RestrictPublicBuckets": True}}

    def get_bucket_acl(self, Bucket):
        return {"Grants": []}

    def get_bucket_policy_status(self, Bucket):
        raise ClientError({"Error": {"Code": "NoSuchBucketPolicy", "Message": "x"}}, "op")


# --- membership helper ---
check("[guard] in_sandbox matches prefixed names", in_sandbox(arn(f"{PREFIX}-target"), PREFIX))
check("[guard] in_sandbox rejects outsiders", not in_sandbox(arn("OrgAdminRole"), PREFIX))
check("[guard] in_sandbox needs the separator (no 'drift-sandboxX' false match)",
      not in_sandbox(arn("drift-sandboxX-role"), PREFIX))

# --- Cell-3-style drift: only the BUCKET drifted; the attacker is NOT the drifted resource ---
drift3 = DriftEvent(run_id="c3", timestamp=datetime.now(timezone.utc), changed_resources=[
    ChangedResource(arn=f"arn:aws:s3:::{bucket_c3}", resource_type="s3_bucket", change_type="modified")])
pg, unresolved = build_agent1_graph(graph, drift3, FakeS3(), sandbox_prefix=PREFIX)
ids = {n.node_id for n in pg.nodes}

check("[roster] full sandbox roster returned (all 6 sandbox roles present)",
      all(arn(f"{PREFIX}-{s}") in ids for s in
          ["c3-entry_role", "c5-entry_role", "c5-exec", "target", "entry_role", "intended"]))
check("[guard] non-sandbox OrgAdminRole EXCLUDED", arn("OrgAdminRole") not in ids)
check("[guard] non-sandbox github-ci-deployer EXCLUDED", arn("github-ci-deployer") not in ids)
check("[discover] the Cell-3 entry point (c3 writer) is PRESENT for Agent 2 to find",
      arn(f"{PREFIX}-c3-entry_role") in ids)
# it is present as an ordinary roster node — nothing flags it as "the attacker" (no spoon-feeding)
c3_node = next(n for n in pg.nodes if n.node_id == arn(f"{PREFIX}-c3-entry_role"))
check("[discover] entry point carries its identity policies (so Agent 2 can reason about write-grant)",
      c3_node.attributes["identity_policies"][0]["name"] == "c3-grants")
check("[discover] no 'attacker'/'is_entry_point' marker is added to the node",
      not any(k in c3_node.attributes for k in ("attacker", "is_entry_point", "entry_point")))
check("[scoped_to] records what actually drifted (the bucket)",
      pg.scoped_to == [f"arn:aws:s3:::{bucket_c3}"])
check("[s3] drifted bucket merged as an s3 node with raw BPA fact",
      any(n.node_type == "s3_bucket" and n.attributes["public_access_block"]["RestrictPublicBuckets"] is True
          for n in pg.nodes))

# --- edges: among roster only; outsider edge dropped ---
pairs = {(e.source, e.target) for e in pg.edges}
check("[edges] entry->target kept (both in roster)", (arn(f"{PREFIX}-entry_role"), arn(f"{PREFIX}-target")) in pairs)
check("[edges] ci_role->target dropped (source is an outsider)",
      (arn("github-ci-deployer"), arn(f"{PREFIX}-target")) not in pairs)

# --- Cell-5-style drift: exec role drifted; the foothold (entry point) is elsewhere in the roster ---
drift5 = DriftEvent(run_id="c5", timestamp=datetime.now(timezone.utc), changed_resources=[
    ChangedResource(arn=arn(f"{PREFIX}-c5-exec"), resource_type="iam_role", change_type="modified")])
pg5, _ = build_agent1_graph(graph, drift5, FakeS3(), sandbox_prefix=PREFIX)
ids5 = {n.node_id for n in pg5.nodes}
check("[discover] Cell-5 foothold present even though the exec role is what drifted",
      arn(f"{PREFIX}-c5-entry_role") in ids5)
c5_node = next(n for n in pg5.nodes if n.node_id == arn(f"{PREFIX}-c5-entry_role"))
_actions = set()
for p in c5_node.attributes["identity_policies"]:
    for st in p["policy_doc"]["Statement"]:
        a = st.get("Action", [])
        _actions.update([a] if isinstance(a, str) else a)
check("[discover] foothold's PassRole + lambda grants visible for Agent 2 to chain",
      "iam:PassRole" in _actions and "lambda:CreateFunction" in _actions)

# --- unresolved: a drift on a principal not in the scan ---
drift_ghost = DriftEvent(run_id="g", timestamp=datetime.now(timezone.utc), changed_resources=[
    ChangedResource(arn=arn(f"{PREFIX}-ghost"), resource_type="iam_role", change_type="modified")])
_, unresolved_g = build_agent1_graph(graph, drift_ghost, FakeS3(), sandbox_prefix=PREFIX)
check("[unresolved] a drift ARN absent from the account scan is reported unresolved",
      arn(f"{PREFIX}-ghost") in unresolved_g)

# --- recon scan retry-on-throttle -----------------------------
_throttle = ClientError({"Error": {"Code": "Throttling", "Message": "Rate exceeded"}},
                        "GetAccountAuthorizationDetails")
_authfail = ClientError({"Error": {"Code": "AccessDenied", "Message": "not authorized"}}, "GetFoo")
check("[retry] a Throttling ClientError is recognised as throttle", _is_throttle(_throttle))
check("[retry] 'reached max retries ... Rate exceeded' is throttle",
      _is_throttle(RuntimeError("reached max retries: 2 ... Rate exceeded")))
check("[retry] an AccessDenied error is NOT a throttle", not _is_throttle(_authfail))


def _flaky(n_throttles):
    """A fn that throttles n times then returns 'GRAPH'."""
    state = {"calls": 0}
    def _fn():
        state["calls"] += 1
        if state["calls"] <= n_throttles:
            raise _throttle
        return "GRAPH"
    return _fn, state


_fn, _st = _flaky(2)
_out = _run_with_retry(_fn, attempts=5, base_delay=0.0, sleep=lambda *_a, **_k: None, rand=lambda *_a: 0.0)
check("[retry] throttles retried then scan succeeds", _out == "GRAPH" and _st["calls"] == 3)

_raised = False
try:
    _run_with_retry(lambda: (_ for _ in ()).throw(_authfail), attempts=5, base_delay=0.0,
                    sleep=lambda *_a, **_k: None, rand=lambda *_a: 0.0)
except ClientError:
    _raised = True
check("[retry] a non-throttle error is raised at once (not retried)", _raised)

_fn2, _st2 = _flaky(99)
_exhausted = False
try:
    _run_with_retry(_fn2, attempts=3, base_delay=0.0, sleep=lambda *_a, **_k: None, rand=lambda *_a: 0.0)
except ClientError:
    _exhausted = True
check("[retry] gives up after the attempt budget on persistent throttle",
      _exhausted and _st2["calls"] == 3)

# ---------------------------------------------------------------------------
passed = sum(1 for _, ok in _checks if ok)
total = len(_checks)
print("=" * 72)
print("Agent 1 — IAM recon offline verification (Discover model: full sandbox roster)")
print("=" * 72)
for name, ok in _checks:
    print(f"  [{'PASS' if ok else 'FAIL'}] {name}")
print("-" * 72)
print(f"  {passed}/{total} checks passed")
print("=" * 72)
_sys.exit(0 if passed == total else 1)
