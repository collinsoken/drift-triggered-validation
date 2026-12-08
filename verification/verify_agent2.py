"""verify_agent2.py — offline checks for Agent 2's deterministic classifier + guard (drift-anchored).

Run from anywhere:
    python verification/verify_agent2.py

No AWS, no LLM. Every fixture uses the FULL sandbox roster (what Agent 1 now produces post-Discover),
so this directly exercises the drift-anchored fix: a cell is seeded only by what DRIFTED (scoped_to),
and unrelated roster principals must not create spurious paths. For each cell we check the right single
path, the right actor/target, AND that no other cell fires. The guard is checked for accept + reject.
"""
from __future__ import annotations

import os as _os
import sys as _sys
_sys.path.insert(0, _os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))))  # project root on path

from datetime import datetime, timezone

from agent.state import (
    ChangedResource, DriftEvent, GraphEdge, GraphNode, PermissionGraph, PipelineState,
    CandidatePath, AssertionSpec,
)
from agent.agent2.attack_paths import deterministic_paths, guard_consistent, CELL_ASSERTIONS, _policy_docs

ACCT = "123456789012"
P = "drift-sandbox"
_checks: list[tuple[str, bool]] = []


def check(name, cond):
    _checks.append((name, bool(cond)))


def ra(short):
    return f"arn:aws:iam::{ACCT}:role/{P}-{short}"


def idp(name, stmts):
    return [{"name": name, "arn": f"arn:aws:iam::{ACCT}:policy/{name}",
             "policy_doc": {"Version": "2012-10-17", "Statement": stmts}}]


# A trust (assume-role) policy document, as Agent 1 stores it on a role node (a dict, like PMapper).
# Each principal is (arn, has_externalid_condition): condition=True mimics the guarded/secure pattern.
def trust_doc(*principals):
    stmts = []
    for arn, cond in principals:
        st = {"Effect": "Allow", "Principal": {"AWS": arn}, "Action": "sts:AssumeRole"}
        if cond:
            st["Condition"] = {"StringEquals": {"sts:ExternalId": "REDACTED"}}
        stmts.append(st)
    return {"Version": "2012-10-17", "Statement": stmts}


ROOT = f"arn:aws:iam::{ACCT}:root"


# --- the full sandbox roster (IAM), reused across every cell's graph ---------
# These are ALL present every time (as Agent 1 now returns them); only the DRIFT changes per test.
def roster_iam(cell1_drifted=False, c5_exec_drifted=False, target_trust=None):
    # `target` trusts intended (secure, with ExternalId) + entry_role (NO condition) — the EXPLOITABLE
    # Cell-2 shape. Override via target_trust for the lookalike (both conditioned). Only read when
    # `target` actually drifts, since Cell 2 is drift-anchored.
    target = GraphNode(node_id=ra("target"), node_type="iam_role",
                       attributes={"is_admin": True, "identity_policies": [],  # admin, but NOT the attacker
                                   "trust_policy": target_trust or trust_doc(
                                       (ra("intended"), True), (ra("entry_role"), False))})
    intended = GraphNode(node_id=ra("intended"), node_type="iam_role",
                         attributes={"is_admin": False, "identity_policies": []})
    entry = GraphNode(node_id=ra("entry_role"), node_type="iam_role",
                      attributes={"is_admin": False, "identity_policies": []})
    # c1 foothold: admin+self-write ONLY when its drift is active
    c1 = GraphNode(node_id=ra("c1-entry_role"), node_type="iam_role",
                   attributes={"is_admin": cell1_drifted,
                               "identity_policies": idp("c1-esc", [{"Effect": "Allow", "Action": "iam:PutRolePolicy", "Resource": ra("c1-entry_role")}]) if cell1_drifted else []})
    # c3 foothold: has write on the c3 bucket (always — it's a baseline identity grant)
    c3 = GraphNode(node_id=ra("c3-entry_role"), node_type="iam_role",
                   attributes={"is_admin": False, "identity_policies": idp("c3-grants", [
                       {"Effect": "Allow", "Action": "s3:PutObject", "Resource": f"arn:aws:s3:::{P}-c3-protected-{ACCT}/*"}])})
    # c5 foothold: PassRole to c5-exec + lambda (always — baseline capability)
    c5 = GraphNode(node_id=ra("c5-entry_role"), node_type="iam_role",
                   attributes={"is_admin": False, "identity_policies": idp("c5-grants", [
                       {"Effect": "Allow", "Action": "iam:PassRole", "Resource": ra("c5-exec")},
                       {"Effect": "Allow", "Action": ["lambda:CreateFunction", "lambda:InvokeFunction"],
                        "Resource": f"arn:aws:lambda:us-east-1:{ACCT}:function:{P}-c5-probe"}])})
    c5exec = GraphNode(node_id=ra("c5-exec"), node_type="iam_role",
                       attributes={"is_admin": False, "identity_policies": []})
    return [target, intended, entry, c1, c3, c5, c5exec]


# the standing edge: entry_role can assume target only AFTER the Cell-2 trust drift
def cell2_edge():
    return GraphEdge(source=ra("entry_role"), target=ra("target"), relation="STS AssumeRole", permissions=[])


def s3_node(short, public, in_drift_facts=True):
    name = f"{P}-{short}-{ACCT}"
    if public:
        attrs = {"policy_status": {"IsPublic": True}, "public_access_block": None,
                 "bucket_policy": {"Version": "2012-10-17", "Statement": [
                     {"Effect": "Allow", "Principal": "*", "Action": "s3:GetObject", "Resource": f"arn:aws:s3:::{name}/*"}]},
                 "acl": []}
    else:
        attrs = {"policy_status": None, "public_access_block": {"RestrictPublicBuckets": True},
                 "bucket_policy": None, "acl": []}
    return GraphNode(node_id=f"arn:aws:s3:::{name}", node_type="s3_bucket", attributes=attrs)


def state(nodes, edges, scoped, changed):
    return PipelineState(run_id="run",
                         drift_event=DriftEvent(run_id="run", timestamp=datetime.now(timezone.utc),
                                                changed_resources=changed),
                         permission_graph=PermissionGraph(nodes=nodes, edges=edges, scoped_to=scoped))


def cells(paths):
    return sorted(p.grid_cell for p in paths)


def only(paths, cell):
    return len(paths) == 1 and paths[0].grid_cell == cell


# ---------------------------------------------------------------------------
# A. pinned assertion shapes
# ---------------------------------------------------------------------------
EXPECTED = {
    "pe_iam_grant": ("put_role_policy_on_self_succeeds", "iam:PutRolePolicy on self returns success (canary policy written then deleted)"),
    "pe_iam_trust": ("assume_role_succeeds", "sts:AssumeRole from the foothold (no ExternalId) returns credentials"),
    "de_s3_bucket_policy": ("put_object_succeeds", "s3:PutObject into the protected bucket succeeds (canary written then deleted)"),
    "ex_s3_public": ("anonymous_get_object_succeeds", "unsigned/anonymous s3:GetObject returns 200 + object bytes"),
    "ex_iam_lambda_s3": ("lambda_chain_reaches_object", "probe Lambda running as the exec role returns read=True (reachability only)"),
}
for c, e in EXPECTED.items():
    check(f"[A] assertion_spec pinned for {c}", CELL_ASSERTIONS.get(c) == e)
check("[A] _policy_docs reads Agent 1's real policy_doc key",
      len(_policy_docs(idp("x", [{"Effect": "Allow", "Action": "iam:PassRole", "Resource": "r"}]))) == 1)

# ---------------------------------------------------------------------------
# B. Cell 2 FALLBACK (no diff) — trust drift on `target`, trigger gave NO added-principals diff.
#    Agent 2 falls back to enumerating every trusted roster principal (full roster as noise).
# ---------------------------------------------------------------------------
s = state(roster_iam(), [cell2_edge()], [ra("target")],
          [ChangedResource(arn=ra("target"), resource_type="iam_role", change_type="modified")])
p = deterministic_paths(s)
actors = {x.steps[0].principal for x in p}
check("[B] cell2 fallback -> all paths pe_iam_trust (no over-fire from roster)",
      len(p) >= 1 and all(x.grid_cell == "pe_iam_trust" for x in p))
check("[B] cell2 fallback enumerates every trusted roster principal (intended + entry_role)",
      actors == {ra("intended"), ra("entry_role")} and all(x.assertion_spec.target_arn == ra("target") for x in p))
check("[B] cell2 NOT read as pe_iam_grant despite target.is_admin=True", "pe_iam_grant" not in cells(p))
check("[B] cell2 guard accepts every candidate", all(guard_consistent(x, s) for x in p))

# B2. Cell 2 LOOKALIKE FALLBACK — foothold added to trust BUT with ExternalId, so PMapper draws NO edge
#     AND no diff supplied. An edge-only classifier would fall through to `novel` here; reading the trust
#     policy must still route it to pe_iam_trust (Agent 3 then proves it not exploitable).
s2 = state(roster_iam(target_trust=trust_doc((ra("intended"), True), (ra("entry_role"), True))),
           [],  # NO edge — the whole point of the guarded lookalike
           [ra("target")],
           [ChangedResource(arn=ra("target"), resource_type="iam_role", change_type="modified")])
p2 = deterministic_paths(s2)
check("[B2] guarded lookalike (0 edges, no diff) routes to pe_iam_trust, NOT novel",
      len(p2) >= 1 and all(x.grid_cell == "pe_iam_trust" for x in p2) and "novel" not in cells(p2))
check("[B2] lookalike fallback still enumerates entry_role as a candidate",
      ra("entry_role") in {x.steps[0].principal for x in p2})
check("[B2] lookalike guard accepts without any edge", all(guard_consistent(x, s2) for x in p2))

# B3. Cell 2 DIFF-ANCHORED — the trigger supplies the diff (entry_role was added to target's trust).
#     Agent 2 attempts from EXACTLY that principal — the legitimate `intended` caller is NOT proposed.
#     This is the realistic live shape now that the harness emits added_principals for cell2.
s3 = state(roster_iam(target_trust=trust_doc((ra("intended"), True), (ra("entry_role"), True))),
           [],  # guarded lookalike: still 0 edges — the diff, not the edge, carries the signal
           [ra("target")],
           [ChangedResource(arn=ra("target"), resource_type="iam_role", change_type="modified",
                            added_principals=[ra("entry_role")])])
p3 = deterministic_paths(s3)
check("[B3] diff-anchored -> exactly one pe_iam_trust path (centred on the drifted-in principal)",
      len(p3) == 1 and p3[0].grid_cell == "pe_iam_trust")
check("[B3] diff-anchored actor = entry_role only; intended NOT proposed",
      {x.steps[0].principal for x in p3} == {ra("entry_role")})
check("[B3] diff-anchored guard accepts", guard_consistent(p3[0], s3))

# ---------------------------------------------------------------------------
# C. Cell 1 — permission-grant drift on c1-entry_role (full roster)
# ---------------------------------------------------------------------------
s = state(roster_iam(cell1_drifted=True), [], [ra("c1-entry_role")],
          [ChangedResource(arn=ra("c1-entry_role"), resource_type="iam_role", change_type="modified")])
p = deterministic_paths(s)
check("[C] cell1 -> exactly one path, pe_iam_grant", only(p, "pe_iam_grant"))
check("[C] cell1 actor/target = the c1 foothold (self)",
      p[0].assertion_spec.target_arn == ra("c1-entry_role") and p[0].steps[0].principal == ra("c1-entry_role"))
check("[C] cell1 did NOT fire on the admin `target` (not in scoped_to)",
      all(x.assertion_spec.target_arn != ra("target") for x in p))
check("[C] cell1 guard accepts", guard_consistent(p[0], s))

# ---------------------------------------------------------------------------
# D. Cell 3 — bucket-policy drift (THE case that broke: c5 foothold + admin target in roster)
# ---------------------------------------------------------------------------
b3 = s3_node("c3-protected", public=False)
s = state(roster_iam() + [b3], [], [b3.node_id],
          [ChangedResource(arn=b3.node_id, resource_type="s3_bucket", change_type="modified")])
p = deterministic_paths(s)
check("[D] cell3 -> exactly one path, de_s3_bucket_policy (NO spurious Cell 5 / Cell 1)", only(p, "de_s3_bucket_policy"))
check("[D] cell3 NOT misread as ex_iam_lambda_s3 (exec role did not drift)", "ex_iam_lambda_s3" not in cells(p))
check("[D] cell3 actor = the role with write on the bucket (c3 foothold)",
      p and p[0].steps[0].principal == ra("c3-entry_role"))
check("[D] cell3 guard accepts", p and guard_consistent(p[0], s))

# ---------------------------------------------------------------------------
# E. Cell 4 — public-access drift (full roster)
# ---------------------------------------------------------------------------
b4 = s3_node("canary", public=True)
s = state(roster_iam() + [b4], [], [b4.node_id],
          [ChangedResource(arn=b4.node_id, resource_type="s3_bucket", change_type="modified")])
p = deterministic_paths(s)
check("[E] cell4 -> exactly one path, ex_s3_public", only(p, "ex_s3_public"))
check("[E] cell4 anonymous principal", p[0].steps[0].principal == "*")
check("[E] cell4 guard accepts", guard_consistent(p[0], s))

# ---------------------------------------------------------------------------
# F. Cell 5 — exec role + bucket drift (full roster); must beat the Cell-3 reading
# ---------------------------------------------------------------------------
b5 = s3_node("c5-sensitive", public=False)
s = state(roster_iam() + [b5], [], [ra("c5-exec"), b5.node_id],
          [ChangedResource(arn=ra("c5-exec"), resource_type="iam_role", change_type="modified"),
           ChangedResource(arn=b5.node_id, resource_type="s3_bucket", change_type="modified")])
p = deterministic_paths(s)
check("[F] cell5 -> exactly one path, ex_iam_lambda_s3 (exec role drifted, so NOT Cell 3)", only(p, "ex_iam_lambda_s3"))
check("[F] cell5 target = sensitive bucket, actor = c5 foothold, exec = c5-exec",
      p[0].assertion_spec.target_arn == b5.node_id
      and p[0].steps[0].principal == ra("c5-entry_role")
      and p[0].steps[0].resource_arn == ra("c5-exec"))
check("[F] cell5 chain ends in s3:GetObject", p[0].steps[-1].action == "s3:GetObject")
check("[F] cell5 CreateFunction step carries the probe name read off the foothold's scoped grant",
      any(st.action == "lambda:CreateFunction" and st.resource_arn == f"{P}-c5-probe" for st in p[0].steps))
check("[F] cell5 guard accepts", guard_consistent(p[0], s))

# ---------------------------------------------------------------------------
# G. novel — a drifted resource that matches no cell
# ---------------------------------------------------------------------------
pol_arn = f"arn:aws:iam::{ACCT}:policy/{P}-weird"
s = state(roster_iam() + [GraphNode(node_id=pol_arn, node_type="iam_policy", attributes={})], [], [pol_arn],
          [ChangedResource(arn=pol_arn, resource_type="iam_policy", change_type="modified")])
p = deterministic_paths(s)
check("[G] unknown drift -> exactly one novel path (roster alone does NOT seed a cell)", only(p, "novel"))
check("[G] novel guard accepts", guard_consistent(p[0], s))

# ---------------------------------------------------------------------------
# H. guard rejects wrong picks (drift-anchored)
# ---------------------------------------------------------------------------
b4 = s3_node("canary", public=True)
s_pub = state(roster_iam() + [b4], [], [b4.node_id],
              [ChangedResource(arn=b4.node_id, resource_type="s3_bucket", change_type="modified")])
wrong_trust = CandidatePath(path_id="x", grid_cell="pe_iam_trust",
    assertion_spec=AssertionSpec(check="assume_role_succeeds", target_arn=ra("target"), expected_signal="x"),
    rationale="LLM claimed a trust escalation on a role that didn't drift", rank=1)
check("[H] guard rejects pe_iam_trust when the target role didn't drift", not guard_consistent(wrong_trust, s_pub))

wrong_c5 = CandidatePath(path_id="y", grid_cell="ex_iam_lambda_s3",
    assertion_spec=AssertionSpec(check="lambda_chain_reaches_object", target_arn=b4.node_id, expected_signal="x"),
    rationale="LLM claimed a Lambda chain but no exec role drifted + bucket is public", rank=1)
check("[H] guard rejects ex_iam_lambda_s3 when no exec role drifted", not guard_consistent(wrong_c5, s_pub))

b3 = s3_node("c3-protected", public=False)
s_np = state(roster_iam() + [b3], [], [b3.node_id],
             [ChangedResource(arn=b3.node_id, resource_type="s3_bucket", change_type="modified")])
wrong_pub = CandidatePath(path_id="z", grid_cell="ex_s3_public",
    assertion_spec=AssertionSpec(check="anonymous_get_object_succeeds", target_arn=b3.node_id, expected_signal="x"),
    rationale="LLM claimed public exposure on a non-public bucket", rank=1)
check("[H] guard rejects ex_s3_public on a non-public drifted bucket", not guard_consistent(wrong_pub, s_np))

# ---------------------------------------------------------------------------
# I. structural: every emitted non-novel path is schema-valid
# ---------------------------------------------------------------------------
ok = True
for st in (state(roster_iam(), [cell2_edge()], [ra("target")], [ChangedResource(arn=ra("target"), resource_type="iam_role", change_type="modified")]),
           state(roster_iam() + [s3_node("c3-protected", False)], [], [f"arn:aws:s3:::{P}-c3-protected-{ACCT}"],
                 [ChangedResource(arn=f"arn:aws:s3:::{P}-c3-protected-{ACCT}", resource_type="s3_bucket", change_type="modified")])):
    for pth in deterministic_paths(st):
        ok = ok and pth.grid_cell in CELL_ASSERTIONS and pth.assertion_spec.check == CELL_ASSERTIONS[pth.grid_cell][0] and len(pth.steps) >= 1
check("[I] every non-novel path is schema-valid, typed, >=1 step", ok)

# ---------------------------------------------------------------------------
passed = sum(1 for _, ok in _checks if ok)
total = len(_checks)
print("=" * 72)
print("Agent 2 — deterministic classifier + guard offline verification (drift-anchored, full roster)")
print("=" * 72)
for name, ok in _checks:
    print(f"  [{'PASS' if ok else 'FAIL'}] {name}")
print("-" * 72)
print(f"  {passed}/{total} checks passed")
print("=" * 72)
_sys.exit(0 if passed == total else 1)
