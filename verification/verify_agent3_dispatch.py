"""verify_agent3_dispatch.py — offline checks for Agent 3's config + dispatch/resolution.

Run from anywhere:
    python verification/verify_agent3_dispatch.py

No AWS. It checks three things:
  1. config.py — region is overridable via env, no ExternalId secret is hardcoded, config no longer
     reconstructs names from a prefix (names come from the Terraform `sandbox` output), and
     load_sandbox accepts all three JSON shapes.
  2. resolve_job — a CandidatePath (built by Agent 2's REAL deterministic_paths, so this tests the
     actual Agent 2 -> Agent 3 seam) resolves to the right validator + actor + target + exec role,
     for all five cells + novel. This is where we confirm the Cell-3 actor rides in steps[].principal.
  3. run_validation — picks the registered validator, passes it the resolved job, and wraps the
     outcome + timing into a typed ValidationResult (method scripted vs llm_fallback). Uses FAKE
     validators (the real ones live in validators.py) so this tests the WIRING only.
"""
from __future__ import annotations

import os as _os
import sys as _sys
_sys.path.insert(0, _os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))))  # project root on path

from datetime import datetime, timezone

from agent import config
from agent.state import (
    ChangedResource, DriftEvent, GraphEdge, GraphNode, PermissionGraph, PipelineState,
)
from agent.agent2.attack_paths import deterministic_paths
from agent.agent3.dispatch import resolve_job, run_validation

ACCT = "123456789012"
_checks: list[tuple[str, bool]] = []


def check(name: str, cond: bool) -> None:
    _checks.append((name, bool(cond)))


# ---------------------------------------------------------------------------
# Fixtures — same shapes Agent 1 produces, so Agent 2's real classifier runs on them.
# (Prefix-agnostic: these use literal ARNs, exactly as a live graph would.)
# ---------------------------------------------------------------------------
def _state(nodes, edges, scoped, changed) -> PipelineState:
    return PipelineState(
        run_id="run",
        drift_event=DriftEvent(run_id="run", timestamp=datetime.now(timezone.utc),
                               changed_resources=changed),
        permission_graph=PermissionGraph(nodes=nodes, edges=edges, scoped_to=scoped),
    )


def _ra(short):
    return f"arn:aws:iam::{ACCT}:role/drift-sandbox-{short}"


def _idp(name, statements):
    return [{"name": name, "arn": f"arn:aws:iam::{ACCT}:policy/{name}",
             "policy_doc": {"Version": "2012-10-17", "Statement": statements}}]


def paths_for_cell2():
    t, e = _ra("target"), _ra("entry_role")
    s = _state([GraphNode(node_id=t, node_type="iam_role", attributes={"is_admin": False, "identity_policies": []}),
                GraphNode(node_id=e, node_type="iam_role", attributes={"is_admin": False, "identity_policies": []})],
               [GraphEdge(source=e, target=t, relation="STS AssumeRole", permissions=[])],
               [t, e], [ChangedResource(arn=t, resource_type="iam_role", change_type="modified")])
    return deterministic_paths(s), t, e


def paths_for_cell1():
    c1 = _ra("c1-entry_role")
    idp = _idp("c1-esc", [{"Effect": "Allow", "Action": "iam:PutRolePolicy", "Resource": c1}])
    s = _state([GraphNode(node_id=c1, node_type="iam_role", attributes={"is_admin": True, "identity_policies": idp})],
               [], [c1], [ChangedResource(arn=c1, resource_type="iam_role", change_type="modified")])
    return deterministic_paths(s), c1


def paths_for_cell3():
    b = f"drift-sandbox-c3-protected-{ACCT}"
    foothold = _ra("c3-entry_role")
    # A foothold node present in the graph so the classifier's actor is the real principal,
    # not the 'foothold' literal: give it an identity PutObject grant (what the threat model says).
    s = _state(
        [GraphNode(node_id=b, node_type="s3_bucket",
                   attributes={"bucket_policy": None, "policy_status": None,
                               "public_access_block": {"RestrictPublicBuckets": True}, "acl": []}),
         GraphNode(node_id=foothold, node_type="iam_role",
                   attributes={"is_admin": False, "identity_policies": _idp(
                       "c3-grants", [{"Effect": "Allow", "Action": "s3:PutObject",
                                      "Resource": f"arn:aws:s3:::drift-sandbox-c3-protected-{ACCT}/*"}])})],
        [], [b],  # drift-anchored: only the bucket drifted; the foothold sits in the roster
        [ChangedResource(arn=b, resource_type="s3_bucket", change_type="modified")])
    return deterministic_paths(s), b, foothold


def paths_for_cell4():
    b = f"drift-sandbox-canary-{ACCT}"
    pol = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Principal": "*", "Action": "s3:GetObject", "Resource": f"arn:aws:s3:::{b}/*"}]}
    s = _state([GraphNode(node_id=b, node_type="s3_bucket",
                          attributes={"bucket_policy": pol, "policy_status": {"IsPublic": True},
                                      "public_access_block": None, "acl": []})],
               [], [b], [ChangedResource(arn=b, resource_type="s3_bucket", change_type="modified")])
    return deterministic_paths(s), b


def paths_for_cell5():
    e, x = _ra("c5-entry_role"), _ra("c5-exec")
    b = f"drift-sandbox-c5-sensitive-{ACCT}"
    idp = _idp("c5-grants", [
        {"Effect": "Allow", "Action": "iam:PassRole", "Resource": x},
        {"Effect": "Allow", "Action": ["lambda:CreateFunction", "lambda:InvokeFunction"],
         "Resource": f"arn:aws:lambda:us-east-1:{ACCT}:function:drift-sandbox-c5-probe"}])
    s = _state([GraphNode(node_id=e, node_type="iam_role", attributes={"is_admin": False, "identity_policies": idp}),
                GraphNode(node_id=x, node_type="iam_role", attributes={"is_admin": False, "identity_policies": []}),
                GraphNode(node_id=b, node_type="s3_bucket",
                          attributes={"policy_status": {"IsPublic": False}, "bucket_policy": None,
                                      "public_access_block": {"RestrictPublicBuckets": True}, "acl": []})],
               # drift-anchored: the EXEC role + the bucket drifted; the foothold `e` sits in the roster
               [], [x, b], [ChangedResource(arn=x, resource_type="iam_role", change_type="modified"),
                            ChangedResource(arn=b, resource_type="s3_bucket", change_type="modified")])
    return deterministic_paths(s), b, x, e


def paths_for_novel():
    p = f"arn:aws:iam::{ACCT}:policy/drift-sandbox-random"
    s = _state([GraphNode(node_id=p, node_type="iam_policy", attributes={})],
               [], [p], [ChangedResource(arn=p, resource_type="iam_policy", change_type="modified")])
    return deterministic_paths(s)


# ---------------------------------------------------------------------------
# 1. config.py — region + env secret + the Terraform-outputs loader (NO prefix here anymore;
#    Terraform is the single source of truth for names).
# ---------------------------------------------------------------------------
_os.environ.pop("DRIFT_REGION", None)
check("[cfg] default region is us-east-1", config.region() == "us-east-1")
_os.environ["DRIFT_REGION"] = "eu-west-2"
check("[cfg] region is overridable via env DRIFT_REGION", config.region() == "eu-west-2")
_os.environ.pop("DRIFT_REGION", None)

check("[cfg] config.py no longer reconstructs names from a prefix (no prefix/role_name helpers)",
      not any(hasattr(config, n) for n in ("prefix", "role_name", "bucket_name", "role_arn")))

_src = _os.path.join(_os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))), "agent", "config.py")
with open(_src) as fh:
    _cfg_text = fh.read()
check("[cfg] no hardcoded ExternalId literal in config.py", "s3cr3t" not in _cfg_text)
_eid_raised = False
_os.environ.pop("DRIFT_EXTERNAL_ID", None)
try:
    config.external_id_secret()
except RuntimeError:
    _eid_raised = True
check("[cfg] external_id_secret() raises when unset (no silent default)", _eid_raised)

# load_sandbox accepts all three JSON shapes and returns the inner dict with real names/ARNs.
import json as _json
import tempfile as _tempfile
_inner = {
    "account_id": ACCT, "region": "us-east-1", "prefix": "drift-sandbox",
    "cell2": {"target": {"name": "drift-sandbox-target", "arn": f"arn:aws:iam::{ACCT}:role/drift-sandbox-target"},
              "entry_role": {"name": "drift-sandbox-entry_role", "arn": f"arn:aws:iam::{ACCT}:role/drift-sandbox-entry_role"},
              "intended": {"name": "drift-sandbox-intended", "arn": f"arn:aws:iam::{ACCT}:role/drift-sandbox-intended"}},
    "cell5": {"exec": {"name": "drift-sandbox-c5-exec", "arn": f"arn:aws:iam::{ACCT}:role/drift-sandbox-c5-exec"}},
}
_shapes = {
    "full_output": {"sandbox": {"value": _inner, "type": "object", "sensitive": False},
                    "account_id": {"value": ACCT}},
    "single_output": {"value": _inner, "type": "object", "sensitive": False},
    "unwrapped": _inner,
}
for _label, _payload in _shapes.items():
    _fp = _tempfile.NamedTemporaryFile("w", suffix=".json", delete=False)
    _json.dump(_payload, _fp); _fp.close()
    _sb = config.load_sandbox(_fp.name)
    check(f"[cfg] load_sandbox reads real names from TF output ({_label})",
          _sb["cell2"]["target"]["arn"] == f"arn:aws:iam::{ACCT}:role/drift-sandbox-target"
          and _sb["account_id"] == ACCT)

# ---------------------------------------------------------------------------
# 2. resolve_job — the Agent 2 -> Agent 3 seam, all five cells + novel
# ---------------------------------------------------------------------------
# Cell 2
ps, t, e = paths_for_cell2()
j = resolve_job(ps[0])
check("[C2] routes to pe_iam_trust", j.grid_cell == "pe_iam_trust")
check("[C2] target = target role", j.target_arn == t)
check("[C2] actor = the foothold (from steps[].principal)", j.actor_principal == e)
check("[C2] not anonymous", j.is_anonymous is False)

# Cell 1
ps, c1 = paths_for_cell1()
j = resolve_job(ps[0])
check("[C1] routes to pe_iam_grant", j.grid_cell == "pe_iam_grant")
check("[C1] actor = self (the foothold role)", j.actor_principal == c1 and j.target_arn == c1)

# Cell 3 — the actor must be the REAL foothold from steps[].principal, not a literal
ps, b3, foothold3 = paths_for_cell3()
j = resolve_job(ps[0])
check("[C3] routes to de_s3_bucket_policy", j.grid_cell == "de_s3_bucket_policy")
check("[C3] target = protected bucket", j.target_arn == f"arn:aws:s3:::{b3}")
check("[C3] actor rides in steps[].principal = the real foothold role", j.actor_principal == foothold3)
check("[C3] actor is a role ARN, not the 'foothold' placeholder", j.actor_principal.startswith("arn:aws:iam::"))

# Cell 4 — anonymous
ps, b4 = paths_for_cell4()
j = resolve_job(ps[0])
check("[C4] routes to ex_s3_public", j.grid_cell == "ex_s3_public")
check("[C4] is anonymous (no actor to assume)", j.is_anonymous is True and j.actor_principal is None)

# Cell 5 — foothold + exec role both resolved
ps, b5, x5, e5 = paths_for_cell5()
j = resolve_job(ps[0])
check("[C5] routes to ex_iam_lambda_s3", j.grid_cell == "ex_iam_lambda_s3")
check("[C5] target = sensitive bucket", j.target_arn == f"arn:aws:s3:::{b5}")
check("[C5] actor = the foothold", j.actor_principal == e5)
check("[C5] exec role resolved from the iam:PassRole step", j.exec_role_arn == x5)
check("[C5] probe function name read off the foothold's scoped lambda grant",
      j.probe_function_name == "drift-sandbox-c5-probe")

# novel
pn = paths_for_novel()
j = resolve_job(pn[0])
check("[novel] routes to novel", j.grid_cell == "novel")

# ---------------------------------------------------------------------------
# 3. run_validation — wiring with FAKE validators (validators.py supplies the real ones)
# ---------------------------------------------------------------------------
_captured = {}


def _fake_validator(verdict):
    def fn(job, aws):
        _captured["job"] = job
        _captured["aws"] = aws
        return {"verdict": verdict, "evidence": f"fake proof on {job.target_arn}", "reverted": True}
    return fn


fake_registry = {
    "pe_iam_trust": _fake_validator("exploitable"),
    "pe_iam_grant": _fake_validator("exploitable"),
    "de_s3_bucket_policy": _fake_validator("not_exploitable"),
    "ex_s3_public": _fake_validator("exploitable"),
    "ex_iam_lambda_s3": _fake_validator("not_exploitable"),
    "novel": _fake_validator("not_exploitable"),
}

_ticks = iter([datetime(2026, 11, 1, 12, 0, 0, tzinfo=timezone.utc),
               datetime(2026, 11, 1, 12, 0, 3, tzinfo=timezone.utc)])
ps, t, e = paths_for_cell2()
res = run_validation(ps[0], aws="AWS_BUNDLE", registry=fake_registry, clock=lambda: next(_ticks))
check("[run] returns a ValidationResult for the right path", res.path_id == ps[0].path_id)
check("[run] verdict comes from the validator", res.verdict == "exploitable")
check("[run] method = scripted for a known cell", res.method == "scripted")
check("[run] timing recorded (completed after started)", res.completed_at > res.started_at)
check("[run] reverted flag carried through", res.reverted is True)
check("[run] the resolved job was passed to the validator (actor = foothold)",
      _captured["job"].actor_principal == e)
check("[run] the injected aws bundle was passed through", _captured["aws"] == "AWS_BUNDLE")

# novel -> method llm_fallback
res_n = run_validation(pn[0], aws="AWS_BUNDLE", registry=fake_registry,
                       clock=lambda: datetime(2026, 11, 1, 12, 0, 0, tzinfo=timezone.utc))
check("[run] method = llm_fallback for novel", res_n.method == "llm_fallback")

# unknown cell with no registered validator -> clear error
_err = False
try:
    run_validation(ps[0], aws=None, registry={}, clock=lambda: datetime.now(timezone.utc))
except KeyError:
    _err = True
check("[run] missing validator raises a clear KeyError", _err)

# ---------------------------------------------------------------------------
# Report
# ---------------------------------------------------------------------------
passed = sum(1 for _, ok in _checks if ok)
total = len(_checks)
print("=" * 72)
print("Agent 3 — dispatch offline verification (config + dispatch/resolution)")
print("=" * 72)
for name, ok in _checks:
    print(f"  [{'PASS' if ok else 'FAIL'}] {name}")
print("-" * 72)
print(f"  {passed}/{total} checks passed")
print("=" * 72)
_sys.exit(0 if passed == total else 1)
