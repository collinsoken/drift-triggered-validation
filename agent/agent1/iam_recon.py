"""iam_recon.py — Agent 1's IAM half: recon via PMapper (Option A, library).

RECON MODEL ("Discover"):
Agent 1 hands Agent 2 the FULL roster of sandbox IAM principals — every role/user, each with its
identity policies and the edges among them — NOT a subset pruned to the drifted resource. Agent 2
then reasons over that roster to discover the attacker's entry point itself (e.g. for the S3-tamper
cell, the principal with write on the bucket; for the Lambda-chain cell, the principal that can pass
the exec role). We do NOT pre-select the attacker for it — pre-selecting would spoon-feed the LLM and
would not survive outside the ten scripted scenarios (production rarely hands you the attacker).

Why this replaced the earlier drift-neighbourhood scoping: for the cross-service cells (3 and 5) the
attacker's entry point is linked to the drifted resource only by a capability (an identity-policy
grant, an iam:PassRole) that the IAM graph does not traverse, so neighbourhood scoping dropped it and
Agent 2 could never find it. Providing the full roster removes that limitation.

SANDBOX GUARDRAIL: the roster is bounded to principals that belong to the framework, identified by
the resource-name PREFIX Terraform applied (read from the `sandbox` output — single source of truth,
NOT a Python default). This keeps the experiment from reasoning over / acting on unrelated principals
in the sandbox account, while still showing Agent 2 every experiment role (so its reasoning stays
authentic). In production the same boundary would be a tag or an Organizations OU rather than a prefix.

Flow for one drift event:
  1. (live) PMapper scans the account -> a PMapper Graph of all IAM principals + privilege edges.
  2. (pure) keep the sandbox roster (prefix-matched) as nodes, with their identity policies, plus the
     edges among them; collect S3 facts for any drifted bucket; record what drifted in scoped_to.
Steps using the PMapper graph are pure, so they test offline with a synthetic graph (no AWS).
"""
from __future__ import annotations

from agent import _compat  # noqa: F401  — restore collections aliases before PMapper loads

from typing import Optional

from agent.state import DriftEvent, GraphEdge, GraphNode, PermissionGraph
from agent.agent1.s3_collector import collect_bucket_node

IAM_RESOURCE_TYPES = {"iam_role", "iam_user"}


# --- PMapper node/edge -> our schema ---------------------------------------
def _node_type_from_arn(arn: str) -> str:
    """Classify an IAM ARN as iam_role or iam_user from its path segment. Defaults to iam_role for
    anything unrecognised (the sandbox roster is roles/users only, roles being the common case)."""
    if ":role/" in arn:
        return "iam_role"
    if ":user/" in arn:
        return "iam_user"
    return "iam_role"


def _boundary_arn(node) -> Optional[str]:
    """The ARN of a principal's permissions boundary, or None if it has none. PMapper may expose the
    boundary as an object (with `.arn`) or already as a string; this normalises both to the ARN."""
    pb = node.permissions_boundary
    if pb is None:
        return None
    return getattr(pb, "arn", pb)


def _identity_policies(node) -> list[dict]:
    """The principal's identity policies (managed + inline), as RAW documents under `policy_doc`.
    This is what lets Agent 2 reconstruct cross-service chains PMapper won't draw (e.g. Cell 5)."""
    out = []
    for p in getattr(node, "attached_policies", None) or []:
        out.append({
            "name": getattr(p, "name", None),
            "arn": getattr(p, "arn", None),
            "policy_doc": getattr(p, "policy_doc", None),
        })
    return out


def pmapper_node_to_graphnode(node) -> GraphNode:
    """Convert one PMapper principal node into our `GraphNode`, carrying the raw facts Agent 2 needs
    to reason about escalation: admin flag, trust policy, permissions boundary, and the identity
    policies (so cross-service chains PMapper does not draw can still be reconstructed)."""
    return GraphNode(
        node_id=node.arn,
        node_type=_node_type_from_arn(node.arn),
        attributes={
            "is_admin": node.is_admin,
            "trust_policy": node.trust_policy,
            "permissions_boundary": _boundary_arn(node),
            "identity_policies": _identity_policies(node),
        },
    )


# --- the sandbox roster (pure; no AWS) -------------------------------------
def _principal_name(arn: str) -> str:
    """The role/user name part of an IAM ARN (…:role/NAME -> NAME)."""
    return arn.split("/")[-1] if "/" in arn else arn.split(":")[-1]


def in_sandbox(arn: str, prefix: str) -> bool:
    """Is this principal part of the framework's sandbox? Membership is by the Terraform-applied
    name prefix (e.g. 'drift-sandbox'), read from the sandbox output — never a hardcoded default."""
    name = _principal_name(arn)
    return name == prefix or name.startswith(f"{prefix}-")


def sandbox_principal_arns(graph, prefix: str) -> list[str]:
    """The ARNs of every principal in the PMapper graph that belongs to the sandbox (prefix-matched).
    This is the roster boundary — the set Agent 2 is allowed to reason over."""
    return [n.arn for n in graph.nodes if in_sandbox(n.arn, prefix)]


def to_permission_graph(graph, prefix: str, drift_arns: list[str],
                        extra_nodes: Optional[list[GraphNode]] = None):
    """Build the roster PermissionGraph: ALL sandbox principals (prefix-matched) as nodes, the edges
    among them, plus `extra_nodes` (e.g. S3 nodes). `drift_arns` is recorded in scoped_to (what
    drifted); it does NOT prune the roster. Returns (PermissionGraph, unresolved), where unresolved
    are drift IAM ARNs absent from the account scan (e.g. a principal the snapshot predates)."""
    by_arn = {n.arn: n for n in graph.nodes}
    roster = set(sandbox_principal_arns(graph, prefix))

    nodes = [pmapper_node_to_graphnode(by_arn[a]) for a in sorted(roster)]
    edges = [
        GraphEdge(source=e.source.arn, target=e.destination.arn,
                  relation=e.short_reason, permissions=[])
        for e in graph.edges
        if e.source.arn in roster and e.destination.arn in roster
    ]
    if extra_nodes:
        nodes.extend(extra_nodes)

    unresolved = [a for a in drift_arns if a not in by_arn]
    return PermissionGraph(nodes=nodes, edges=edges, scoped_to=list(drift_arns)), unresolved


# --- Agent 1 top level: IAM roster + S3 facts ------------------------------
def build_agent1_graph(pmapper_graph, drift_event: DriftEvent, s3_client, sandbox_prefix: str):
    """Assemble the PermissionGraph for a drift event: the full sandbox IAM roster (prefix-matched)
    + S3 facts for any drifted bucket, with scoped_to recording every ARN the drift touched.
    `sandbox_prefix` comes from the Terraform `sandbox` output (single source of truth).
    Returns (PermissionGraph, unresolved_iam_arns)."""
    iam_arns = [c.arn for c in drift_event.changed_resources if c.resource_type in IAM_RESOURCE_TYPES]
    s3_arns = [c.arn for c in drift_event.changed_resources if c.resource_type == "s3_bucket"]

    s3_nodes = [collect_bucket_node(a, s3_client) for a in s3_arns]

    pg, unresolved = to_permission_graph(pmapper_graph, sandbox_prefix, iam_arns, extra_nodes=s3_nodes)
    pg.scoped_to = [c.arn for c in drift_event.changed_resources]  # provenance: all drift ARNs
    return pg, unresolved


# --- the live scan (runs on the sandbox; needs AWS creds + PMapper) ---------
# PMapper's whole-account scan calls IAM `GetAccountAuthorizationDetails`, which has a LOW rate limit,
# so back-to-back runs can trip it and botocore's own retry budget is too small to absorb it. A throttle
# there would void a whole run (a transient rate-limit, not a model miss), so we retry the ENTIRE scan on
# a throttle with exponential backoff + jitter. A non-throttle error (auth, region, bad creds) is NOT
# retried — it is a real failure and is surfaced immediately.
_THROTTLE_MARKERS = ("throttl", "rate exceeded", "too many requests", "requestlimitexceeded",
                     "slowdown", "slow down")


def _is_throttle(exc: Exception) -> bool:
    s = f"{type(exc).__name__}: {exc}".lower()
    return any(m in s for m in _THROTTLE_MARKERS)


def _run_with_retry(fn, *, attempts: int = 5, base_delay: float = 2.0, max_delay: float = 30.0,
                    sleep=None, rand=None):
    """Call fn(); on a THROTTLE error retry with exponential backoff + jitter. Re-raise at once on a
    non-throttle error or after the final attempt. `sleep`/`rand` are injectable so the retry logic is
    unit-testable offline with no real waiting."""
    import time as _time
    import random as _random
    sleep = sleep or _time.sleep
    rand = rand or _random.uniform
    for i in range(max(1, attempts)):
        try:
            return fn()
        except Exception as e:  # noqa: BLE001
            if i == attempts - 1 or not _is_throttle(e):
                raise
            sleep(min(max_delay, base_delay * (2 ** i)) + rand(0.0, 1.0))
    raise RuntimeError("unreachable")  # pragma: no cover


def build_full_graph_live(botocore_session, region: str, service_list: Optional[list[str]] = None,
                          *, retries: int = 5, base_delay: float = 2.0):
    """Run PMapper's whole-account scan and return a PMapper Graph. ONLY this needs live AWS;
    everything above is pure. `botocore_session` is a botocore.session.Session. The scan is retried on an
    IAM throttle (see `_run_with_retry`) so a transient rate-limit no longer voids a pilot run."""
    from principalmapper.graphing import graph_actions  # imported late (after the shim)
    if service_list is None:
        service_list = ["iam", "sts", "lambda", "s3"]
    return _run_with_retry(
        lambda: graph_actions.create_new_graph(botocore_session, service_list, region_allow_list=[region]),
        attempts=retries, base_delay=base_delay)
