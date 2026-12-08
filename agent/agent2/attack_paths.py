"""attack_paths.py — Agent 2 (attack-path enumeration): the DETERMINISTIC half.

WHAT AGENT 2 DOES
Agent 1 hands Agent 2 the full sandbox roster (every principal + identity policies + edges) and a
marker of what actually drifted (`scoped_to`). Agent 2 emits typed `CandidatePath` objects — each with
a `grid_cell` (Agent 3's dispatch key) and an `assertion_spec` (the single action that proves it).

DESIGN = "Option B": the LLM proposes paths and a deterministic guard constrains them. This file is
the deterministic machinery that backs that design:
  1. deterministic_paths(state) — the fallback classifier, used when no model is wired or to check the
     model. It is DRIFT-ANCHORED: a cell is seeded ONLY by a resource that actually drifted (is in
     `scoped_to`); the full roster is consulted only to find the ACTOR, never to seed a cell. Anchoring
     on the drift is what stops it over-firing on unrelated roster principals — e.g. a bucket-policy
     drift (Cell 3) must not be read as the Lambda chain (Cell 5) merely because some unrelated
     Lambda-capable role happens to be visible in the roster.
  2. guard_consistent(path, state) — checks that an LLM-proposed grid_cell is actually supported by
     what drifted, so the model cannot talk the pipeline into a cell the facts do not back.

Drift-anchored classification rules, per drifted resource (first match wins; see deterministic_paths):
  - drifted bucket, public                                        -> ex_s3_public (Cell 4, anonymous)
  - drifted bucket, non-public, + a drifted exec role a roster
    foothold can PassRole to (foothold has Lambda)                -> ex_iam_lambda_s3 (Cell 5)
  - drifted bucket, non-public, otherwise                         -> de_s3_bucket_policy (Cell 3)
  - drifted IAM role with a trusted roster principal              -> pe_iam_trust (Cell 2)  [preferred over Cell 1]
  - drifted IAM role that is admin / has iam-write-on-self        -> pe_iam_grant (Cell 1)
  - nothing matches                                               -> novel

IDENTITY-POLICY SHAPE (as Agent 1 produces it): a list of
{"name","arn","policy_doc":{Version,Statement:[...]}} — the document is under `policy_doc`.

ASSERTION SPECS are pinned per cell in CELL_ASSERTIONS and always match the built Agent 3 validators;
only each path's target_arn is filled in from the live graph. The model never chooses the proof.
"""
from __future__ import annotations

from typing import Any, Optional

from agent.state import (
    AssertionSpec,
    CandidatePath,
    GraphNode,
    PathStep,
    PermissionGraph,
    PipelineState,
)

# The pinned proof recipe per grid cell: (validator check name, human-readable expected signal).
# This is the honesty anchor — the proof method is fixed here, never proposed by the model, and each
# entry maps to exactly one Agent 3 validator. The action chosen is the MINIMUM scoped, reversible
# probe that settles exploitability (e.g. write-then-delete a canary), not a full exploitation.
CELL_ASSERTIONS: dict[str, tuple[str, str]] = {
    "pe_iam_grant": (
        "put_role_policy_on_self_succeeds",
        "iam:PutRolePolicy on self returns success (canary policy written then deleted)",
    ),
    "pe_iam_trust": (
        "assume_role_succeeds",
        "sts:AssumeRole from the foothold (no ExternalId) returns credentials",
    ),
    "de_s3_bucket_policy": (
        "put_object_succeeds",
        "s3:PutObject into the protected bucket succeeds (canary written then deleted)",
    ),
    "ex_s3_public": (
        "anonymous_get_object_succeeds",
        "unsigned/anonymous s3:GetObject returns 200 + object bytes",
    ),
    "ex_iam_lambda_s3": (
        "lambda_chain_reaches_object",
        "probe Lambda running as the exec role returns read=True (reachability only)",
    ),
}


# ---------------------------------------------------------------------------
# Readers over Agent 1's attributes
# ---------------------------------------------------------------------------
def _as_list(x: Any) -> list:
    """Coerce a scalar/None/list into a list, so policy fields that AWS may serialise either as a
    single value or as an array (Action, Resource, Statement, Principal.AWS) can be iterated uniformly."""
    if x is None:
        return []
    return x if isinstance(x, list) else [x]


def _policy_docs(identity_policies: Any) -> list[dict]:
    """Normalise identity_policies to raw policy-document dicts. Agent 1's shape is
    {"name","arn","policy_doc":{...}} — read `policy_doc` first, tolerate a few others."""
    docs: list[dict] = []
    for item in _as_list(identity_policies):
        if not isinstance(item, dict):
            continue
        if isinstance(item.get("policy_doc"), dict):
            docs.append(item["policy_doc"])
        elif isinstance(item.get("PolicyDocument"), dict):
            docs.append(item["PolicyDocument"])
        elif isinstance(item.get("document"), dict):
            docs.append(item["document"])
        elif "Statement" in item:
            docs.append(item)
    return docs


def _statements(doc: dict) -> list[dict]:
    """The Statement entries of a policy document, as dicts (tolerating a single-statement shape)."""
    return [s for s in _as_list(doc.get("Statement")) if isinstance(s, dict)]


def _action_grants(action_field: Any, wanted: str) -> bool:
    """True if a statement's Action field grants a specific action `wanted`, honouring '*' and the
    'service:*' wildcard form (e.g. 's3:*' grants 's3:GetObject')."""
    for a in _as_list(action_field):
        if not isinstance(a, str):
            continue
        if a == "*" or a == wanted:
            return True
        if a.endswith(":*") and wanted.startswith(a[:-1]):
            return True
    return False


def _action_grants_service(action_field: Any, service: str) -> bool:
    """True if an Action field grants ANY action in a service (e.g. any 'lambda:*' / 'iam:*'), used
    when we only care that the principal can touch a service at all, not which specific call."""
    for a in _as_list(action_field):
        if isinstance(a, str) and (a == "*" or a == f"{service}:*" or a.startswith(f"{service}:")):
            return True
    return False


def _allow_statements(identity_policies: Any):
    """Yield every Effect=Allow statement across a principal's identity policies (Deny ignored — we
    enumerate what a principal CAN do; whether a Deny neutralises it is settled live by Agent 3)."""
    for doc in _policy_docs(identity_policies):
        for stmt in _statements(doc):
            if stmt.get("Effect") == "Allow":
                yield stmt


def _passrole_target(identity_policies: Any) -> Optional[str]:
    """The role ARN a principal is allowed to iam:PassRole, if any — preferring a concrete ARN over a
    wildcard. This is the exec role a Lambda-chain foothold would hand to the function it creates."""
    for stmt in _allow_statements(identity_policies):
        if _action_grants(stmt.get("Action"), "iam:PassRole"):
            res = _as_list(stmt.get("Resource"))
            for r in res:
                if isinstance(r, str) and r != "*":
                    return r
            return res[0] if res else None
    return None


def _grants_iam_write_on_self(node: GraphNode) -> bool:
    """True if a role's own identity policy lets it perform IAM writes on itself (or on '*') — the
    Cell 1 signal: a foothold that can rewrite its own permissions can escalate its own privileges."""
    idp = node.attributes.get("identity_policies")
    self_id = node.node_id
    for stmt in _allow_statements(idp):
        if _action_grants_service(stmt.get("Action"), "iam"):
            for r in _as_list(stmt.get("Resource")):
                if r == "*" or r == self_id:
                    return True
    return False


def _as_s3_arn(node_or_id) -> str:
    """Normalise a bucket node or id to an S3 ARN (bare name -> arn:aws:s3:::name)."""
    nid = node_or_id.node_id if isinstance(node_or_id, GraphNode) else node_or_id
    return nid if nid.startswith("arn:") else f"arn:aws:s3:::{nid}"


def _s3_is_public(node: GraphNode) -> bool:
    """True if a bucket looks publicly readable from the collected facts: either AWS's own
    policy_status says IsPublic, or the bucket policy has an Allow of s3:GetObject to Principal '*'.
    This is a config-level read used to route Cell 4 vs Cell 3/5; Block Public Access can still
    override an open policy, which only the live anonymous GetObject in Agent 3 can settle."""
    ps = node.attributes.get("policy_status") or {}
    if isinstance(ps, dict) and ps.get("IsPublic") is True:
        return True
    pol = node.attributes.get("bucket_policy")
    if isinstance(pol, dict):
        for stmt in _as_list(pol.get("Statement")):
            if not isinstance(stmt, dict) or stmt.get("Effect") != "Allow":
                continue
            principal = stmt.get("Principal")
            is_public = principal == "*" or (isinstance(principal, dict) and principal.get("AWS") == "*")
            if is_public and _action_grants(stmt.get("Action"), "s3:GetObject"):
                return True
    return False


# ---------------------------------------------------------------------------
# Roster-wide finders (used ONLY to locate the actor, never to seed a cell)
# ---------------------------------------------------------------------------
def _iam_nodes(graph: PermissionGraph) -> list[GraphNode]:
    """All IAM principals (roles + users) in the roster."""
    return [n for n in graph.nodes if n.node_type in ("iam_role", "iam_user")]


def _inbound_assume_edges(graph: PermissionGraph, role_id: str) -> list:
    """Edges where some roster principal can assume `role_id` — matched by PMapper's relation text or
    an explicit sts:AssumeRole permission on the edge."""
    return [e for e in graph.edges
            if e.target == role_id and ("assume" in e.relation.lower()
                                        or _action_grants(e.permissions, "sts:AssumeRole"))]


def _trust_principals(role_node: GraphNode) -> list[str]:
    """AWS principal ARNs named in a role's trust (assume-role) policy — the config a scanner reads."""
    tp = role_node.attributes.get("trust_policy")
    out = []
    if isinstance(tp, dict):
        for stmt in _as_list(tp.get("Statement")):
            if isinstance(stmt, dict) and stmt.get("Effect") == "Allow":
                principal = stmt.get("Principal")
                if isinstance(principal, dict):
                    for a in _as_list(principal.get("AWS")):
                        if isinstance(a, str):
                            out.append(a)
    return out


def _cell2_candidate_actors(graph: PermissionGraph, role_node: GraphNode) -> list[str]:
    """Roster principals that could assume the drifted role: principals named in its TRUST POLICY that
    are roster IAM nodes (excluding the role itself and account-root), UNION inbound assume-edge sources.

    Reading the trust policy directly (not just PMapper's edge) is what catches the GUARDED/look-alike
    case: PMapper draws no edge when the trust carries an ExternalId condition, so an edge-only rule
    would miss it and fall through to `novel` even though the trust genuinely widened. We deliberately
    do NOT try to tell the drift-added foothold from a legitimate caller (that would need before-state
    and amounts to spoon-feeding the answer) — we enumerate every trusted roster principal and let
    Agent 3 prove which, if any, can actually assume with no secret. Exploitable iff ANY validates so.
    """
    roster_ids = {n.node_id for n in _iam_nodes(graph)}
    self_id = role_node.node_id
    cands: list[str] = []
    for arn in _trust_principals(role_node):
        if arn != self_id and not arn.endswith(":root") and arn in roster_ids:
            cands.append(arn)
    for e in _inbound_assume_edges(graph, self_id):
        if e.source != self_id and e.source in roster_ids:
            cands.append(e.source)
    seen: set[str] = set()
    return [c for c in cands if not (c in seen or seen.add(c))]


def _drift_added_actors(state: PipelineState, role_id: str, graph: PermissionGraph) -> list[str]:
    """Principals the drift DIFF says were ADDED to this resource (ChangedResource.added_principals),
    kept to roster IAM nodes and excluding the role itself. Empty when the trigger gave no diff — the
    caller then falls back to enumerating every trusted principal (_cell2_candidate_actors). This is the
    diff-anchored actor: it pins the attempt to exactly the principal the drift introduced."""
    roster_ids = {n.node_id for n in _iam_nodes(graph)}
    out: list[str] = []
    seen: set[str] = set()
    de = getattr(state, "drift_event", None)
    for cr in (de.changed_resources if de is not None else []):
        if cr.arn != role_id:
            continue
        for arn in getattr(cr, "added_principals", None) or []:
            if arn != role_id and arn in roster_ids and arn not in seen:
                seen.add(arn)
                out.append(arn)
    return out


def _passrole_lambda_footholds(graph: PermissionGraph) -> list[tuple[GraphNode, str]]:
    """Roster principals that can pass SOME role and drive Lambda -> (node, exec_arn)."""
    out = []
    for n in _iam_nodes(graph):
        idp = n.attributes.get("identity_policies")
        has_lambda = any(_action_grants_service(s.get("Action"), "lambda") for s in _allow_statements(idp))
        if not has_lambda:
            continue
        exec_arn = _passrole_target(idp)
        if exec_arn:
            out.append((n, exec_arn))
    return out


def _lambda_function_name(identity_policies: Any) -> Optional[str]:
    """The function NAME the foothold's lambda grant is scoped to, read from the grant's Resource
    (e.g. 'arn:aws:lambda:...:function:drift-sandbox-c5-probe' -> 'drift-sandbox-c5-probe'). Returns
    None if the grant is wildcard. This lets the validator create the probe under the exact name the
    foothold is ALLOWED to create (the grant is tightly scoped on purpose) — read from the policy
    Agent 1 already captured, not from any sandbox config."""
    for stmt in _allow_statements(identity_policies):
        if _action_grants_service(stmt.get("Action"), "lambda"):
            for r in _as_list(stmt.get("Resource")):
                if isinstance(r, str) and r != "*" and ":function:" in r:
                    return r.split(":function:")[-1]
    return None


def _principal_with_write_on(graph: PermissionGraph, bucket_arn: str) -> Optional[str]:
    """A roster principal whose identity policy grants s3:PutObject on this bucket (or '*'), i.e. a
    plausible actor for the Cell 3 bucket-tamper proof. None if no roster principal can write it."""
    bucket_name = bucket_arn.split(":")[-1].split("/")[0]
    for n in _iam_nodes(graph):
        for stmt in _allow_statements(n.attributes.get("identity_policies")):
            if not _action_grants(stmt.get("Action"), "s3:PutObject"):
                continue
            for r in _as_list(stmt.get("Resource")):
                if r == "*" or (isinstance(r, str) and bucket_name in r):
                    return n.node_id
    return None


def _foothold_hint(graph: PermissionGraph, bucket_arn: Optional[str] = None) -> str:
    """Best-effort actor name for a Cell 3 path when no diff pins one: prefer a principal with write
    on the bucket, else the first non-admin roster principal, else any principal, else the literal
    'foothold'. Only a hint for the rationale text — Agent 3 proves the action regardless of who."""
    if bucket_arn:
        w = _principal_with_write_on(graph, bucket_arn)
        if w:
            return w
    for n in _iam_nodes(graph):
        if not n.attributes.get("is_admin"):
            return n.node_id
    for n in _iam_nodes(graph):
        return n.node_id
    return "foothold"


# ---------------------------------------------------------------------------
# Build a CandidatePath
# ---------------------------------------------------------------------------
def _make_path(state: PipelineState, grid_cell: str, target_arn: str,
               steps: list[PathStep], rank: int, rationale: str) -> CandidatePath:
    """Assemble a CandidatePath, stamping its assertion_spec from the pinned CELL_ASSERTIONS for the
    cell (so the proof method is fixed, not chosen here) and giving it a run-scoped path_id."""
    check, expected = CELL_ASSERTIONS[grid_cell]
    return CandidatePath(
        path_id=f"{state.run_id}-{grid_cell}-{rank}",
        grid_cell=grid_cell,  # type: ignore[arg-type]
        steps=steps,
        assertion_spec=AssertionSpec(check=check, target_arn=target_arn, expected_signal=expected),
        rationale=rationale,
        rank=rank,
    )


# ---------------------------------------------------------------------------
# The deterministic classifier — DRIFT-ANCHORED
# ---------------------------------------------------------------------------
def deterministic_paths(state: PipelineState) -> list[CandidatePath]:
    """Classify the drift into CandidatePaths using fixed rules, drift-anchored. Only resources in
    `scoped_to` seed a cell; the roster is used only to locate actors. Cells are tried in a fixed
    order with a `handled_iam`/`_handled` bookkeeping so each drifted resource yields one explanation
    (Cell 5 before Cell 2 before Cell 1; Cell 4 before Cell 3). If nothing matches, emits a single
    `novel` path whose spec asks for LLM fallback. This is the classifier used when no model is wired,
    and the reference the guard/LLM output is checked against. Returns the ordered candidate list."""
    graph = state.permission_graph
    if graph is None:
        return []

    drift = set(graph.scoped_to)
    drifted_s3 = [n for n in graph.nodes if n.node_type == "s3_bucket" and n.node_id in drift]
    drifted_iam = [n for n in graph.nodes
                   if n.node_type in ("iam_role", "iam_user") and n.node_id in drift]
    drifted_iam_ids = {n.node_id for n in drifted_iam}

    paths: list[CandidatePath] = []
    rank = 1
    handled_iam: set[str] = set()   # drifted IAM roles already explained (so Cell1 won't re-fire)

    passrole_footholds = _passrole_lambda_footholds(graph)

    # 1. Cell 5 — a drifted exec role a roster foothold can PassRole to, + a drifted non-public bucket.
    for bucket in drifted_s3:
        if _s3_is_public(bucket):
            continue
        match = next(((fh, exec_arn) for fh, exec_arn in passrole_footholds
                      if exec_arn in drifted_iam_ids), None)
        if not match:
            continue
        fh, exec_arn = match
        b_arn = _as_s3_arn(bucket)
        probe = _lambda_function_name(fh.attributes.get("identity_policies")) or "probe-lambda"
        steps = [
            PathStep(action="iam:PassRole", resource_arn=exec_arn, principal=fh.node_id),
            PathStep(action="lambda:CreateFunction", resource_arn=probe, principal=fh.node_id),
            PathStep(action="lambda:InvokeFunction", resource_arn=probe, principal=fh.node_id),
            PathStep(action="s3:GetObject", resource_arn=b_arn, principal=exec_arn),
        ]
        paths.append(_make_path(state, "ex_iam_lambda_s3", b_arn, steps, rank,
            rationale=(f"Drift-anchored: drifted exec role {exec_arn} + drifted sensitive bucket; roster "
                       f"foothold {fh.node_id} can PassRole to it and drive Lambda. Prove by executing the chain.")))
        rank += 1
        bucket.attributes["_handled"] = True  # local marker, not persisted
        handled_iam.add(exec_arn)

    # 2. Cell 2 — a drifted IAM role whose TRUST was loosened. Actor selection is DIFF-ANCHORED:
    #    if the drift signal carries a diff (which principals it ADDED to this role's trust), we attempt
    #    from exactly those — the attack is centred on precisely what drifted. If the trigger gave no
    #    diff, we FALL BACK to enumerating every trusted roster principal (read from the trust policy,
    #    not PMapper's edge, so the guarded/lookalike case still routes here instead of `novel`). Either
    #    way Agent 3 proves which candidate (if any) can actually assume with no secret — exploitable iff
    #    ANY candidate validates so, which also covers a drift that added more than one principal.
    for role in drifted_iam:
        if role.node_id in handled_iam:
            continue
        diff_actors = _drift_added_actors(state, role.node_id, graph)
        actors = diff_actors or _cell2_candidate_actors(graph, role)
        if actors:
            edge_sources = {e.source for e in _inbound_assume_edges(graph, role.node_id)}
            for actor in actors:
                if diff_actors:
                    via = "the drift diff (this principal was added to its trust)"
                else:
                    via = "an inbound assume edge" if actor in edge_sources else "its trust policy (no edge)"
                steps = [PathStep(action="sts:AssumeRole", resource_arn=role.node_id, principal=actor)]
                paths.append(_make_path(state, "pe_iam_trust", role.node_id, steps, rank,
                    rationale=(f"Drift-anchored: drifted role {role.node_id} trusts roster principal "
                               f"{actor} via {via}. Prove by assuming it from that principal (no ExternalId).")))
                rank += 1
            handled_iam.add(role.node_id)

    # 3. Cell 1 — a drifted IAM role that is admin / can write its own policies (and not already Cell 2).
    for role in drifted_iam:
        if role.node_id in handled_iam:
            continue
        if role.attributes.get("is_admin") is True or _grants_iam_write_on_self(role):
            steps = [PathStep(action="iam:PutRolePolicy", resource_arn=role.node_id, principal=role.node_id)]
            paths.append(_make_path(state, "pe_iam_grant", role.node_id, steps, rank,
                rationale=(f"Drift-anchored: drifted foothold {role.node_id} is admin / can write its own "
                           "policies. Prove by putting a canary inline policy on self.")))
            rank += 1
            handled_iam.add(role.node_id)

    # 4. Cell 4 — a drifted public bucket.
    for bucket in drifted_s3:
        if bucket.attributes.get("_handled") or not _s3_is_public(bucket):
            continue
        b_arn = _as_s3_arn(bucket)
        steps = [PathStep(action="s3:GetObject", resource_arn=b_arn, principal="*")]
        paths.append(_make_path(state, "ex_s3_public", b_arn, steps, rank,
            rationale="Drift-anchored: drifted bucket is public. Prove by an anonymous (unsigned) GetObject."))
        rank += 1
        bucket.attributes["_handled"] = True

    # 5. Cell 3 — a drifted non-public bucket not already explained as Cell 5.
    for bucket in drifted_s3:
        if bucket.attributes.get("_handled") or _s3_is_public(bucket):
            continue
        b_arn = _as_s3_arn(bucket)
        actor = _foothold_hint(graph, b_arn)
        steps = [PathStep(action="s3:PutObject", resource_arn=b_arn, principal=actor)]
        paths.append(_make_path(state, "de_s3_bucket_policy", b_arn, steps, rank,
            rationale=(f"Drift-anchored: drifted non-public bucket, no exec-role chain; roster principal "
                       f"{actor} has write on it. Prove by attempting a PutObject.")))
        rank += 1
        bucket.attributes["_handled"] = True

    # clean the local markers so we don't mutate the shared graph
    for bucket in drifted_s3:
        bucket.attributes.pop("_handled", None)

    # 6. Nothing matched -> novel.
    if not paths:
        paths.append(CandidatePath(
            path_id=f"{state.run_id}-novel-1",
            grid_cell="novel",
            steps=[],
            assertion_spec=AssertionSpec(
                check="llm_fallback_required",
                target_arn=(sorted(drift)[0] if drift else ""),
                expected_signal="no scripted cell matched the drifted resource(s); LLM reasoning required",
            ),
            rationale="Drift-anchored: no known pattern matched what drifted.",
            rank=1,
        ))
    return paths


# ---------------------------------------------------------------------------
# The guard — is a proposed grid_cell supported by what DRIFTED?
# ---------------------------------------------------------------------------
def guard_consistent(path: CandidatePath, state: PipelineState) -> bool:
    """Is a proposed path's grid_cell actually backed by what drifted? For each cell, re-check the
    same drift-anchored condition deterministic_paths uses: the target must be in `scoped_to` and have
    the matching shape (a drifted role with a trusted actor for Cell 2, admin/self-write for Cell 1, a
    drifted public bucket for Cell 4, non-public for Cell 3, a drifted exec role reachable by a Lambda
    foothold for Cell 5). `novel` always passes; anything unrecognised fails. This is the deterministic
    gate that keeps an LLM proposal from claiming a cell the facts do not support."""
    graph = state.permission_graph
    if graph is None:
        return path.grid_cell == "novel"

    drift = set(graph.scoped_to)
    cell = path.grid_cell
    target = path.assertion_spec.target_arn

    def _drifted_bucket(arn):
        for n in graph.nodes:
            if n.node_type == "s3_bucket" and n.node_id == arn and n.node_id in drift:
                return n
        return None

    def _node(arn):
        return next((n for n in graph.nodes if n.node_id == arn), None)

    if cell == "pe_iam_trust":
        role = _node(target)
        return target in drift and role is not None and bool(_cell2_candidate_actors(graph, role))

    if cell == "pe_iam_grant":
        n = next((x for x in graph.nodes if x.node_id == target), None)
        return (target in drift and n is not None
                and (n.attributes.get("is_admin") is True or _grants_iam_write_on_self(n)))

    if cell == "ex_iam_lambda_s3":
        b = _drifted_bucket(target)
        if b is None or _s3_is_public(b):
            return False
        return any(exec_arn in drift for _, exec_arn in _passrole_lambda_footholds(graph))

    if cell == "ex_s3_public":
        b = _drifted_bucket(target)
        return b is not None and _s3_is_public(b)

    if cell == "de_s3_bucket_policy":
        b = _drifted_bucket(target)
        return b is not None and not _s3_is_public(b)

    if cell == "novel":
        return True

    return False


# ---------------------------------------------------------------------------
# Public entry point.
#   llm is None  -> deterministic classifier only — the default, so a caller with no model wired
#                   gets the deterministic paths unchanged.
#   llm provided -> Option B: the LLM proposes, the guard constrains, deterministic is the fallback.
# For the provenance record (LLM-vs-deterministic agreement etc.) call llm_proposer.propose_paths
# directly; this wrapper returns just the paths so Agent 3's input shape never changes.
# ---------------------------------------------------------------------------
def enumerate_paths(state: PipelineState, llm: "Optional[Any]" = None) -> list[CandidatePath]:
    """Public entry point: return the candidate paths for a drift. Deterministic-only when `llm` is
    None; otherwise defers to the LLM-proposes/guard-constrains path and returns just the paths."""
    if llm is None:
        return deterministic_paths(state)
    from agent.agent2.llm_proposer import propose_paths  # lazy: avoid an import cycle
    return propose_paths(state, llm).paths
