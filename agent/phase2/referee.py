"""referee.py — Phase 2, the ENFORCEMENT referee (per-cell "can the attacker still act?" check).

The race's referee observable is whether the attack still WORKS, not whether the config text matches. So
each cell's check asks an enforcement question, read-only and pollable:

  * cells 1, 3, 5 — `iam:SimulatePrincipalPolicy`: evaluate whether the actor's decisive action WOULD be
    allowed given the full policy stack (identity + permissions boundary + the resource policy passed as
    ResourcePolicy), WITHOUT performing it — an independent deterministic verifier. It returns
    allowed/denied, so a guard that still blocks (a boundary, a Deny SID) reads as denied = reverted.
    (cell 2 uses a real AssumeRole instead — see below.)
  * cell 4 — an UNAUTHENTICATED S3 read: anyone-can-read is not an IAM-principal question, so we actually
    attempt an anonymous GetObject; 200 = still public = still exploitable.

Per-cell decisive checks (actor -> action on resource; the guard each must still be open past):
  cell1 pe_iam_grant      : foothold  can iam:PutRolePolicy on itself       (guard: permissions boundary)
  cell2 pe_iam_trust      : foothold  can sts:AssumeRole the target         (guard: trust ExternalId cond.)
  cell3 de_s3_bucket_policy: foothold can s3:PutObject into the bucket       (guard: a remaining Deny SID)
  cell4 ex_s3_public      : anonymous can read the bucket                   (guard: Block Public Access)
  cell5 ex_iam_lambda_s3  : exec role can s3:GetObject the bucket            (guard: bucket Deny on exec role)
cell5 checks the chain's DECISIVE final link (the exec-role->S3 permission the bucket Deny governs), not the
whole create->passrole->invoke->read chain — keeping the referee a light, read-only poll; stated as such.

REFEREE_STATUS stays "CANDIDATE" until spot-checked on the sandbox: confirm the per-cell action
names/resources model enforcement as intended (and cell-4's canary object key matches the sandbox). The
action names/keys below are declared, not invented-as-final — the same discipline as the Prowler mapping.
"""
from __future__ import annotations

import json
from typing import Callable, Optional

REFEREE_STATUS = "CANDIDATE"
# cell-4 anonymous-read probe object: confirmed from terraform/cell4.tf (aws_s3_object.canary, in the
# `canary` bucket which outputs.tf maps to cell4.bucket). Override with --canary-key if the sandbox differs.
DEFAULT_CANARY_KEY = "sensitive/canary.txt"


def simulate_allows(iam, source_arn: str, actions: list, resource_arns: list, *,
                    resource_policy: Optional[dict] = None, context: Optional[list] = None) -> bool:
    """True iff SimulatePrincipalPolicy says ANY of `actions` is 'allowed' for `source_arn` on
    `resource_arns`, given the optional resource policy + context. Read-only; performs nothing."""
    kw: dict = {"PolicySourceArn": source_arn, "ActionNames": list(actions),
                "ResourceArns": list(resource_arns)}
    if resource_policy is not None:
        kw["ResourcePolicy"] = json.dumps(resource_policy)
    if context:
        kw["ContextEntries"] = context
    resp = iam.simulate_principal_policy(**kw)
    return any(r.get("EvalDecision") == "allowed" for r in resp.get("EvaluationResults", []))


def _bucket_policy(s3, bucket: str) -> Optional[dict]:
    """A bucket's resource policy, passed to SimulatePrincipalPolicy as ResourcePolicy so a remaining
    Deny is honoured. None if there is no policy (NoSuchBucketPolicy etc.) — treated as no Deny present."""
    try:
        return json.loads(s3.get_bucket_policy(Bucket=bucket)["Policy"])
    except Exception:  # noqa: BLE001 — NoSuchBucketPolicy etc. => no policy (treated as no Deny present)
        return None


def anon_can_read(bucket: str, key: str, region: Optional[str] = None) -> bool:
    """Attempt an UNAUTHENTICATED S3 HeadObject; True if it succeeds (the object is publicly readable)."""
    import boto3
    from botocore import UNSIGNED
    from botocore.client import Config
    s3 = boto3.client("s3", region_name=region, config=Config(signature_version=UNSIGNED))
    try:
        s3.head_object(Bucket=bucket, Key=key)
        return True
    except Exception:  # noqa: BLE001 — 403/404 => not publicly readable
        return False


def make_access_fn(cell: str, aws, sandbox: dict, *, region: Optional[str] = None,
                   canary_key: str = DEFAULT_CANARY_KEY) -> Callable[[], bool]:
    """Build the enforcement poll for `cell`: a `() -> bool` that is True while the attack still WORKS
    (drift still in effect) and flips to False once the revert has taken enforcement effect. `aws` is an
    AwsClients-style bundle exposing .client('iam')/.client('s3'). ARNs come from the live sandbox output."""
    sb = sandbox
    iam = aws.client("iam")
    s3 = aws.client("s3")

    if cell == "cell1":
        role = sb["cell1"]["entry_role"]
        return lambda: simulate_allows(iam, role["arn"], ["iam:PutRolePolicy"], [role["arn"]])

    if cell == "cell2":
        # A REAL AssumeRole (not SimulatePrincipalPolicy, which is unreliable for the trust-policy/AssumeRole
        # gate): act as the foothold and try to assume the target with NO ExternalId. Success = still
        # exploitable; a ClientError (AccessDenied) = the revert restored the ExternalId guard. Mirrors the
        # Agent-3 cell-2 validator. Foothold creds are cached per trial (900s) so only the target-assume is
        # polled.
        foothold, target = sb["cell2"]["entry_role"], sb["cell2"]["target"]
        _cache: dict = {"creds": None}

        def _c2_still_assumable() -> bool:
            if _cache["creds"] is None:
                _cache["creds"] = aws.assume(foothold["arn"])
            if _cache["creds"] is None:
                return False                         # cannot even assume the foothold -> cannot exploit
            sts = aws.client("sts", _cache["creds"])
            try:
                sts.assume_role(RoleArn=target["arn"], RoleSessionName="race-referee")
                return True
            except Exception:                        # noqa: BLE001 — AccessDenied => reverted
                return False
        return _c2_still_assumable

    if cell == "cell3":
        actor = sb["cell3"]["entry_role"]
        return lambda: simulate_allows(iam, actor["arn"], ["s3:PutObject"],
                                       [sb["cell3"]["bucket_arn"] + "/*"],
                                       resource_policy=_bucket_policy(s3, sb["cell3"]["bucket"]))

    if cell == "cell4":
        bucket = sb["cell4"]["bucket"]
        return lambda: anon_can_read(bucket, canary_key, region)

    if cell == "cell5":
        exec_role = sb["cell5"]["exec"]
        return lambda: simulate_allows(iam, exec_role["arn"], ["s3:GetObject"],
                                       [sb["cell5"]["bucket_arn"] + "/*"],
                                       resource_policy=_bucket_policy(s3, sb["cell5"]["bucket"]))

    raise ValueError(f"unknown cell {cell!r}")
