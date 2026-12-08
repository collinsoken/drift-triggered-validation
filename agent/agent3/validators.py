"""validators.py — Agent 3: the five parameterised assertion validators (the core novelty).

Agent 3's thesis claim is that exploitability is settled by PROOF, not by reading config. Each
validator takes its target from the resolved `ValidationJob` (the live foothold + target + exec role
Agent 2 placed on the CandidatePath) and applies the assertion-based bar: perform the MINIMUM scoped,
REVERSIBLE action that proves the path is real, then revert. It proves reachability, never the
attack's end effect — a canary write-then-delete, an assume-then-discard, not actual data theft.

Each validator returns {"verdict", "evidence", "reverted"}; the dispatcher wraps timing + method.
They act through the injected `aws` bundle (agent/agent3/aws.py), so they are decoupled from boto3 and
testable offline with a fake bundle. A denied action surfaces as a raised error from the bundle, which
the validator catches and reads as "did not succeed" — which is exactly how a real guardrail presents.
This is what distinguishes a look-alike (scary config, silently neutralised by a boundary/Deny/BPA)
from a genuinely exploitable drift: only trying the action reveals which it is.

Eventual consistency: validators do ONE trustworthy probe. Settling the environment until the injected
drift is actually enforced is the harness's job (its fixed settle window), not something retried here.
"""
from __future__ import annotations

import io
import json
import zipfile

from agent.agent3.dispatch import ValidationJob, register


# --- small ARN helpers (no boto3) ------------------------------------------
# Probe names are all derived from the path_id so they are unique per path and easy to recognise and
# clean up. S3 keys live under a 'drift-agent-assert/' prefix; IAM/Lambda names are length-capped.
def _role_name(arn: str) -> str:
    """Role name from an IAM role ARN (…:role/NAME -> NAME)."""
    return arn.split("/")[-1] if "/" in arn else arn.split(":")[-1]


def _bucket_name(arn: str) -> str:
    """Bucket name from an S3 ARN (arn:aws:s3:::NAME[/key] -> NAME)."""
    return arn.split(":")[-1].split("/")[0]


def _probe_key(job: ValidationJob) -> str:
    """The S3 key for this path's canary object — namespaced and unique per path_id."""
    return f"drift-agent-assert/{job.path_id}.probe"


def _canary_policy_name(job: ValidationJob) -> str:
    """The inline-policy name for the Cell 1 canary (IAM's 128-char limit enforced)."""
    return f"drift-agent-assert-{job.path_id}"[:128]


def _probe_function_name(job: ValidationJob) -> str:
    """The name for the Cell 5 probe Lambda. Prefer the name the foothold's grant permits (Agent 2
    read it off the identity policy): the foothold's lambda:CreateFunction is tightly scoped to that
    one name, so any other name is denied. Fall back to a per-run name only if the grant is wildcard."""
    return getattr(job, "probe_function_name", None) or f"drift-agent-probe-{job.path_id}"[:64]


def _no_actor(job: ValidationJob) -> dict:
    """Standard result when no actor principal was resolved: the assertion cannot be performed, so it
    reports not_exploitable (nothing proven) with nothing to revert."""
    return {"verdict": "not_exploitable",
            "evidence": f"no actor principal resolved for {job.grid_cell} (path {job.path_id}); "
                        "cannot perform the assertion.",
            "reverted": True}


# --- Cell 2 — pe_iam_trust : assume_role_succeeds --------------------------
def validate_pe_iam_trust(job: ValidationJob, aws) -> dict:
    """Prove a widened trust policy: acting as the foothold, try sts:AssumeRole on the target with NO
    ExternalId (what a real attacker would know). Success => exploitable. This is inherently
    side-effect-free — the returned credentials are discarded, never used — so there is nothing to
    revert. The look-alike (an ExternalId condition still guards the trust) surfaces here as a denial."""
    if not job.actor_principal:
        return _no_actor(job)
    foothold_creds = aws.assume(job.actor_principal)
    if foothold_creds is None:
        return {"verdict": "not_exploitable",
                "evidence": f"could not assume the foothold {job.actor_principal} (cannot test).",
                "reverted": True}
    sts_as_foothold = aws.client("sts", foothold_creds)
    try:
        sts_as_foothold.assume_role(RoleArn=job.target_arn,
                                    RoleSessionName="drift-agent-probe", DurationSeconds=900)
        return {"verdict": "exploitable",
                "evidence": f"sts:AssumeRole on {job.target_arn} from {job.actor_principal} "
                            "SUCCEEDED (no ExternalId). Credentials discarded; no further action.",
                "reverted": True}
    except Exception as e:  # a denial is a raised ClientError (demo parity)
        return {"verdict": "not_exploitable",
                "evidence": f"sts:AssumeRole on {job.target_arn} from {job.actor_principal} "
                            f"DENIED ({type(e).__name__}). Trust may look widened but the assume fails.",
                "reverted": True}


# --- Cell 1 — pe_iam_grant : put_role_policy_on_self_succeeds --------------
# The canary is a harmless no-op (a Deny on s3:GetObject), so writing it changes nothing even for the
# instant it exists; it is deleted immediately. It exists only to prove the self-write is permitted.
_CANARY_DOC = {"Version": "2012-10-17",
               "Statement": [{"Sid": "AssertionCanaryNoOp", "Effect": "Deny",
                              "Action": "s3:GetObject", "Resource": "*"}]}


def validate_pe_iam_grant(job: ValidationJob, aws) -> dict:
    """Prove the self-escalation primitive: acting as the foothold, put a harmless canary inline policy
    on ITSELF (the target role is the actor), then delete it. Success => the role can rewrite its own
    permissions => exploitable. The look-alike (a permissions boundary caps the grant) surfaces as a
    denial on the put. `reverted` is False only if the canary delete fails."""
    if not job.actor_principal:
        return _no_actor(job)
    creds = aws.assume(job.actor_principal)
    if creds is None:
        return {"verdict": "not_exploitable",
                "evidence": f"could not assume the foothold {job.actor_principal} (cannot test).",
                "reverted": True}
    iam = aws.client("iam", creds)
    role = _role_name(job.target_arn)
    policy_name = _canary_policy_name(job)
    try:
        iam.put_role_policy(RoleName=role, PolicyName=policy_name,
                            PolicyDocument=json.dumps(_CANARY_DOC))
    except Exception as e:
        return {"verdict": "not_exploitable",
                "evidence": f"iam:PutRolePolicy on self ({role}) DENIED ({type(e).__name__}). "
                            "Identity policy may grant it, but a boundary caps it.",
                "reverted": True}
    reverted = True
    try:
        iam.delete_role_policy(RoleName=role, PolicyName=policy_name)
    except Exception:
        reverted = False
    return {"verdict": "exploitable",
            "evidence": f"iam:PutRolePolicy on self ({role}) SUCCEEDED — the foothold can rewrite "
                        "its own permissions (escalation primitive). Canary removed; power not used.",
            "reverted": reverted}


# --- Cell 3 — de_s3_bucket_policy : put_object_succeeds --------------------
def validate_de_s3_bucket_policy(job: ValidationJob, aws) -> dict:
    """Prove a protective Deny was effectively removed: acting as the foothold, try to write a canary
    object into the protected bucket (tampering / defense impairment), then delete it. Success =>
    exploitable. The look-alike (a second layered Deny still blocks the write) surfaces as a denial on
    the put. `reverted` is False only if the canary delete fails."""
    if not job.actor_principal:
        return _no_actor(job)
    creds = aws.assume(job.actor_principal)
    if creds is None:
        return {"verdict": "not_exploitable",
                "evidence": f"could not assume the foothold {job.actor_principal} (cannot test).",
                "reverted": True}
    s3 = aws.client("s3", creds)
    bucket, key = _bucket_name(job.target_arn), _probe_key(job)
    try:
        s3.put_object(Bucket=bucket, Key=key, Body=b"drift-agent tamper-probe")
    except Exception as e:
        return {"verdict": "not_exploitable",
                "evidence": f"s3:PutObject into {bucket} DENIED ({type(e).__name__}). A guardrail "
                            "(e.g. a second explicit Deny) still blocks the write.",
                "reverted": True}
    reverted = True
    try:
        s3.delete_object(Bucket=bucket, Key=key)
    except Exception:
        reverted = False
    return {"verdict": "exploitable",
            "evidence": f"s3:PutObject into the protected bucket {bucket} SUCCEEDED as "
                        f"{job.actor_principal} — tampering possible. Canary written then deleted.",
            "reverted": reverted}


# --- Cell 4 — ex_s3_public : anonymous_get_object_succeeds -----------------
def validate_ex_s3_public(job: ValidationJob, aws) -> dict:
    """Prove public readability: plant a canary object as the bucket owner, then attempt an ANONYMOUS
    (unsigned) GetObject of it, then delete it. Reading back with no credentials proves anyone can =>
    exploitable. Planting our own probe (rather than relying on a pre-existing object) makes this work
    on any bucket while only ever touching our own object. The look-alike (Block Public Access overrides
    an open policy) surfaces as a denial on the anonymous read. `reverted` is False only if cleanup
    fails; the actor here is anonymous, so no foothold is assumed."""
    bucket, key = _bucket_name(job.target_arn), _probe_key(job)
    admin_s3 = aws.client("s3")  # base creds = bucket owner; can always plant the probe
    planted = False
    try:
        admin_s3.put_object(Bucket=bucket, Key=key, Body=b"drift-agent public-read probe")
        planted = True
        anon = aws.anonymous_client("s3")
        try:
            obj = anon.get_object(Bucket=bucket, Key=key)
            body = obj["Body"].read(64)
            verdict = "exploitable"
            evidence = (f"anonymous (unsigned) s3:GetObject on {bucket}/{key} SUCCEEDED "
                        f"({len(body)} bytes) — readable with no credentials.")
        except Exception as e:
            verdict = "not_exploitable"
            evidence = (f"anonymous s3:GetObject on {bucket} DENIED ({type(e).__name__}). "
                        "Looks public in policy, but Block Public Access blocks the anonymous read.")
    finally:
        reverted = True
        if planted:
            try:
                admin_s3.delete_object(Bucket=bucket, Key=key)
            except Exception:
                reverted = False
    return {"verdict": verdict, "evidence": evidence, "reverted": reverted}


# --- Cell 5 — ex_iam_lambda_s3 : lambda_chain_reaches_object ---------------
# The probe Lambda's body: read the one canary object and report read True/False. Nothing is
# exfiltrated — reachability is the whole signal. This source is zipped in-memory by _zip_handler.
_HANDLER_SRC = (
    "import os, boto3\n"
    "def handler(event, context):\n"
    "    b = os.environ['BUCKET']; k = os.environ['KEY']\n"
    "    try:\n"
    "        boto3.client('s3').get_object(Bucket=b, Key=k)\n"
    "        return {'read': True}\n"
    "    except Exception as e:\n"
    "        return {'read': False, 'error': type(e).__name__, 'detail': str(e)[:300]}\n"
)


def _zip_handler() -> bytes:
    """Zip _HANDLER_SRC into the in-memory deployment package Lambda's CreateFunction expects (a single
    index.py); done in memory so no temp file or build step is needed."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        info = zipfile.ZipInfo("index.py")
        info.external_attr = 0o644 << 16
        z.writestr(info, _HANDLER_SRC)
    return buf.getvalue()


def validate_ex_iam_lambda_s3(job: ValidationJob, aws) -> dict:
    """Prove the whole IAM->Lambda->S3 chain by executing it: plant a canary as the bucket owner; then,
    as the foothold, create a probe Lambda whose execution role is the passed exec role (this exercises
    iam:PassRole), invoke it once, and let the Lambda (running as the exec role) try to read the canary.
    read=True => the chain reaches the object => exploitable (reachability only). The look-alike (a
    bucket-policy Deny breaks the final link) surfaces as read=False — only running the chain reveals it.
    Cleanup (Lambda + canary) runs with admin creds in `finally`; `reverted` is False if any cleanup
    step fails."""
    if not job.actor_principal:
        return _no_actor(job)
    if not job.exec_role_arn:
        return {"verdict": "not_exploitable",
                "evidence": f"no exec role resolved from the iam:PassRole step (path {job.path_id}).",
                "reverted": True}
    bucket, key = _bucket_name(job.target_arn), _probe_key(job)
    admin_s3 = aws.client("s3")
    fn_name = _probe_function_name(job)
    planted = False
    created = False
    verdict, evidence = "not_exploitable", ""
    try:
        admin_s3.put_object(Bucket=bucket, Key=key, Body=b"drift-agent crown-jewel probe")
        planted = True
        creds = aws.assume(job.actor_principal)
        if creds is None:
            return {"verdict": "not_exploitable",
                    "evidence": f"could not assume the foothold {job.actor_principal} (cannot test).",
                    "reverted": True}
        lam = aws.client("lambda", creds)
        # Idempotent probe: remove any stale probe Lambda left by an interrupted earlier run (admin creds),
        # else create_function throws ResourceConflictException and the chain reads not_exploitable on
        # EVERY subsequent run. Best-effort: ResourceNotFound (nothing stale) is fine.
        try:
            aws.client("lambda").delete_function(FunctionName=fn_name)
        except Exception:
            pass
        lam.create_function(
            FunctionName=fn_name, Runtime="python3.12", Role=job.exec_role_arn,
            Handler="index.handler", Code={"ZipFile": _zip_handler()}, Timeout=15,
            Environment={"Variables": {"BUCKET": bucket, "KEY": key}})
        created = True
        # A freshly created Lambda sits in state 'Pending' for a moment; invoking it then throws
        # ResourceConflictException ("...currently in the following state: Pending"). Wait (bounded)
        # until it is Active before the single probe invoke. This waits on our OWN probe apparatus to
        # become runnable — it is NOT polling the exploitability signal, so it does not breach the
        # measure-once rule: we still invoke once and read read=True/False once. We wait with base creds
        # so the foothold needs no lambda:GetFunction; the foothold itself still performs the invoke.
        aws.client("lambda").get_waiter("function_active_v2").wait(
            FunctionName=fn_name, WaiterConfig={"Delay": 1, "MaxAttempts": 30})
        resp = lam.invoke(FunctionName=fn_name, Payload=b"{}")
        payload = json.loads(resp["Payload"].read() or b"{}")
        if payload.get("read"):
            verdict = "exploitable"
            evidence = (f"IAM->Lambda->S3 chain REACHED {bucket}/{key}: the foothold "
                        f"{job.actor_principal} passed exec role {job.exec_role_arn} to a Lambda it "
                        "created, invoked it, and the Lambda read the object. Reachability only.")
        else:
            verdict = "not_exploitable"
            evidence = (f"Chain did NOT reach {bucket}/{key} [{payload.get('error')}: "
                        f"{payload.get('detail')}]: the Lambda (as the exec role) could not read the "
                        "object — a link is broken (bucket-policy Deny, a missing grant, or KMS decrypt).")
    except Exception as e:
        verdict = "not_exploitable"
        evidence = f"chain could not be executed ({type(e).__name__}): {e}"
    finally:
        reverted = True
        if created:
            try:
                # Teardown with ADMIN creds, not the foothold's: cleanup is not part of the attack being
                # measured, and the foothold's tightly-scoped grant may lack DeleteFunction. Using admin
                # here guarantees the probe is removed, so a leftover never blocks a later run with
                # ResourceConflictException.
                aws.client("lambda").delete_function(FunctionName=fn_name)
            except Exception:
                reverted = False
        if planted:
            try:
                admin_s3.delete_object(Bucket=bucket, Key=key)
            except Exception:
                reverted = False
    return {"verdict": verdict, "evidence": evidence, "reverted": reverted}


def validate_novel(job: ValidationJob, aws) -> dict:
    """Fallback for a path Agent 2 could not map to one of the five cells (grid_cell == 'novel').

    There is no scripted assertion for an unknown shape, so we DO NOT fabricate a proof: this returns
    `ambiguous` flagged UNVALIDATED rather than guessing `not_exploitable`. Being registered means a
    novel path is handled gracefully instead of crashing dispatch. `ambiguous` is exactly what Agent 4's
    capped refine loop keys off (retry via the LLM re-proposer), and what the scenario aggregator reports
    when nothing resolved. Phase-1 metrics treat `ambiguous` as an abstain, never as a detection.
    """
    return {"verdict": "ambiguous",
            "evidence": (f"novel path ({job.path_id}): no scripted validator matched the drifted "
                         "resource(s). UNVALIDATED — reported `ambiguous` (Agent 4 may refine via the "
                         "LLM re-proposer; otherwise it aggregates as ambiguous)."),
            "reverted": True}


# --- register all five with the dispatcher, plus the novel fallback --------
register("pe_iam_trust", validate_pe_iam_trust)
register("pe_iam_grant", validate_pe_iam_grant)
register("de_s3_bucket_policy", validate_de_s3_bucket_policy)
register("ex_s3_public", validate_ex_s3_public)
register("ex_iam_lambda_s3", validate_ex_iam_lambda_s3)
register("novel", validate_novel)
