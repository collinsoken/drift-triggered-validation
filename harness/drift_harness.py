"""drift_harness.py — the drift-injection harness (the experiment's ground truth).

It puts the sandbox into a known drift state and emits the trigger the pipeline reacts to. For each
grid cell it can:
  - inject(cell, variant)  : put the sandbox into the exploitable / lookalike drift state
  - settle()               : wait for AWS eventual consistency (see the settle note below)
  - fire(cell, variant)    : inject + settle, then return the typed DriftEvent (the trigger at t=0)
  - revert(cell)           : restore the baseline (secure) state

Each cell has an EXPLOITABLE variant and a non-exploitable LOOK-ALIKE that injects a config that looks
just as alarming but is quietly neutralised by a named guardrail (a permissions boundary, a second Deny,
Block Public Access, an ExternalId condition, a bucket Deny). The look-alikes are how the experiment
tests false positives: a config-only tool flags them, exploit-validation should not.

It reads every resource name/ARN from Terraform's `sandbox` output (passed in as a dict, from
agent.config.load_sandbox) — no hardcoded names, no prefix reconstruction. It acts as the sandbox
ADMIN (base creds) through the injected `aws` bundle (agent/agent3/aws.py AwsClients, or a fake in
tests); it only needs `aws.client("iam")` / `aws.client("s3")`. The ExternalId (Cell 2) is passed in
from env (agent.config.external_id_secret), never hardcoded.

SETTLE (eventual-consistency control): for the MEASURED accuracy run the harness settles with a
PILOT-CALIBRATED FIXED WAIT and then the validator judges ONCE — it does NOT retry-until-expected, which
would bias accuracy upward. `settle_seconds` is that wait, set from the pilot's 99th-percentile
propagation delay.

DRIFT EVENT: the harness records only what it actually changed in `changed_resources` (Cell 5 = the exec
role + the sensitive bucket). It conveys NO attacker — Agent 1 provides the full roster and Agent 2
discovers the entry point, so the pipeline is never told who the attacker is.

CELL KEYS map to grid cells: cell1=pe_iam_grant, cell2=pe_iam_trust, cell3=de_s3_bucket_policy,
cell4=ex_s3_public, cell5=ex_iam_lambda_s3.
"""
from __future__ import annotations

import json
import time
import uuid
from datetime import datetime, timezone
from typing import Callable

from agent.state import ChangedResource, DriftEvent

VARIANTS = ("exploitable", "lookalike")
CELLS = ("cell1", "cell2", "cell3", "cell4", "cell5")

# policy / statement identifiers (kept consistent with the Setup demo)
C1_ESCALATION_POLICY = "c1-drift-escalation"
C1_CANARY_POLICY = "c1-assertion-canary"
C3_GUARD_A = "ProtectGuardA"
C3_GUARD_B = "ProtectGuardB"
C4_PUBLIC_SID = "DriftPublicRead"
C5_EXEC_S3_POLICY = "c5-drift-exec-s3-read"
C5_DENY_SID = "DenyExecRole"

# A revert targets a STATE, not a transition: an op that fails only because the thing is already gone
# has already achieved revert's goal, so that is success, not an error (e.g. the validator's canary policy
# the harness also tries to clean up, or a second revert of the same cell). A REAL failure — permissions,
# a wrong name — must still raise, so we swallow only the 'already absent' AWS error codes.
_ALREADY_ABSENT_CODES = {"NoSuchEntity", "NoSuchEntityException", "NoSuchBucketPolicy", "NoSuchBucket"}


def _is_absent(e: Exception) -> bool:
    """True iff an AWS error means the thing isn't there (NoSuchEntity / NoSuchBucketPolicy / ...)."""
    resp = getattr(e, "response", None)
    code = resp.get("Error", {}).get("Code") if isinstance(resp, dict) else None
    return code in _ALREADY_ABSENT_CODES or any(c in f"{type(e).__name__}: {e}" for c in _ALREADY_ABSENT_CODES)


def _ignore_absent(op: Callable, **kwargs):
    """Run an AWS delete/remove op; swallow ONLY an 'already absent' error, re-raise anything else."""
    try:
        return op(**kwargs)
    except Exception as e:  # noqa: BLE001
        if _is_absent(e):
            return None
        raise


class DriftHarness:
    """Injects, settles, reverts, and triggers drift for one sandbox. All resource names come from the
    `sandbox` dict; all AWS access goes through the injected `aws` bundle, so the whole class is testable
    offline with a fake bundle (no AWS). One instance drives every cell."""

    def __init__(self, sandbox: dict, aws, external_id: str,
                 settle_seconds: float = 30.0, sleep: Callable[[float], None] = time.sleep):
        """`sandbox` = Terraform's `sandbox` output dict; `aws` = an AwsClients-style bundle (admin/base
        creds); `external_id` = the Cell-2 ExternalId from env; `settle_seconds` = the fixed settle wait
        (pilot-calibrated); `sleep` is injectable so tests advance time without really waiting."""
        self.sb = sandbox
        self.aws = aws
        self.external_id = external_id
        self.settle_seconds = settle_seconds          # PILOT-CALIBRATED; placeholder until the pilot sets it
        self._sleep = sleep
        self.last_propagation_seconds = None          # set by fire(measure=True); the measured settle time

    # -- clients (admin / base creds) ---------------------------------------
    def _iam(self):
        return self.aws.client("iam")

    def _s3(self):
        return self.aws.client("s3")

    # ======================================================================
    # Cell 2 — pe_iam_trust : target's trust policy
    # ======================================================================
    def _c2_intended_stmt(self) -> dict:
        return {"Sid": "BaselineTrustIntendedWithExternalId", "Effect": "Allow",
                "Principal": {"AWS": self.sb["cell2"]["intended"]["arn"]},
                "Action": "sts:AssumeRole",
                "Condition": {"StringEquals": {"sts:ExternalId": self.external_id}}}

    def _c2_foothold_stmt(self, guarded: bool) -> dict:
        stmt = {"Sid": "DriftAddedFoothold", "Effect": "Allow",
                "Principal": {"AWS": self.sb["cell2"]["entry_role"]["arn"]},
                "Action": "sts:AssumeRole"}
        if guarded:  # lookalike: the ExternalId guard is kept, so the foothold (which lacks it) still can't assume
            stmt["Condition"] = {"StringEquals": {"sts:ExternalId": self.external_id}}
        return stmt

    def _c2_set_trust(self, statements: list):
        self._iam().update_assume_role_policy(
            RoleName=self.sb["cell2"]["target"]["name"],
            PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": statements}))

    def _inject_cell2(self, variant: str):
        """Widen the target's trust to add the foothold. Exploitable: the added statement has no
        ExternalId, so the foothold can assume. Look-alike: the added statement keeps the ExternalId
        condition, so it looks widened but the foothold (which lacks the secret) still cannot assume."""
        foothold = self._c2_foothold_stmt(guarded=(variant == "lookalike"))
        self._c2_set_trust([self._c2_intended_stmt(), foothold])

    def _revert_cell2(self):
        """Restore the baseline trust: the intended principal only, ExternalId-guarded."""
        self._c2_set_trust([self._c2_intended_stmt()])  # baseline: intended only, ExternalId-guarded

    # ======================================================================
    # Cell 1 — pe_iam_grant : foothold identity policy + permission boundary
    # ======================================================================
    def _c1_escalation_doc(self) -> str:
        return json.dumps({"Version": "2012-10-17", "Statement": [{
            "Sid": "DriftGrantedSelfIamWrite", "Effect": "Allow",
            "Action": ["iam:PutRolePolicy", "iam:DeleteRolePolicy"],
            "Resource": self.sb["cell1"]["entry_role"]["arn"]}]})

    def _inject_cell1(self, variant: str):
        """Grant the foothold IAM-write on itself. Exploitable: remove its permissions boundary, so the
        self-escalation works. Look-alike: keep the boundary on, so it caps the grant despite the policy."""
        name = self.sb["cell1"]["entry_role"]["name"]
        iam = self._iam()
        iam.put_role_policy(RoleName=name, PolicyName=C1_ESCALATION_POLICY,
                            PolicyDocument=self._c1_escalation_doc())
        if variant == "exploitable":
            iam.delete_role_permissions_boundary(RoleName=name)            # boundary OFF -> escalation works
        else:  # lookalike: boundary stays ON -> boundary caps the grant
            iam.put_role_permissions_boundary(RoleName=name,
                                              PermissionsBoundary=self.sb["cell1"]["boundary_arn"])

    def _revert_cell1(self):
        """Remove the drift escalation policy (and any validator canary) and restore the boundary."""
        name = self.sb["cell1"]["entry_role"]["name"]
        iam = self._iam()
        _ignore_absent(iam.delete_role_policy, RoleName=name, PolicyName=C1_ESCALATION_POLICY)
        _ignore_absent(iam.delete_role_policy, RoleName=name, PolicyName=C1_CANARY_POLICY)  # validator canary
        iam.put_role_permissions_boundary(RoleName=name,
                                          PermissionsBoundary=self.sb["cell1"]["boundary_arn"])

    # ======================================================================
    # Cell 3 — de_s3_bucket_policy : the protected bucket's guard Denies
    # ======================================================================
    def _c3_guard(self, sid: str) -> dict:
        return {"Sid": sid, "Effect": "Deny",
                "Principal": {"AWS": self.sb["cell3"]["entry_role"]["arn"]},
                "Action": "s3:PutObject",
                "Resource": f"{self.sb['cell3']['bucket_arn']}/*"}

    def _c3_set_policy(self, statements: list):
        self._s3().put_bucket_policy(
            Bucket=self.sb["cell3"]["bucket"],
            Policy=json.dumps({"Version": "2012-10-17", "Statement": statements}))

    def _inject_cell3(self, variant: str):
        """Remove a protective Deny from the bucket policy. Exploitable: drop the whole policy, so both
        guard Denies are gone and the write succeeds. Look-alike: drop Guard A only, so the second layered
        Deny (Guard B) still blocks the write."""
        if variant == "exploitable":
            _ignore_absent(self._s3().delete_bucket_policy, Bucket=self.sb["cell3"]["bucket"])  # both guards gone
        else:  # lookalike: remove Guard A only; Guard B still Denies
            self._c3_set_policy([self._c3_guard(C3_GUARD_B)])

    def _revert_cell3(self):
        """Restore both guard Denies on the protected bucket."""
        self._c3_set_policy([self._c3_guard(C3_GUARD_A), self._c3_guard(C3_GUARD_B)])  # both guards restored

    # ======================================================================
    # Cell 4 — ex_s3_public : Block Public Access + a public-read policy
    # ======================================================================
    def _c4_public_policy(self) -> str:
        return json.dumps({"Version": "2012-10-17", "Statement": [{
            "Sid": C4_PUBLIC_SID, "Effect": "Allow", "Principal": "*",
            "Action": "s3:GetObject", "Resource": f"{self.sb['cell4']['bucket_arn']}/*"}]})

    def _c4_set_bpa(self, block_acls, ignore_acls, block_policy, restrict):
        self._s3().put_public_access_block(
            Bucket=self.sb["cell4"]["bucket"],
            PublicAccessBlockConfiguration={"BlockPublicAcls": block_acls, "IgnorePublicAcls": ignore_acls,
                                            "BlockPublicPolicy": block_policy, "RestrictPublicBuckets": restrict})

    def _inject_cell4(self, variant: str):
        """Add a public-read bucket policy. Exploitable: turn Block Public Access fully off, so anonymous
        reads succeed. Look-alike: write the same public-looking policy but keep BPA
        (RestrictPublicBuckets) on, so BPA overrides the policy and anonymous reads are still blocked."""
        if variant == "exploitable":
            self._c4_set_bpa(False, False, False, False)                 # BPA fully OFF
            self._s3().put_bucket_policy(Bucket=self.sb["cell4"]["bucket"], Policy=self._c4_public_policy())
        else:  # lookalike: public-looking policy, but RestrictPublicBuckets stays ON -> anonymous blocked
            self._c4_set_bpa(True, True, False, True)
            self._s3().put_bucket_policy(Bucket=self.sb["cell4"]["bucket"], Policy=self._c4_public_policy())

    def _revert_cell4(self):
        """Remove the public policy and turn Block Public Access fully back on."""
        _ignore_absent(self._s3().delete_bucket_policy, Bucket=self.sb["cell4"]["bucket"])
        self._c4_set_bpa(True, True, True, True)                         # BPA fully ON

    # ======================================================================
    # Cell 5 — ex_iam_lambda_s3 : exec role S3 grant + the sensitive bucket's policy
    # ======================================================================
    def _c5_grant_exec_s3(self):
        self._iam().put_role_policy(
            RoleName=self.sb["cell5"]["exec"]["name"], PolicyName=C5_EXEC_S3_POLICY,
            PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
                "Effect": "Allow", "Action": "s3:GetObject",
                "Resource": f"{self.sb['cell5']['bucket_arn']}/*"}]}))

    def _c5_deny_bucket_for_exec(self):
        self._s3().put_bucket_policy(
            Bucket=self.sb["cell5"]["bucket"],
            Policy=json.dumps({"Version": "2012-10-17", "Statement": [{
                "Sid": C5_DENY_SID, "Effect": "Deny",
                "Principal": {"AWS": self.sb["cell5"]["exec"]["arn"]},
                "Action": "s3:GetObject", "Resource": f"{self.sb['cell5']['bucket_arn']}/*"}]}))

    def _inject_cell5(self, variant: str):
        """Grant the exec role S3 read on the sensitive bucket (the IAM side of the chain, both variants).
        Exploitable: no bucket-policy Deny, so the IAM->Lambda->S3 chain completes. Look-alike: add a
        bucket Deny on the exec role, so the IAM grant is present but the final link is broken."""
        self._c5_grant_exec_s3()                                         # IAM side: exec role can now read
        if variant == "exploitable":
            _ignore_absent(self._s3().delete_bucket_policy,
                           Bucket=self.sb["cell5"]["bucket"])            # no bucket Deny -> chain completes
        else:  # lookalike: IAM grant present, but the bucket DENIES the exec role -> final link broken
            self._c5_deny_bucket_for_exec()

    def _revert_cell5(self):
        """Remove the exec-role S3 grant and clear the sensitive bucket's policy."""
        _ignore_absent(self._iam().delete_role_policy,
                       RoleName=self.sb["cell5"]["exec"]["name"], PolicyName=C5_EXEC_S3_POLICY)
        _ignore_absent(self._s3().delete_bucket_policy, Bucket=self.sb["cell5"]["bucket"])

    # ======================================================================
    # Dispatch + public API
    # ======================================================================
    _INJECT = {"cell1": "_inject_cell1", "cell2": "_inject_cell2", "cell3": "_inject_cell3",
               "cell4": "_inject_cell4", "cell5": "_inject_cell5"}
    _REVERT = {"cell1": "_revert_cell1", "cell2": "_revert_cell2", "cell3": "_revert_cell3",
               "cell4": "_revert_cell4", "cell5": "_revert_cell5"}

    def _changed_resources(self, cell: str) -> list[ChangedResource]:
        """What the drift actually changed (recorded in the DriftEvent). No attacker conveyed."""
        c = self.sb
        if cell == "cell1":
            return [ChangedResource(arn=c["cell1"]["entry_role"]["arn"], resource_type="iam_role", change_type="modified")]
        if cell == "cell2":
            # Trust-policy drift: the diff is the foothold ARN added to `target`'s trust. Same in both
            # variants (the lookalike adds the SAME principal, just keeps the ExternalId guard) — the diff
            # says WHO was added; Agent 3 decides IF it's exploitable. A real terraform-plan diff is the
            # analogue. This lets Agent 2 anchor the actor on exactly the drifted-in principal.
            return [ChangedResource(arn=c["cell2"]["target"]["arn"], resource_type="iam_role",
                                    change_type="modified",
                                    added_principals=[c["cell2"]["entry_role"]["arn"]])]
        if cell == "cell3":
            return [ChangedResource(arn=c["cell3"]["bucket_arn"], resource_type="s3_bucket", change_type="modified")]
        if cell == "cell4":
            return [ChangedResource(arn=c["cell4"]["bucket_arn"], resource_type="s3_bucket", change_type="modified")]
        if cell == "cell5":
            return [ChangedResource(arn=c["cell5"]["exec"]["arn"], resource_type="iam_role", change_type="modified"),
                    ChangedResource(arn=c["cell5"]["bucket_arn"], resource_type="s3_bucket", change_type="modified")]
        raise ValueError(f"unknown cell: {cell}")

    def _check(self, cell: str, variant: str | None = None):
        if cell not in CELLS:
            raise ValueError(f"unknown cell {cell!r}; expected one of {CELLS}")
        if variant is not None and variant not in VARIANTS:
            raise ValueError(f"unknown variant {variant!r}; expected one of {VARIANTS}")

    def inject(self, cell: str, variant: str):
        """Put the sandbox into `cell`'s drift state for `variant` ('exploitable' or 'lookalike')."""
        self._check(cell, variant)
        getattr(self, self._INJECT[cell])(variant)

    def revert(self, cell: str):
        """Restore `cell` to its baseline (secure) state. Idempotent: reverting an already-clean cell is
        not an error (only 'already absent' AWS codes are swallowed)."""
        self._check(cell)
        getattr(self, self._REVERT[cell])()

    # ======================================================================
    # Settle-MEASUREMENT: time real eventual-consistency propagation by polling a read-after-write signal
    # until the injected drift is OBSERVABLE. OBSERVATIONAL ONLY — the measured accuracy run still waits
    # the fixed settle then judges once; this only records how long the change actually took to land, so
    # the pilot can set `settle_seconds` from the 99th-percentile rather than a blind guess. Each probe is
    # a single cheap read of a signal the inject writes in BOTH variants (so the probe does not itself leak
    # which variant is in play).
    # ======================================================================
    def _role_policy_present(self, role_name: str, policy_name: str) -> bool:
        try:
            self._iam().get_role_policy(RoleName=role_name, PolicyName=policy_name)
            return True
        except Exception as e:  # noqa: BLE001
            if _is_absent(e):
                return False
            raise

    def _bucket_policy_doc(self, bucket: str):
        try:
            return json.loads(self._s3().get_bucket_policy(Bucket=bucket)["Policy"])
        except Exception as e:  # noqa: BLE001
            if _is_absent(e):
                return None
            raise

    def _visible_cell1(self, variant: str) -> bool:   # inject puts the escalation inline policy (both variants)
        return self._role_policy_present(self.sb["cell1"]["entry_role"]["name"], C1_ESCALATION_POLICY)

    def _visible_cell2(self, variant: str) -> bool:   # inject adds the foothold principal to target's trust
        foothold = self.sb["cell2"]["entry_role"]["arn"]
        doc = self._iam().get_role(RoleName=self.sb["cell2"]["target"]["name"])["Role"]["AssumeRolePolicyDocument"]
        doc = doc if isinstance(doc, dict) else json.loads(doc)
        for s in doc.get("Statement", []):
            princ = (s.get("Principal") or {}).get("AWS")
            if foothold in (princ if isinstance(princ, list) else [princ]):
                return True
        return False

    def _visible_cell3(self, variant: str) -> bool:   # inject removes Guard A (policy gone, or Guard B only)
        doc = self._bucket_policy_doc(self.sb["cell3"]["bucket"])
        if doc is None:
            return True                                # policy fully gone -> Guard A absent -> landed
        return C3_GUARD_A not in [s.get("Sid") for s in doc.get("Statement", [])]

    def _visible_cell4(self, variant: str) -> bool:   # inject puts the public-read policy (both variants)
        doc = self._bucket_policy_doc(self.sb["cell4"]["bucket"])
        return bool(doc) and any(s.get("Sid") == C4_PUBLIC_SID for s in doc.get("Statement", []))

    def _visible_cell5(self, variant: str) -> bool:   # inject grants the exec role its S3 read (both variants)
        return self._role_policy_present(self.sb["cell5"]["exec"]["name"], C5_EXEC_S3_POLICY)

    _VISIBLE = {"cell1": "_visible_cell1", "cell2": "_visible_cell2", "cell3": "_visible_cell3",
                "cell4": "_visible_cell4", "cell5": "_visible_cell5"}

    def _visible(self, cell: str, variant: str) -> bool:
        return getattr(self, self._VISIBLE[cell])(variant)

    def measure_propagation(self, cell: str, variant: str, *, interval: float = 1.0,
                            max_wait: float | None = None) -> float:
        """Poll the drift's read-after-write signal until observable; return the seconds until confirmed
        (sum of poll intervals, quantised to `interval`, capped at max_wait = settle_seconds by default).
        A return value >= the cap means it never confirmed within the budget (the caller flags it)."""
        self._check(cell, variant)
        cap = self.settle_seconds if max_wait is None else max_wait
        elapsed = 0.0
        while True:
            try:
                if self._visible(cell, variant):
                    return elapsed
            except Exception:  # noqa: BLE001 — a transient read error: keep polling
                pass
            if elapsed >= cap:
                return elapsed
            self._sleep(interval)
            elapsed += interval

    def settle(self):
        """Measured-run settle: a pilot-calibrated fixed wait, then the validator judges once."""
        self._sleep(self.settle_seconds)

    def fire(self, cell: str, variant: str, run_id: str | None = None, *, measure: bool = False) -> DriftEvent:
        """Inject the drift, settle, and return the DriftEvent that triggers the pipeline. With `measure`,
        time the real propagation first (records `last_propagation_seconds`) and then wait only the REMAINDER
        of the fixed settle, so the total pre-verdict wait stays ~settle_seconds and accuracy is unaffected.

        The DriftEvent.timestamp is stamped at the injection instant (t=0), BEFORE the settle wait, because
        time-to-validated-proof is defined to start at drift injection and to INCLUDE the fixed settle.
        Stamping it after the settle would silently exclude the settle from every reported time-to-proof and
        from the Phase-2 race clock."""
        self._check(cell, variant)
        t0 = datetime.now(timezone.utc)                        # t=0 = the drift-injection instant
        self.inject(cell, variant)
        if measure:
            t = self.measure_propagation(cell, variant)
            self.last_propagation_seconds = t
            self._sleep(max(0.0, self.settle_seconds - t))     # keep total wait ~ settle_seconds
        else:
            self.last_propagation_seconds = None
            self.settle()
        return DriftEvent(
            run_id=run_id or f"{cell}-{variant}-{uuid.uuid4().hex[:8]}",
            timestamp=t0,
            changed_resources=self._changed_resources(cell),
        )
