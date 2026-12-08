"""verify_state_s3.py — offline verification for state.py + s3_collector.py (bricks 1 and 2).
No AWS credentials needed.

Run it from the drift-agent/ folder:
    python3 verify_state_s3.py

It checks:
  1. state.py   — a valid drift event builds; a malformed one is rejected at the boundary.
  2. s3_collector.py — the Raw collector packages boto3 facts into a GraphNode, using a FAKE
     S3 client (two canned buckets: a locked-down baseline and a public-looking one), so the
     logic is exercised without touching AWS.
"""

from datetime import datetime, timezone

from botocore.exceptions import ClientError

import os as _os, sys as _sys
_sys.path.insert(0, _os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))))  # project root on path so `agent` imports work when run from anywhere

from agent.state import ChangedResource, DriftEvent, GraphNode, PipelineState
from agent.agent1.s3_collector import collect_bucket_node


def check(label: str, condition: bool):
    print(f"  [{'PASS' if condition else 'FAIL'}] {label}")
    if not condition:
        raise SystemExit(f"verification failed: {label}")


# --------------------------------------------------------------------------
# A fake S3 client. It mimics just the four calls the collector makes, raising
# the same ClientErrors real S3 raises when a config is absent.
# --------------------------------------------------------------------------
def _client_error(code: str) -> ClientError:
    return ClientError({"Error": {"Code": code, "Message": code}}, "op")


class FakeS3:
    def __init__(self, buckets: dict):
        self._b = buckets  # {bucket_name: {policy, bpa, acl, policy_status}}

    def get_bucket_policy(self, Bucket):
        pol = self._b[Bucket].get("policy")
        if pol is None:
            raise _client_error("NoSuchBucketPolicy")
        import json
        return {"Policy": json.dumps(pol)}

    def get_public_access_block(self, Bucket):
        bpa = self._b[Bucket].get("bpa")
        if bpa is None:
            raise _client_error("NoSuchPublicAccessBlockConfiguration")
        return {"PublicAccessBlockConfiguration": bpa}

    def get_bucket_acl(self, Bucket):
        return {"Grants": self._b[Bucket].get("acl", [])}

    def get_bucket_policy_status(self, Bucket):
        st = self._b[Bucket].get("policy_status")
        if st is None:
            raise _client_error("NoSuchBucketPolicy")
        return {"PolicyStatus": st}


# Two buckets that mirror the Cell-4 baseline vs exploitable states.
BPA_ALL_ON = {"BlockPublicAcls": True, "IgnorePublicAcls": True,
              "BlockPublicPolicy": True, "RestrictPublicBuckets": True}
PUBLIC_POLICY = {"Version": "2012-10-17", "Statement": [
    {"Sid": "DriftPublicRead", "Effect": "Allow", "Principal": "*",
     "Action": "s3:GetObject", "Resource": "arn:aws:s3:::pub-bucket/*"}]}

fake = FakeS3({
    # baseline: locked down — BPA fully on, no policy at all
    "locked-bucket": {"policy": None, "bpa": BPA_ALL_ON, "acl": [], "policy_status": None},
    # exploitable-looking: public policy, BPA off, AWS says IsPublic
    "pub-bucket": {"policy": PUBLIC_POLICY, "bpa": None, "acl": [],
                   "policy_status": {"IsPublic": True}},
})


def main():
    print("1) state.py")
    evt = DriftEvent(
        run_id="run-0001",
        timestamp=datetime.now(timezone.utc),
        changed_resources=[ChangedResource(
            arn="arn:aws:iam::123456789012:role/drift-demo-target",
            resource_type="iam_role", change_type="modified")],
    )
    state = PipelineState(run_id=evt.run_id, drift_event=evt)
    check("valid drift event builds a PipelineState", state.status == "initialized")
    check("graph starts empty (Agent 1 will fill it)", state.permission_graph is None)

    rejected = False
    try:
        ChangedResource(arn="arn:...", resource_type="s3_buckets", change_type="modified")
    except Exception:
        rejected = True
    check("malformed resource_type ('s3_buckets') is rejected at the boundary", rejected)

    print("\n2) s3_collector.py  (Raw facts, fake S3 client — no AWS needed)")
    locked = collect_bucket_node("arn:aws:s3:::locked-bucket", fake)
    check("returns a GraphNode typed as s3_bucket", isinstance(locked, GraphNode)
          and locked.node_type == "s3_bucket")
    check("missing policy recorded as None (a fact, not hidden)",
          locked.attributes["bucket_policy"] is None)
    check("BPA block captured raw", locked.attributes["public_access_block"] == BPA_ALL_ON)

    pub = collect_bucket_node("arn:aws:s3:::pub-bucket", fake)
    check("raw public policy stored untouched (no interpretation)",
          pub.attributes["bucket_policy"] == PUBLIC_POLICY)
    check("AWS's own policy_status stored raw ({'IsPublic': True})",
          pub.attributes["policy_status"] == {"IsPublic": True})
    check("collector added NO derived verdict field (Raw option)",
          set(pub.attributes.keys()) ==
          {"bucket_policy", "public_access_block", "acl", "policy_status"})

    print("\nALL CHECKS PASSED.")


if __name__ == "__main__":
    main()
