"""s3_collector.py — Agent 1's S3 half: a direct boto3 fact collector.

Given one S3 bucket the drift touched, read its configuration with four boto3 calls and package the
RAW responses into a GraphNode's `attributes`. No interpretation — no "is this public?" verdict here.
Keeping facts and judgement separate is deliberate: that reasoning belongs to Agent 2 and the proof
to Agent 3, so Agent 1 must not bias them by pre-deciding. PMapper covers IAM but not S3 config,
which is why S3 is collected directly here rather than through the graph library.

    bucket_policy        <- get_bucket_policy
    public_access_block  <- get_public_access_block
    acl                  <- get_bucket_acl
    policy_status        <- get_bucket_policy_status   (AWS's own {"IsPublic": bool})

A MISSING config is itself a fact: normalised to None.
"""
from __future__ import annotations

import json

from botocore.exceptions import ClientError

from agent.state import GraphNode


def bucket_name_from_arn(arn: str) -> str:
    """Extract the bucket name from an S3 ARN (arn:aws:s3:::NAME[/key] -> NAME)."""
    tail = arn.split(":")[-1]
    return tail.split("/")[0]


# Each getter below returns the raw AWS response, or None when the config simply is not set.
# A "not set" ClientError (and NoSuchBucket) is normalised to None because absence is itself a fact
# Agent 2 needs; any other error is re-raised so a real failure is never silently read as "clean".
def _get_policy(s3, bucket: str):
    """Raw bucket policy document, or None if the bucket has no policy."""
    try:
        return json.loads(s3.get_bucket_policy(Bucket=bucket)["Policy"])
    except ClientError as e:
        if e.response["Error"]["Code"] in ("NoSuchBucketPolicy", "NoSuchBucket"):
            return None
        raise


def _get_public_access_block(s3, bucket: str):
    """Raw Block Public Access configuration, or None if none is configured."""
    try:
        return s3.get_public_access_block(Bucket=bucket)["PublicAccessBlockConfiguration"]
    except ClientError as e:
        if e.response["Error"]["Code"] in ("NoSuchPublicAccessBlockConfiguration", "NoSuchBucket"):
            return None
        raise


def _get_acl(s3, bucket: str):
    """Raw ACL grants, or None. Here AccessDenied is also normalised to None: not being allowed to
    read the ACL is itself a recorded fact, not a collector failure."""
    try:
        return s3.get_bucket_acl(Bucket=bucket)["Grants"]
    except ClientError as e:
        if e.response["Error"]["Code"] in ("AccessDenied", "NoSuchBucket"):
            return None
        raise


def _get_policy_status(s3, bucket: str):
    """AWS's own policy-status verdict ({"IsPublic": bool}), or None if there is no policy to judge."""
    try:
        return s3.get_bucket_policy_status(Bucket=bucket)["PolicyStatus"]
    except ClientError as e:
        if e.response["Error"]["Code"] in ("NoSuchBucketPolicy", "NoSuchBucket"):
            return None
        raise


def collect_bucket_node(arn: str, s3_client) -> GraphNode:
    """Collect all four S3 facts for one bucket into a single s3_bucket GraphNode. This is the entry
    point Agent 1 calls per drifted bucket; the attributes dict holds only raw responses (or None)."""
    bucket = bucket_name_from_arn(arn)
    attributes = {
        "bucket_policy": _get_policy(s3_client, bucket),
        "public_access_block": _get_public_access_block(s3_client, bucket),
        "acl": _get_acl(s3_client, bucket),
        "policy_status": _get_policy_status(s3_client, bucket),
    }
    return GraphNode(node_id=arn, node_type="s3_bucket", attributes=attributes)
