"""run_agent1_live.py — Agent-1 diagnostic against the LIVE sandbox (full-roster model).

Agent-1-only smoke test: run PMapper's scan, build the sandbox roster + the drifted resource's facts,
and print them. For the full end-to-end run (harness -> Agent 1 -> 2 -> 3) use run_pipeline_live.py.

Updated for the Discover model: Agent 1 returns the full sandbox roster (bounded by the Terraform
prefix), not a drift-neighbourhood subset, so `build_agent1_graph` now takes `sandbox_prefix`
(not the retired `inbound_depth`). The prefix comes from `--sandbox-json` (preferred) or `--prefix`.

Run from the repo root (sandbox machine, AWS creds):
    python verification/run_agent1_live.py --sandbox-json sandbox.json --role c5-entry_role --bucket drift-sandbox-c5-sensitive-<acct> --show-facts
    python verification/run_agent1_live.py --prefix drift-sandbox --bucket drift-sandbox-c3-protected-<acct> --show-facts

Read-only: PMapper only reads IAM/STS; the S3 collector only reads bucket config. Nothing is changed.
"""
from __future__ import annotations

import argparse
import os as _os
import sys as _sys
_sys.path.insert(0, _os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))))  # repo root on path

from datetime import datetime, timezone

import boto3
import botocore.session

from agent import config
from agent.state import ChangedResource, DriftEvent
from agent.agent1.iam_recon import build_agent1_graph, build_full_graph_live


def _summarize_iam(attrs) -> list:
    lines = []
    for p in attrs.get("identity_policies") or []:
        actions = set()
        for st in (p.get("policy_doc") or {}).get("Statement", []):
            a = st.get("Action", [])
            actions.update([a] if isinstance(a, str) else a)
        lines.append(f"        identity_policy '{p.get('name')}': actions={sorted(actions)}")
    if not (attrs.get("identity_policies") or []):
        lines.append("        identity_policies: (none)")
    return lines


def _summarize_s3(attrs) -> list:
    bp = attrs.get("bucket_policy")
    sids = [s.get("Sid") for s in bp.get("Statement", [])] if bp else None
    return [
        f"        bucket_policy: {('present, Sids=' + str(sids)) if bp else 'None'}",
        f"        public_access_block: {attrs.get('public_access_block')}",
        f"        policy_status: {attrs.get('policy_status')}",
    ]


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--sandbox-json", default=None, help="terraform output -json sandbox (gives the prefix)")
    ap.add_argument("--prefix", default=None, help="sandbox prefix, if not using --sandbox-json (e.g. drift-sandbox)")
    ap.add_argument("--region", default=None)
    ap.add_argument("--role", default=None, help="short name of the drifted role (e.g. c5-entry_role)")
    ap.add_argument("--bucket", default=None, help="drifted bucket name to collect S3 facts for")
    ap.add_argument("--show-facts", action="store_true", help="print each node's identity policies / S3 facts")
    args = ap.parse_args()

    if args.sandbox_json:
        sandbox = config.load_sandbox(args.sandbox_json)
        prefix = sandbox["prefix"]
        region = args.region or sandbox.get("region") or config.region()
    else:
        prefix = args.prefix or "drift-sandbox"
        region = args.region or config.region()
    if not args.role and not args.bucket:
        ap.error("pass at least one of --role or --bucket (what drifted)")

    acct = boto3.client("sts", region_name=region).get_caller_identity()["Account"]
    print(f"account {acct}  region {region}  sandbox_prefix {prefix}")

    changed = []
    if args.role:
        changed.append(ChangedResource(arn=f"arn:aws:iam::{acct}:role/{prefix}-{args.role}",
                                       resource_type="iam_role", change_type="modified"))
    if args.bucket:
        changed.append(ChangedResource(arn=f"arn:aws:s3:::{args.bucket}",
                                       resource_type="s3_bucket", change_type="modified"))
    drift = DriftEvent(run_id="agent1-live", timestamp=datetime.now(timezone.utc), changed_resources=changed)

    print("\nrunning PMapper whole-account scan (read-only)...")
    full = build_full_graph_live(botocore.session.get_session(), region)
    print(f"  full account graph: {len(full.nodes)} principals, {len(full.edges)} edges")

    s3 = boto3.client("s3", region_name=region)
    pg, unresolved = build_agent1_graph(full, drift, s3, sandbox_prefix=prefix)

    iam = [n for n in pg.nodes if n.node_type in ("iam_role", "iam_user")]
    s3n = [n for n in pg.nodes if n.node_type == "s3_bucket"]
    print(f"\nsandbox roster: {len(iam)} IAM principals, {len(s3n)} S3 node(s), {len(pg.edges)} edges")
    print(f"  scoped_to (what drifted): {pg.scoped_to}")
    if unresolved:
        print(f"  unresolved (not in the scan): {unresolved}")
    print("  roster:")
    for n in iam:
        print(f"    - {n.node_type:9} {n.node_id}  admin={n.attributes.get('is_admin')}")
        if args.show_facts:
            for line in _summarize_iam(n.attributes):
                print(line)
    for n in s3n:
        print(f"    - {n.node_type:9} {n.node_id}")
        if args.show_facts:
            for line in _summarize_s3(n.attributes):
                print(line)
    if pg.edges:
        print("  edges:")
        for e in pg.edges:
            print(f"    - {e.source}  --[{e.relation}]-->  {e.target}")
    return 0


if __name__ == "__main__":
    _sys.exit(main())
