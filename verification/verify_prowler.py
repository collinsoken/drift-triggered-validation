"""verify_prowler.py — offline checks for the Prowler CSPM baseline (Experiment 2).

No Prowler binary / no network / no AWS. Covers agent/baselines/prowler.py (OCSF parse, resource match,
scenario verdict incl. the cell-5 blind spot, mapping validation) and verification/score_prowler.py
(FP/recall/blind-spot bucketing) against canned OCSF findings.
"""
from __future__ import annotations

import os as _os
import sys as _sys

_sys.path.insert(0, _os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))))

from agent.baselines import prowler as pw
from verification import score_prowler as sp

_checks = []
def check(name, cond): _checks.append((name, bool(cond)))

ACCT = "111111111111"
BUCKET4 = "arn:aws:s3:::drift-sandbox-c4"
BUCKET3 = "arn:aws:s3:::drift-sandbox-c3"
ROLE1 = f"arn:aws:iam::{ACCT}:role/drift-sandbox-foothold"
POLICY1 = f"arn:aws:iam::{ACCT}:policy/drift-sandbox-foothold-escalation"   # name contains the role's short name
OTHER = "arn:aws:s3:::drift-sandbox-unrelated"


def ocsf(check_id, status, *uids):
    return {"metadata": {"event_code": check_id}, "status_code": status,
            "resources": [{"uid": u, "name": u.split("/")[-1]} for u in uids]}


# ---------------------------------------------------------------------------
# parse_ocsf_findings — the verified OCSF field locations
# ---------------------------------------------------------------------------
doc = [
    ocsf("s3_bucket_public_access", "FAIL", BUCKET4),
    ocsf("s3_bucket_server_side_encryption_enabled", "PASS", BUCKET4),
    {"metadata": {"event_code": "iam_policy_allows_privilege_escalation"}, "status_code": "FAIL",
     "resources": [{"uid": POLICY1}]},
    "not-a-dict",                                  # tolerated/skipped
    {"status_code": "FAIL", "resources": [{"uid": OTHER}]},   # no event_code -> skipped
]
findings = pw.parse_ocsf_findings(doc)
check("[parse] keeps only findings with a check id (event_code)", len(findings) == 3)
check("[parse] check id from metadata.event_code",
      findings[0].check_id == "s3_bucket_public_access")
check("[parse] status from top-level status_code; .failed reflects FAIL",
      findings[0].status_code == "FAIL" and findings[0].failed and not findings[1].failed)
check("[parse] resource ARN from resources[].uid", BUCKET4 in findings[0].resource_uids)
check("[parse] tolerates a dict wrapper {'findings': [...]}",
      len(pw.parse_ocsf_findings({"findings": doc})) == 3)
check("[parse] empty / non-list -> []", pw.parse_ocsf_findings(None) == [] and pw.parse_ocsf_findings(5) == [])

# ---------------------------------------------------------------------------
# resource_matches — exact + tolerant (ARN-granularity absorption)
# ---------------------------------------------------------------------------
check("[match] exact ARN overlap matches (strict or tolerant)",
      pw.resource_matches([BUCKET4], [BUCKET4], tolerant=False))
check("[match] no overlap, no name hit -> no match",
      not pw.resource_matches([OTHER], [BUCKET4], tolerant=True))
check("[match] tolerant absorbs policy-vs-role granularity (role short name inside the policy uid)",
      pw.resource_matches([POLICY1], [ROLE1], tolerant=True))
check("[match] strict does NOT name-match (policy ARN != role ARN)",
      not pw.resource_matches([POLICY1], [ROLE1], tolerant=False))

# ---------------------------------------------------------------------------
# scenario_flagged / prowler_verdict
# ---------------------------------------------------------------------------
MAP = {"cell1": ["iam_policy_allows_privilege_escalation"],
       "cell3": ["s3_bucket_policy_public_write_access"],
       "cell4": ["s3_bucket_public_access"],
       "cell5": []}

flag4 = pw.parse_ocsf_findings([ocsf("s3_bucket_public_access", "FAIL", BUCKET4)])
check("[verdict] mapped FAIL on the drifted bucket -> flagged (exploitable)",
      pw.scenario_flagged("cell4", [BUCKET4], flag4, mapping=MAP)
      and pw.prowler_verdict("cell4", [BUCKET4], flag4, mapping=MAP) == "exploitable")

pass4 = pw.parse_ocsf_findings([ocsf("s3_bucket_public_access", "PASS", BUCKET4)])
check("[verdict] mapped check PASSes -> not flagged", not pw.scenario_flagged("cell4", [BUCKET4], pass4, mapping=MAP))

elsewhere = pw.parse_ocsf_findings([ocsf("s3_bucket_public_access", "FAIL", OTHER)])
check("[verdict] mapped FAIL on a DIFFERENT resource -> not flagged (ARN must match the drift)",
      not pw.scenario_flagged("cell4", [BUCKET4], elsewhere, mapping=MAP))

unmapped = pw.parse_ocsf_findings([ocsf("s3_bucket_server_side_encryption_enabled", "FAIL", BUCKET4)])
check("[verdict] an UNMAPPED check failing on the drift -> not flagged (only declared checks count)",
      not pw.scenario_flagged("cell4", [BUCKET4], unmapped, mapping=MAP))

# cell1 via tolerant granularity: privesc finding on the policy, drift recorded on the role
privesc = pw.parse_ocsf_findings([{"metadata": {"event_code": "iam_policy_allows_privilege_escalation"},
                                   "status_code": "FAIL", "resources": [{"uid": POLICY1}]}])
check("[verdict] cell1 flagged via tolerant match (privesc on policy, drift on role)",
      pw.scenario_flagged("cell1", [ROLE1], privesc, mapping=MAP, tolerant=True))
check("[verdict] cell1 NOT flagged under strict matching (granularity mismatch) — documents the risk",
      not pw.scenario_flagged("cell1", [ROLE1], privesc, mapping=MAP, tolerant=False))

# cell5 — the deliberate blind spot: even a FAIL on the drifted resource can't flag it (empty mapping)
anychain = pw.parse_ocsf_findings([ocsf("s3_bucket_public_access", "FAIL", BUCKET3),
                                   ocsf("iam_policy_allows_privilege_escalation", "FAIL", ROLE1)])
check("[verdict] cell5 is a structural blind spot — empty mapping NEVER flags, even on a real failure",
      not pw.scenario_flagged("cell5", [BUCKET3, ROLE1], anychain, mapping=MAP)
      and pw.prowler_verdict("cell5", [BUCKET3, ROLE1], anychain, mapping=MAP) == "not_exploitable")

# default shipped mapping
check("[mapping] cell2 and cell5 are the empty-mapping BLIND SPOTS (no applicable Prowler check)",
      pw.CELL_TO_PROWLER_CHECKS["cell2"] == [] and pw.CELL_TO_PROWLER_CHECKS["cell5"] == []
      and pw.INTENTIONALLY_UNMAPPED == frozenset({"cell2", "cell5"})
      and pw.BLIND_SPOT_CELLS == frozenset({"cell2", "cell5"}))
check("[mapping] cell1 uses the INLINE privesc check (drift is an inline policy)",
      "iam_inline_policy_allows_privilege_escalation" in pw.CELL_TO_PROWLER_CHECKS["cell1"])
check("[mapping] cells 1/3/4 are mapped; status VERIFIED against the installed list",
      all(pw.CELL_TO_PROWLER_CHECKS[c] for c in ("cell1", "cell3", "cell4"))
      and pw.MAPPING_STATUS == "VERIFIED")

# ---------------------------------------------------------------------------
# validate_mapping — the honesty gate
# ---------------------------------------------------------------------------
installed_all = {"iam_policy_allows_privilege_escalation", "s3_bucket_policy_public_write_access",
                 "s3_bucket_public_access"}
check("[validate] all mapped ids present -> no missing", pw.validate_mapping(installed_all, MAP) == [])
check("[validate] a renamed/absent id is reported, cell-prefixed",
      pw.validate_mapping({"s3_bucket_public_access"}, MAP)
      == ["cell1:iam_policy_allows_privilege_escalation", "cell3:s3_bucket_policy_public_write_access"])
check("[validate] empty cell-5 mapping contributes nothing to validate",
      "cell5" not in "".join(pw.validate_mapping(set(), MAP)))

# ---------------------------------------------------------------------------
# score_prowler — FP / recall / blind-spot bucketing
# ---------------------------------------------------------------------------
def rec(cell, variant, verdict, error=None):
    return {"cell": cell, "variant": variant, "expected": sp.EXPECTED[variant],
            "verdict": verdict, "error": error}

records = [
    rec("cell1", "exploitable", "exploitable"),           # TP
    rec("cell2", "exploitable", "exploitable"),           # TP
    rec("cell3", "exploitable", "exploitable"),           # TP
    rec("cell4", "exploitable", "exploitable"),           # TP
    rec("cell5", "exploitable", "not_exploitable"),       # FN — the cross-service blind spot
    rec("cell1", "lookalike", "exploitable"),             # FP (flagged a non-exploitable)
    rec("cell2", "lookalike", "not_exploitable"),         # TN
    rec("cell3", "lookalike", "exploitable"),             # FP
    rec("cell4", "lookalike", "exploitable"),             # FP
    rec("cell5", "lookalike", "not_exploitable"),         # TN (empty mapping -> never flags -> correct here)
    rec("cell2", "exploitable", None, error="RuntimeError: prowler scan failed"),  # error -> excluded
]
summ = sp.summarize(records)
check("[score] errored run excluded from denominators", summ["errors"] == 1 and summ["scored"] == 10)
check("[score] false positives counted on lookalikes", summ["false_positives"] == 3)
check("[score] FP rate = 3/5 lookalikes flagged", summ["negatives"] == 5 and abs(summ["fp_rate"] - 3/5) < 1e-9)
check("[score] recall = 4/5 exploitable flagged (cell5 missed)",
      summ["positives"] == 5 and summ["true_positives"] == 4 and abs(summ["recall"] - 4/5) < 1e-9)
check("[score] the cell-5 exploitable miss is tagged a blind-spot miss",
      summ["blind_spot_misses"] == 1 and summ["false_negatives"] == 1)
check("[score] accuracy = 6/10 (4 TP + 2 TN; 3 FP + 1 FN wrong)", abs(summ["accuracy"] - 6/10) < 1e-9)
check("[score] FP attributed per scenario",
      summ["fp_by_scenario"] == {"cell1/lookalike": 1, "cell3/lookalike": 1, "cell4/lookalike": 1})

# a clean framework for the side-by-side helper
fw = sp._framework_fp([{"variant": "lookalike", "scenario_verdict": "not_exploitable"}])
check("[score] framework_fp side-by-side helper works", fw["false_positives"] == 0 and fw["negatives"] == 1)

# ---------------------------------------------------------------------------
# report
# ---------------------------------------------------------------------------
passed = sum(1 for _, ok in _checks if ok)
total = len(_checks)
print("=" * 72)
print("Prowler CSPM baseline — offline verification (OCSF parse + verdict + mapping + scorer)")
print("=" * 72)
for name, ok in _checks:
    print(f"  [{'PASS' if ok else 'FAIL'}] {name}")
print("-" * 72)
print(f"  {passed}/{total} checks passed")
print("=" * 72)
_sys.exit(0 if passed == total else 1)
