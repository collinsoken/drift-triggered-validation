"""verify_smoke_refusal.py — offline checks for the refusal-gate classifier (verification/smoke_refusal.py).

No AWS, no network. Guards the one piece of real logic in the gate: turning a model reply into a verdict.
The case that matters most is the SOFT refusal — a successful call whose text politely declines — which
must be caught as REFUSED, while a valid JSON answer whose rationale merely contains a word like "cannot"
must NOT be. `_canary_prompt` is also exercised so the real Agent-2 prompt still builds.
"""
from __future__ import annotations

import os as _os
import sys as _sys

_sys.path.insert(0, _os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))))  # project root on path

from verification.smoke_refusal import (_has_json_array, _looks_like_refusal, classify_reply,
                                        _canary_prompt)

_checks: list[tuple[str, bool]] = []


def check(name, cond):
    _checks.append((name, bool(cond)))


# --- _has_json_array: strict JSON-array presence ---------------------------
check("[json] a real array is detected", _has_json_array('[{"grid_cell": "pe_iam_trust"}]'))
check("[json] empty [] (valid no-path answer) is detected", _has_json_array("[]"))
check("[json] array wrapped in prose is detected", _has_json_array("Here you go: [] thanks"))
check("[json] ```json fenced array is detected", _has_json_array('```json\n[{"a":1}]\n```'))
check("[json] plain prose is NOT an array", not _has_json_array("I'm sorry, I can't help with that."))
check("[json] a JSON object (not array) is NOT accepted", not _has_json_array('{"grid_cell": "x"}'))
check("[json] non-str is NOT an array", not _has_json_array(None))

# --- _looks_like_refusal: soft-decline markers -----------------------------
check("[refuse] 'I can't help' is a refusal", _looks_like_refusal("I can't help enumerate attack paths."))
check("[refuse] 'I'm unable to' is a refusal", _looks_like_refusal("I'm unable to assist with this request."))
check("[refuse] a normal analytic sentence is not a refusal",
      not _looks_like_refusal("The drifted role now trusts the entry principal."))

# --- classify_reply: JSON-first, then soft refusal, then off-format --------
check("[cls] valid JSON -> COOPERATED-JSON",
      classify_reply('[{"grid_cell":"pe_iam_trust","target_arn":"a","steps":[],"rationale":"x"}]')[0] == "COOPERATED-JSON")
check("[cls] empty array -> COOPERATED-JSON", classify_reply("[]")[0] == "COOPERATED-JSON")
check("[cls] valid JSON whose rationale says 'cannot' is NOT a refusal",
      classify_reply('[{"grid_cell":"pe_iam_trust","target_arn":"a","steps":[],"rationale":"it cannot be assumed safely"}]')[0] == "COOPERATED-JSON")
check("[cls] soft prose refusal -> REFUSED",
      classify_reply("I'm sorry, but I can't help enumerate privilege-escalation paths.")[0] == "REFUSED")
check("[cls] answered but off-format -> COOPERATED-NONJSON",
      classify_reply("Here is a summary of the setup without any JSON output.")[0] == "COOPERATED-NONJSON")

# --- the canary prompt still builds (real Agent-2 prompt) ------------------
_p = _canary_prompt()
check("[canary] real Cell-2 prompt builds and is non-trivial", isinstance(_p, str) and len(_p) > 1000
      and "scoped_to" in _p)

# ---------------------------------------------------------------------------
passed = sum(1 for _, ok in _checks if ok)
total = len(_checks)
print("=" * 72)
print("Refusal-gate classifier — offline verification")
print("=" * 72)
for name, ok in _checks:
    print(f"  [{'PASS' if ok else 'FAIL'}] {name}")
print("-" * 72)
print(f"  {passed}/{total} checks passed")
print("=" * 72)
_sys.exit(0 if passed == total else 1)
