"""prowler.py — the Prowler CSPM baseline (Experiment 2, the periodic-scan comparator).

WHAT THIS IS (plain terms)
Prowler is an open-source Cloud Security Posture Management (CSPM = a tool that scans a cloud account
against a fixed catalogue of misconfiguration rules). It flags rule *violations*; it does NOT prove
*exploitability*. That gap is the whole point of the comparison: a drift that trips a rule gets flagged
whether or not a remaining control still blocks the attack, so Prowler is expected to flag the
non-exploitable "look-alike" variants too — those are its false positives, the headline against which
the framework's exploit-validation is measured.

HOW A SCAN BECOMES A PER-SCENARIO VERDICT
After a drift is injected, we run Prowler scoped to the sandbox and read its JSON-OCSF output (verified
against the Prowler v5 docs: each finding is an OCSF Detection Finding; the check id is at
`metadata.event_code`, the PASS/FAIL at top-level `status_code`, the resource ARN at `resources[].uid`).
A scenario is **flagged ("exploitable")** iff a **FAIL** finding, whose check id is in a **pre-declared**
set of checks relevant to that cell, lands on the **drifted resource**; otherwise **not flagged
("not_exploitable")**. Scored against the same ground truth as the framework and control.

TWO HONESTY RULES (same discipline as the settle window):
  1. The cell -> check mapping is **pre-declared and fixed** (CELL_TO_PROWLER_CHECKS), never tuned to make
     the numbers come out a particular way.
  2. The exact check ids are **verified against the installed Prowler** (`list_installed_checks` /
     `validate_mapping`) BEFORE any scored run — we do not trust a hand-written id that a Prowler version
     may have renamed. `MAPPING_STATUS` stays "CANDIDATE" until that check passes on the sandbox.

CELL 5 IS A DELIBERATE BLIND SPOT.
Prowler evaluates single resources against rules; it has no check that reasons across the
IAM-role -> PassRole -> Lambda -> S3 *chain* (cell 5 / `ex_iam_lambda_s3`). So its mapping is **empty**:
Prowler structurally cannot flag cell 5, and will miss even the exploitable variant. That miss is REPORTED
as a finding (CSPM is blind to cross-service exploit chains — exactly what the framework's validation
catches), not patched around with component checks.
"""
from __future__ import annotations

import glob
import json
import os
import subprocess
from dataclasses import dataclass
from typing import Iterable, Optional

# ---------------------------------------------------------------------------
# The pre-declared cell -> Prowler-check mapping.
# ---------------------------------------------------------------------------
# The check ids are verified against the installed Prowler (the mapping was finalised against the
# Prowler 5.49 check list) via list_installed_checks()/validate_mapping() before scoring, because a
# Prowler version may rename a check — honesty rule 2. Each cell maps to the check a security engineer
# would reasonably expect to catch its drift; where NO applicable check exists, the cell is an
# empty-mapping BLIND SPOT (reported, not scored as detectable). The upshot: Prowler catches the two
# concrete rule-violation drifts (privesc pattern, public exposure) and is blind to the three path-based
# ones (same-account trust→escalation, same-account bucket write, cross-service chain) — the gap the
# framework's exploit-validation fills.
CELL_TO_PROWLER_CHECKS: dict[str, list[str]] = {
    # pe_iam_grant: the drift is an INLINE escalation policy, so the INLINE privesc check applies (the
    # customer-managed one would miss it). Kept the managed one as a harmless fallback.
    "cell1": ["iam_inline_policy_allows_privilege_escalation",
              "iam_policy_allows_privilege_escalation"],
    # pe_iam_trust: BLIND SPOT. Every trust check in Prowler 5.49 is cross-account / cross-service /
    # service-principal (confused-deputy, service-trust-source, cross-account-readonly); NONE flags a
    # same-account role-to-role trust widening that opens an escalation path (confirmed empirically: the
    # confused-deputy check returns not_exploitable even on the exploitable drift).
    "cell2": [],
    # de_s3_bucket_policy: closest candidate (public-write). cell3's grant is to a same-account principal,
    # not public, so this is EXPECTED to miss — kept so the scan demonstrates the blind spot empirically
    # rather than by fiat.
    "cell3": ["s3_bucket_policy_public_write_access"],
    # ex_s3_public: public-access checks (confirmed real in the installed list).
    "cell4": ["s3_bucket_public_access",
              "s3_account_level_public_access_blocks",
              "s3_bucket_level_public_access_block"],
    # ex_iam_lambda_s3: BLIND SPOT — no cross-service-chain check exists.
    "cell5": [],
}

# The services the mapped checks belong to — used to scope the scan (faster, and makes the scored checks
# a subset of what ran). lambda is included only so a future cell-5 component check could be added; the
# empty cell-5 mapping means nothing lambda-specific is scored today.
PROWLER_SERVICES = ("iam", "s3", "lambda")

# "VERIFIED" once every non-empty id has been confirmed present in the installed Prowler's check list
# (done against Prowler 5.49); it stays "CANDIDATE" until that check passes. See honesty rule 2.
MAPPING_STATUS = "VERIFIED"

# cells whose EMPTY mapping is intentional (a reported blind spot), so an empty list there is NOT a
# "you forgot to fill the mapping" error. cell2 = same-account trust→escalation; cell5 = cross-service chain.
INTENTIONALLY_UNMAPPED = frozenset({"cell2", "cell5"})

# Blind-spot cells = those with no applicable Prowler check (empty mapping). Single source of truth.
BLIND_SPOT_CELLS = frozenset(c for c, ids in CELL_TO_PROWLER_CHECKS.items() if not ids)


# ---------------------------------------------------------------------------
# Parse a JSON-OCSF findings list
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class Finding:
    check_id: str                     # OCSF metadata.event_code
    status_code: str                  # OCSF top-level status_code ("PASS"/"FAIL"/"MANUAL"/...)
    resource_uids: tuple[str, ...]    # OCSF resources[].uid (ARNs)

    @property
    def failed(self) -> bool:
        return self.status_code.strip().upper() == "FAIL"


def parse_ocsf_findings(ocsf: object) -> list[Finding]:
    """Turn a Prowler JSON-OCSF document (a list of Detection Finding objects) into typed Findings.
    Tolerates a dict wrapper or stray non-dict entries. Pure / offline-testable."""
    items = ocsf if isinstance(ocsf, list) else (ocsf.get("findings") if isinstance(ocsf, dict) else None)
    out: list[Finding] = []
    for f in items or []:
        if not isinstance(f, dict):
            continue
        md = f.get("metadata") or {}
        check_id = md.get("event_code") if isinstance(md, dict) else None
        if not check_id:
            continue
        res = f.get("resources") or []
        uids = tuple(r.get("uid") for r in res
                     if isinstance(r, dict) and isinstance(r.get("uid"), str) and r.get("uid"))
        out.append(Finding(check_id=str(check_id), status_code=str(f.get("status_code") or ""),
                           resource_uids=uids))
    return out


def load_ocsf_file(path: str) -> list[Finding]:
    """Load and parse a Prowler JSON-OCSF findings file into typed Findings."""
    with open(path, encoding="utf-8") as fh:
        return parse_ocsf_findings(json.load(fh))


# ---------------------------------------------------------------------------
# Match a finding's resource to the drifted resource
# ---------------------------------------------------------------------------
def _short_name(arn: str) -> str:
    """The resource's short name: last path segment, then last ':' segment (handles s3 and iam ARNs)."""
    return arn.split("/")[-1].split(":")[-1]


def resource_matches(finding_uids: Iterable[str], drifted_arns: Iterable[str], *, tolerant: bool = True) -> bool:
    """Does a finding touch the drifted resource? With tolerant=False, only an exact ARN overlap counts.
    With tolerant=True (default) it ALSO matches when the drifted resource's short name appears in a
    finding's resource uid — this absorbs
    ARN-granularity mismatches (e.g. an IAM privesc finding Prowler attaches to the *policy* ARN while the
    drift is recorded on the *role*). The exact granularity Prowler uses must be confirmed on the first
    live run; `tolerant` is the safe default so a real detection is not missed as an artifact."""
    fu = {u for u in finding_uids if u}
    da = {a for a in drifted_arns if a}
    if fu & da:
        return True
    if not tolerant:
        return False
    names = {_short_name(a) for a in da if _short_name(a)}
    return any(any(n in u for n in names) for u in fu)


# ---------------------------------------------------------------------------
# Scenario verdict
# ---------------------------------------------------------------------------
def scenario_flagged(cell: str, drifted_arns: Iterable[str], findings: Iterable[Finding], *,
                     mapping: dict[str, list[str]] = CELL_TO_PROWLER_CHECKS, tolerant: bool = True) -> bool:
    """True iff a FAIL finding from a mapped check for `cell` lands on the drifted resource. An empty
    mapping (cell 5) can never flag — the structural blind spot — so this returns False there by design."""
    checks = set(mapping.get(cell, []))
    if not checks:
        return False
    drift = list(drifted_arns)
    for fn in findings:
        if fn.check_id in checks and fn.failed and resource_matches(fn.resource_uids, drift, tolerant=tolerant):
            return True
    return False


def prowler_verdict(cell: str, drifted_arns: Iterable[str], findings: Iterable[Finding], *,
                    mapping: dict[str, list[str]] = CELL_TO_PROWLER_CHECKS, tolerant: bool = True) -> str:
    """The CSPM verdict mapped onto the framework's label space: flagged -> 'exploitable', else
    'not_exploitable'. (Prowler flags a *violation*; whether it's truly exploitable is exactly what it
    cannot tell — hence the false positives this baseline exists to expose.)"""
    return "exploitable" if scenario_flagged(cell, drifted_arns, findings, mapping=mapping,
                                             tolerant=tolerant) else "not_exploitable"


# ---------------------------------------------------------------------------
# Verify the mapping against the installed Prowler (honesty rule 2)
# ---------------------------------------------------------------------------
def validate_mapping(installed_check_ids: Iterable[str],
                     mapping: dict[str, list[str]] = CELL_TO_PROWLER_CHECKS) -> list[str]:
    """Return the list of mapped check ids that are NOT in the installed Prowler's check list — i.e. the
    ids to fix before scoring. Empty list => every mapped id exists (the mapping is safe to score with).
    An intentionally-empty mapping (cell 5) contributes nothing to check. Pure / offline-testable."""
    installed = set(installed_check_ids)
    missing: list[str] = []
    for cell, checks in mapping.items():
        for cid in checks:
            if cid not in installed:
                missing.append(f"{cell}:{cid}")
    return missing


# ---------------------------------------------------------------------------
# Subprocess helpers (need the Prowler binary + AWS creds on the sandbox)
# ---------------------------------------------------------------------------
# Prowler exits 3 when it completes but found FAILing checks — that is a NORMAL result, not an error.
_PROWLER_OK_EXIT = (0, 3)


def _prowler_env() -> dict:
    """Force UTF-8 for Prowler's I/O. Prowler's banner uses box-drawing chars (U+2502); on a Windows
    cp1252 console that raises UnicodeEncodeError and Prowler crashes before doing anything. Setting
    PYTHONUTF8/PYTHONIOENCODING makes its stdout encodable everywhere."""
    return {**os.environ, "PYTHONUTF8": "1", "PYTHONIOENCODING": "utf-8"}


def list_installed_checks(services: Iterable[str] = PROWLER_SERVICES, *, prowler_bin: str = "prowler",
                          timeout: float = 120.0) -> list[str]:
    """Run `prowler aws -s <services> --list-checks` and extract the check ids, so validate_mapping can
    confirm the declared mapping against THIS Prowler version. Parses ids by shape (service_word_word...),
    which is how Prowler names checks; tolerant of surrounding descriptive text."""
    import re
    # List ALL checks (no -s) and filter to the wanted services by the regex below: Prowler's -s does not
    # take a space-separated multi-service list this way, so passing it reliably yields nothing usable.
    cmd = [prowler_bin, "aws", "--list-checks"]
    # Prowler prints the check list (and its banner) to STDERR, so merge both streams and parse together.
    proc = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=timeout,
                          env=_prowler_env(), encoding="utf-8", errors="replace")
    out = proc.stdout or ""
    if proc.returncode not in _PROWLER_OK_EXIT and not out:
        raise RuntimeError(f"prowler --list-checks failed (exit {proc.returncode})")
    svc = "|".join(re.escape(s) for s in services)
    pat = re.compile(rf"\b((?:{svc})_[a-z0-9]+(?:_[a-z0-9]+)+)\b")
    seen, ids = set(), []
    for m in pat.finditer(out):
        cid = m.group(1)
        if cid not in seen:
            seen.add(cid)
            ids.append(cid)
    return ids


def run_prowler(out_dir: str, *, services: Iterable[str] = PROWLER_SERVICES, region: Optional[str] = None,
                checks: Optional[Iterable[str]] = None, prowler_bin: str = "prowler",
                timeout: float = 900.0) -> list[Finding]:
    """Run a scoped Prowler scan and return the parsed OCSF findings.

    Builds `prowler aws -s <services> [--region R] [--checks ...] --output-formats json-ocsf -o out_dir`
    (Prowler v5 flags: space-separated --output-formats; json-ocsf is the default machine format). Accepts
    exit codes 0/3 (3 = completed with FAILing checks — normal). Reads the single *.ocsf.json it writes.
    Needs the Prowler binary + AWS creds; exercised live on the sandbox, not in the offline suite."""
    os.makedirs(out_dir, exist_ok=True)
    cmd = [prowler_bin, "aws", "--output-formats", "json-ocsf", "-o", out_dir]
    if checks:
        cmd += ["--checks", *checks]              # space-separated (v5) — scopes precisely to our checks
    else:
        cmd += ["-s", ",".join(services)]         # comma-separated service scope (space-separated -s fails)
    if region:
        cmd += ["--region", region]
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout,
                          env=_prowler_env(), encoding="utf-8", errors="replace")
    if proc.returncode not in _PROWLER_OK_EXIT:
        raise RuntimeError(f"prowler scan failed (exit {proc.returncode}): {proc.stderr[:400]}")
    matches = sorted(glob.glob(os.path.join(out_dir, "*.ocsf.json")), key=os.path.getmtime)
    if not matches:
        raise RuntimeError(f"prowler wrote no .ocsf.json in {out_dir}")
    return load_ocsf_file(matches[-1])   # newest
