"""config.py — shared configuration helpers for the harness and the live drivers.

Design principle: Terraform is the SINGLE SOURCE OF TRUTH for resource names. Python never
reconstructs a name from a prefix (that would duplicate the prefix in two places and let the two
drift apart); instead the harness and drivers read the names Terraform actually created, from its
`sandbox` output. Whatever prefix Terraform was applied with, the real names come back from the
outputs, so Python always operates on what truly exists.

The module is deliberately small:
  - region()             : AWS region (env DRIFT_REGION, default us-east-1) — only needed for the
                           boto3 clients; the actual resources come from the sandbox outputs.
  - external_id_secret() : the cross-account ExternalId, from env DRIFT_EXTERNAL_ID (never a literal).
  - load_sandbox(path)   : read Terraform's `sandbox` output (the names/ARNs of every resource the
                           harness touches) from a JSON file you produce with:
                               terraform output -json sandbox > sandbox.json
                           (or `terraform output -json > sandbox.json` for all outputs — both shapes
                           are accepted). Returns the inner dict, e.g.
                               sb = load_sandbox("sandbox.json")
                               sb["cell2"]["target"]["arn"], sb["account_id"], ...
"""
from __future__ import annotations

import json
import os
from typing import Any

DEFAULT_REGION = "us-east-1"


def region() -> str:
    """AWS region for the boto3 clients. Override with env DRIFT_REGION; defaults to us-east-1."""
    return os.environ.get("DRIFT_REGION", DEFAULT_REGION)


def external_id_secret() -> str:
    """The cross-account ExternalId the baseline/harness use (never the validators). Read from env
    DRIFT_EXTERNAL_ID so no secret lives in the repo. Raises if requested but unset."""
    val = os.environ.get("DRIFT_EXTERNAL_ID")
    if not val:
        raise RuntimeError(
            "DRIFT_EXTERNAL_ID is not set. Export it (the same value as Terraform's "
            "TF_VAR_external_id_secret) before running the harness. The validators do not need it."
        )
    return val


def _unwrap(data: Any) -> dict:
    """Accept any of: the already-inner dict; `terraform output -json sandbox` ({value,type,...});
    or `terraform output -json` ({"sandbox": {value,...}, ...}). Return the inner sandbox dict."""
    if not isinstance(data, dict):
        raise ValueError("sandbox outputs must be a JSON object")
    # full `terraform output -json`: a map of output-name -> {value, type, sensitive}
    if "sandbox" in data and isinstance(data["sandbox"], dict) and "value" in data["sandbox"]:
        return data["sandbox"]["value"]
    # single `terraform output -json sandbox`: {value, type, sensitive}
    if set(data.keys()) >= {"value"} and "cell2" not in data:
        return data["value"]
    # already unwrapped
    return data


def load_sandbox(path: str) -> dict:
    """Load Terraform's `sandbox` output from a JSON file. See module docstring for how to make it."""
    with open(path) as fh:
        return _unwrap(json.load(fh))
