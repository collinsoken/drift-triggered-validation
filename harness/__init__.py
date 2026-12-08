"""Drift-injection harness (Build phase).

Injects controlled drift for each grid cell against the live sandbox, settles (eventual
consistency), and emits the typed DriftEvent that triggers the pipeline (Agent 1 -> 2 -> 3).
Reads resource names/ARNs from Terraform's `sandbox` output (single source of truth, via
agent.config.load_sandbox) — no hardcoded names, no prefix reconstruction. The ExternalId comes
from env (agent.config.external_id_secret). Discover means the harness conveys NO attacker — it
only records what drifted; Agent 2 discovers the entry point.
"""
