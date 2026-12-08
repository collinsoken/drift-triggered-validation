"""Agent 3 (Exploitation / Validation) — the core novelty.

Proves a CandidatePath is *actually* exploitable by performing the minimum scoped, reversible
action (assertion-based proof), then reverting. The validators are PARAMETERISED — they take the live
target (foothold principal, target ARN, exec role) from the CandidatePath Agent 2 produced, instead of
self-configuring from a hardcoded per-cell config. That is what keeps the framework relevant beyond
the scripted scenarios: it proves the drift in front of it, not a fixed catalogue entry.

Modules:
    dispatch   - resolve a CandidatePath into a ValidationJob + route grid_cell -> validator,
                 wrapping timing/method into a typed ValidationResult.
    validators - the five parameterised assertion routines + the `novel` fallback.
    aws        - the injected boto3 client bundle the validators act through (the only boto3 importer).
"""
