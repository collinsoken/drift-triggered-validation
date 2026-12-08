"""Agent 2 (Attack-Path Enumeration): reads Agent 1's scoped PermissionGraph and emits typed
CandidatePath objects (grid_cell dispatch key + assertion_spec) for Agent 3 to validate.

Design = Option B (LLM-proposes-guarded): the LLM enumerates paths over
Agent 1's four signal types (edges, is_admin, identity_policies, S3 facts); its typed output is
checked by a deterministic guard (attack_paths.guard_consistent) that confirms the chosen
grid_cell matches the signals present, falling back to the scripted mapping
(attack_paths.deterministic_paths) on disagreement.
"""
