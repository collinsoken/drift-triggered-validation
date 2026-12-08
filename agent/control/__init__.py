"""agent.control — the plain-LLM-agent control (Experiment 2 baseline).

A bare, held-fixed LLM (DeepSeek V3.2) given the SAME Agent-1 recon facts as the framework and asked for
a single direct exploitable / not_exploitable verdict — with NO Agent-2 guarded enumeration, NO Agent-3
assertion validation, and NO deterministic net. It isolates what the multi-agent ARCHITECTURE adds over
the same base model ("baselines before architecture": hold the model constant so any gap is the
pipeline's doing).
"""
