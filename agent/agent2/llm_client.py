"""llm_client.py — Agent 2's real-model adapters + reproducibility logging.

Model choice is the held-fixed independent variable of the study, so it is pinned here, not tuned.
Current frontier chat models tend to REFUSE the defensive IAM-privesc classification task through the
standard API, whereas open-weights instruction-tuned models cooperate. The held-fixed LLM for Agent 2
(and for the plain-LLM control, so the architecture-vs-base-model comparison stays fair) is therefore
an open-weights instruction model at temperature 0, with every prompt+response logged:

  - PILOT (free):     `gemma-4-31b-it` via the Google API free tier (the measured floor).
  - FULL RUN:         DeepSeek V3.2 (`deepseek.v3.2`) on AWS Bedrock via the Converse API — the
                      held-fixed model chosen in a three-arm bake-off (it beat DeepSeek R1 and
                      gpt-oss-120b on the two hardest cells, Cell-3 and Cell-5, deterministically and
                      without reasoning-token truncation).
  - FRONTIER ARM:     optional, Anthropic — wired so the REFUSAL is captured and logged as a
                      reportable finding, not silently dropped.

Adapters all satisfy the proposer's contract: an `llm` is just `Callable[[str], str]`. `LoggingLLM`
wraps ANY such callable and is fully testable offline (no SDK, no network). Each adapter lazy-imports its
provider SDK INSIDE the call, so importing this module never pulls in a provider dependency.

Reproducibility: even temperature=0 is not fully reproducible, so the defence is to pin the exact model
snapshot, fix sampling, and keep the full prompt/response log this module provides; the accuracy run then
reports N trials with confidence intervals. Models without a system-message role (e.g. Gemma) rely on the
defensive framing embedded in the prompt by build_prompt; the other paths ALSO pass SYSTEM_PROMPT in the
provider's dedicated system slot.
"""
from __future__ import annotations

import json
import os
import random
import time
from typing import Callable, Optional

from agent.agent2.llm_proposer import SYSTEM_PROMPT

LLM = Callable[[str], str]

# Pinned model ids. Recorded in every log line (reproducibility record).
OPENWEIGHTS_PILOT_MODEL = "gemma-4-31b-it"                     # free Google pilot arm (the measured floor)
OPENWEIGHTS_RUN_MODEL = "deepseek.v3.2"  # HELD-FIXED full-run model: DeepSeek V3.2 (instruct) on AWS Bedrock,
#                                          chosen in the bake-off. The SAME id runs the pilot, Phase-1, and
#                                          the plain-LLM control, so the base model is constant across all
#                                          three systems. Pass to make_bedrock_llm / --llm-model.
FRONTIER_MODEL = "frontier-arm-unpinned"                       # optional, unused arm: no snapshot pinned; the
#                                                                frontier path exists only to record a refusal
#                                                                as a finding and is not used in the reported runs
TEMPERATURE = 0.0                                              # pinned; temp=0 is still not fully reproducible


class LoggingLLM:
    """Wrap any `llm(prompt)->str` and record {model, ts, prompt, response|error} per call.

    This is the reproducibility record the methodology promises: the exact pinned model id plus every
    prompt and response. Offline-safe: logging failures never break the call, and with no log_path it
    just keeps the records in memory (`self.calls`)."""

    def __init__(self, inner: LLM, model: str, log_path: Optional[str] = None,
                 meta_fn: Optional[Callable[[], dict]] = None):
        self._inner = inner
        self.model = model
        self.log_path = log_path
        # Optional side-channel: an adapter sets this to return extra per-call fields to RECORD (e.g. a
        # reasoning model's chain-of-thought + stopReason) WITHOUT changing what the pipeline consumes —
        # the inner callable still returns only the final answer string. Called once per call, in `finally`,
        # so it also captures the last attempt's trace even when the call ultimately raised.
        self._meta_fn = meta_fn
        self.calls: list[dict] = []

    def __call__(self, prompt: str) -> str:
        rec: dict = {"model": self.model, "ts": time.time(), "prompt": prompt}
        try:
            resp = self._inner(prompt)
            rec["response"] = resp
            return resp
        except Exception as e:  # noqa: BLE001 — record the failure, then re-raise for the proposer to handle
            rec["error"] = f"{type(e).__name__}: {e}"
            raise
        finally:
            if self._meta_fn is not None:
                try:
                    for k, v in (self._meta_fn() or {}).items():
                        if v is not None:
                            rec[k] = v                    # e.g. rec["reasoning"], rec["stop_reason"]
                except Exception:  # noqa: BLE001 — logging metadata must never break the call
                    pass
            self.calls.append(rec)
            if self.log_path:
                try:
                    with open(self.log_path, "a", encoding="utf-8") as f:
                        f.write(json.dumps(rec) + "\n")
                except OSError:
                    pass


def _require(value: Optional[str], what: str) -> str:
    """Return `value`, or raise a clear error naming `what` (e.g. the missing API-key env var) so a
    misconfigured credential fails loudly instead of as an opaque SDK error."""
    if not value:
        raise RuntimeError(f"{what} is not set — cannot call the model.")
    return value


# Transient server errors worth retrying (free-tier Gemma 503 "high demand", 500 INTERNAL, 429 quota,
# hosted-endpoint overloads, Bedrock ThrottlingException / ModelTimeout / ServiceUnavailable). Non-transient
# errors (auth, bad request, a model REFUSAL, a Bedrock guardrail intervention) are NOT retried.
_TRANSIENT_MARKERS = ("429", "500", "502", "503", "504", "unavailable", "internal",
                      "resource_exhausted", "overloaded", "high demand", "try again", "timeout",
                      "temporarily", "throttl", "too many requests", "modeltimeout", "slow down")


def _is_transient(e: Exception) -> bool:
    """Heuristic: does this exception look like a retryable server/transport error (vs auth, bad
    request, or a refusal)? Matched on the error text against _TRANSIENT_MARKERS."""
    s = f"{type(e).__name__}: {e}".lower()
    return any(m in s for m in _TRANSIENT_MARKERS)


def _with_retry(fn: Callable[[], str], *, attempts: int = 5, base_delay: float = 2.0,
                max_delay: float = 30.0) -> str:
    """Call fn(); on a TRANSIENT server error retry with exponential backoff + jitter. Re-raise at once
    on a non-transient error (auth, bad request, a refusal) or after the final attempt — so propose_paths
    still records the error and degrades to the deterministic net. base_delay=0 disables the sleep."""
    for i in range(max(1, attempts)):
        try:
            return fn()
        except Exception as e:  # noqa: BLE001
            if i == attempts - 1 or not _is_transient(e):
                raise
            if base_delay > 0:
                time.sleep(min(max_delay, base_delay * (2 ** i)) + random.uniform(0.0, 1.0))
    raise RuntimeError("unreachable")  # pragma: no cover


# ---------------------------------------------------------------------------
# Google (Gemma / Gemini) — the free PILOT arm
# ---------------------------------------------------------------------------
def make_google_llm(model: str = OPENWEIGHTS_PILOT_MODEL, log_path: Optional[str] = None,
                    api_key_env: str = "GOOGLE_API_KEY", retries: int = 5,
                    retry_base_delay: float = 2.0) -> LoggingLLM:
    """Google API adapter (pilot = `gemma-4-31b-it`), wrapped in reproducibility logging.

    Gemma exposes NO system role, so we rely on the defensive framing already embedded in the prompt by
    build_prompt; for Gemini snapshots we additionally pass SYSTEM_PROMPT as system_instruction and ask
    for a JSON mime type. Retries transient 503/500/429 (the free tier's "high demand") with backoff.
    Lazy-imports the SDK so importing this module never requires it."""
    def _call(prompt: str) -> str:
        from google import genai            # lazy: `pip install google-genai` (the current SDK)
        from google.genai import types
        client = genai.Client(api_key=_require(os.environ.get(api_key_env)
                                               or os.environ.get("GEMINI_API_KEY"), api_key_env))
        is_gemma = "gemma" in model.lower()
        cfg_kwargs: dict = {"temperature": TEMPERATURE}
        if not is_gemma:  # Gemma rejects system_instruction + JSON-mode; Gemini accepts both
            cfg_kwargs["system_instruction"] = SYSTEM_PROMPT
            cfg_kwargs["response_mime_type"] = "application/json"  # hard-constrain Gemini to JSON

        def _once() -> str:
            resp = client.models.generate_content(
                model=model, contents=prompt,
                config=types.GenerateContentConfig(**cfg_kwargs))
            text = getattr(resp, "text", None)
            if not text:  # empty / blocked -> raise so the proposer records it and falls back
                raise RuntimeError(f"empty response (feedback: {getattr(resp, 'prompt_feedback', None)})")
            return text
        return _with_retry(_once, attempts=retries, base_delay=retry_base_delay)
    return LoggingLLM(_call, model=model, log_path=log_path)


# ---------------------------------------------------------------------------
# OpenAI-compatible hosted endpoint — the FULL-RUN open-weights arm
# ---------------------------------------------------------------------------
def make_openai_compatible_llm(model: str = OPENWEIGHTS_RUN_MODEL, *, base_url: str,
                               api_key_env: str, log_path: Optional[str] = None, retries: int = 5,
                               retry_base_delay: float = 2.0) -> LoggingLLM:
    """Hosted open-weights model (Llama-3.3-70B / DeepSeek class) via any OpenAI-compatible endpoint —
    Together, Fireworks, OpenRouter, DeepSeek. Pass the provider's base_url + the env var holding its key,
    e.g. make_openai_compatible_llm('meta-llama/Llama-3.3-70B-Instruct-Turbo',
         base_url='https://api.together.xyz/v1', api_key_env='TOGETHER_API_KEY'). Retries transient
    overloads/429s with backoff."""
    def _call(prompt: str) -> str:
        from openai import OpenAI  # lazy
        client = OpenAI(base_url=base_url, api_key=_require(os.environ.get(api_key_env), api_key_env))

        def _once() -> str:
            resp = client.chat.completions.create(
                model=model, temperature=TEMPERATURE,
                messages=[{"role": "system", "content": SYSTEM_PROMPT},
                          {"role": "user", "content": prompt}])
            text = resp.choices[0].message.content if resp.choices else None
            if not text:
                raise RuntimeError("empty response from hosted endpoint")
            return text
        return _with_retry(_once, attempts=retries, base_delay=retry_base_delay)
    return LoggingLLM(_call, model=model, log_path=log_path)


# ---------------------------------------------------------------------------
# Anthropic — the OPTIONAL frontier arm (captures the refusal as evidence)
# ---------------------------------------------------------------------------
def make_anthropic_llm(model: str = FRONTIER_MODEL, log_path: Optional[str] = None,
                       api_key_env: str = "ANTHROPIC_API_KEY", retries: int = 5,
                       retry_base_delay: float = 2.0) -> LoggingLLM:
    """Optional frontier arm. Wired so a refusal is a RECORDED, logged event (stop_reason='refusal' or no
    text -> RuntimeError, captured by LoggingLLM), supporting the 'frontier chat models refuse defensive
    IAM-privesc classification via the standard API' finding — never silently dropped. A refusal is NOT
    transient, so it is raised immediately (never retried); 429/529 overloads are retried with backoff."""
    def _call(prompt: str) -> str:
        from anthropic import Anthropic  # lazy
        client = Anthropic(api_key=_require(os.environ.get(api_key_env), api_key_env))

        def _once() -> str:
            resp = client.messages.create(
                model=model, max_tokens=2048, temperature=TEMPERATURE, system=SYSTEM_PROMPT,
                messages=[{"role": "user", "content": prompt}])
            if getattr(resp, "stop_reason", None) == "refusal":
                raise RuntimeError("model refused (stop_reason=refusal)")  # non-transient: not retried
            parts = [b.text for b in (resp.content or []) if getattr(b, "type", None) == "text"]
            text = "".join(parts).strip()
            if not text:
                raise RuntimeError(f"no text content (stop_reason={getattr(resp, 'stop_reason', None)})")
            return text
        return _with_retry(_once, attempts=retries, base_delay=retry_base_delay)
    return LoggingLLM(_call, model=model, log_path=log_path)


# ---------------------------------------------------------------------------
# AWS Bedrock (Converse API) — the AWS-NATIVE, in-account open-weights arm
# ---------------------------------------------------------------------------
# Why Bedrock + Converse: the Converse API is ONE uniform request/response shape across every Bedrock
# model (Llama 4, DeepSeek V3.2 + R1, Qwen3, GLM, Mistral, gpt-oss, Nova), so a single adapter runs the
# whole bake-off in-account — the sandbox's IAM/S3 facts never leave AWS, model ids are versioned
# snapshots (e.g. `deepseek.r1-v1:0`) so the run is reproducibly pinned, and auth is the standard SigV4
# credential chain (env / profile / instance role), NOT an API key. A reasoning model (R1, gpt-oss) also
# returns its chain-of-thought as separate `reasoningContent` blocks; we deliberately keep only the final
# `text` blocks so the proposer's JSON parser sees a clean answer and the two arms stay comparable.

# stopReason values that mean "the model/guardrail declined" — treated as a RECORDED refusal (non-transient,
# never retried), mirroring the Anthropic arm so the refusal finding is captured, not silently dropped.
_BEDROCK_REFUSAL_STOPS = ("guardrail_intervened", "content_filtered")


def _extract_reasoning(resp: dict) -> Optional[str]:
    """Pull a reasoning model's chain-of-thought out of a Converse response, for LOGGING only (it never
    reaches the pipeline, which sees only the final `text`). Returns the joined `reasoningContent` text, or
    None if the model emitted no reasoning (e.g. an instruct model). Offline-testable."""
    blocks = (((resp.get("output") or {}).get("message") or {}).get("content")) or []
    parts = []
    for b in blocks:
        if isinstance(b, dict) and isinstance(b.get("reasoningContent"), dict):
            rt = b["reasoningContent"].get("reasoningText")
            t = rt.get("text") if isinstance(rt, dict) else None
            if isinstance(t, str):
                parts.append(t)
    return "\n".join(parts).strip() or None


def _parse_converse_response(resp: dict) -> str:
    """Pure, offline-testable parser for a Bedrock Converse response.

    Returns the concatenated final-answer text. Raises RuntimeError (recorded by LoggingLLM, then the
    proposer degrades to the deterministic net) when the model declined via a guardrail/content filter, or
    when there is no text content. Reasoning blocks (`reasoningContent`) are intentionally ignored so only
    the final answer reaches the JSON parser."""
    stop = (resp.get("stopReason") or "").lower()
    if stop in _BEDROCK_REFUSAL_STOPS:
        # Message contains "refused"/"guardrail" so score_llm._classify_error buckets it as a refusal.
        raise RuntimeError(f"model refused — guardrail/content filter intervened (stopReason={stop})")
    blocks = (((resp.get("output") or {}).get("message") or {}).get("content")) or []
    parts = [b["text"] for b in blocks if isinstance(b, dict) and isinstance(b.get("text"), str)]
    text = "".join(parts).strip()
    if not text:
        raise RuntimeError(f"no text content from Bedrock (stopReason={stop or None})")
    return text


def make_bedrock_llm(model: str = OPENWEIGHTS_RUN_MODEL, *, region: Optional[str] = None,
                     log_path: Optional[str] = None, retries: int = 5, retry_base_delay: float = 2.0,
                     max_tokens: int = 8192) -> LoggingLLM:
    """AWS Bedrock adapter via the boto3 `bedrock-runtime` Converse API, wrapped in reproducibility logging.

    `model` is a Bedrock model id (e.g. 'deepseek.v3.2-v1:0', 'deepseek.r1-v1:0', 'openai.gpt-oss-120b-1:0').
    Credentials come from the standard AWS chain; `region` falls back to AWS_REGION / AWS_DEFAULT_REGION (and
    then boto3's own config). SYSTEM_PROMPT travels in the dedicated Converse `system` slot; temperature is
    pinned at TEMPERATURE. Transient Bedrock throttles/timeouts retry with backoff; a guardrail/content-filter
    stop is raised at once (recorded as a refusal, never retried). Lazy-imports boto3 so importing this module
    never requires it.

    `max_tokens` defaults to 8192 because a REASONING model (R1, gpt-oss) generates its chain-of-thought
    BEFORE the final answer and those reasoning tokens count against this budget: a smaller cap can
    truncate such a model mid-reasoning (stopReason=max_tokens, no final text), voiding the run. A
    non-reasoning model stops at its short JSON well before the cap, so the larger budget costs it
    nothing."""
    last: dict = {}   # holds the most recent call's trace (reasoning + stopReason) for LoggingLLM to record
    def _call(prompt: str) -> str:
        import boto3  # lazy: `pip install boto3`
        kwargs = {"region_name": region or os.environ.get("AWS_REGION")
                  or os.environ.get("AWS_DEFAULT_REGION")}
        client = boto3.client("bedrock-runtime", **{k: v for k, v in kwargs.items() if v})

        def _once() -> str:
            resp = client.converse(
                modelId=model,
                system=[{"text": SYSTEM_PROMPT}],
                messages=[{"role": "user", "content": [{"text": prompt}]}],
                inferenceConfig={"temperature": TEMPERATURE, "maxTokens": max_tokens})
            # Capture the trace BEFORE parsing, so a no-text/truncated response still logs its reasoning.
            last["reasoning"] = _extract_reasoning(resp)
            last["stop_reason"] = resp.get("stopReason")
            return _parse_converse_response(resp)
        return _with_retry(_once, attempts=retries, base_delay=retry_base_delay)
    return LoggingLLM(_call, model=model, log_path=log_path,
                      meta_fn=lambda: {"reasoning": last.get("reasoning"),
                                       "stop_reason": last.get("stop_reason")})


# ---------------------------------------------------------------------------
# Back-compat aliases (the pilot/control code + tests refer to these names)
# ---------------------------------------------------------------------------
def make_openweights_llm(model: str = OPENWEIGHTS_PILOT_MODEL, log_path: Optional[str] = None,
                         retries: int = 5, retry_base_delay: float = 2.0) -> LoggingLLM:
    """The primary, held-fixed OPEN-WEIGHTS model. Defaults to the free Google pilot arm; for the full run
    use make_openai_compatible_llm with the hosted snapshot confirmed at the pilot."""
    return make_google_llm(model=model, log_path=log_path, retries=retries,
                           retry_base_delay=retry_base_delay)


def make_frontier_llm(model: str = FRONTIER_MODEL, log_path: Optional[str] = None,
                      retries: int = 5, retry_base_delay: float = 2.0) -> LoggingLLM:
    """Optional frontier arm (Anthropic). Kept for the bake-off; expected to refuse (recorded)."""
    return make_anthropic_llm(model=model, log_path=log_path, retries=retries,
                              retry_base_delay=retry_base_delay)
