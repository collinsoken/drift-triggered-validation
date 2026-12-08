"""verify_bedrock_llm.py — offline checks for the AWS Bedrock Converse adapter (agent/agent2/llm_client.py).

No AWS, no network, no boto3 required. Two layers:
  1. `_parse_converse_response` — the pure response parser: normal text, multi-block joins, reasoning
     blocks ignored, guardrail/content-filter stops raised as refusals, empty content raised.
  2. end-to-end `make_bedrock_llm` wiring — a FAKE `boto3` is injected into sys.modules so the full
     _call path (client build -> converse -> parse -> LoggingLLM record) runs offline, including:
       - SYSTEM_PROMPT in the Converse `system` slot and temperature pinned,
       - transient Bedrock throttles retried then succeeding (base_delay=0, no real sleep),
       - a guardrail stop raised at once and NOT retried (recorded as a refusal),
       - score_llm bucketing of the resulting error strings (throttle vs refusal vs error_other).
"""
from __future__ import annotations

import os as _os
import sys as _sys
import types as _types

_sys.path.insert(0, _os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))))  # project root on path

from agent.agent2 import llm_client as lc
from agent.agent2.llm_client import (_parse_converse_response, _extract_reasoning, _is_transient,
                                     LoggingLLM)
from agent.agent2.llm_proposer import SYSTEM_PROMPT
from verification.score_llm import _classify_error

_checks: list[tuple[str, bool]] = []


def check(name, cond):
    _checks.append((name, bool(cond)))


def raises(fn, *needles):
    """True iff fn() raises and the lowercased message contains every needle."""
    try:
        fn()
        return False
    except Exception as e:  # noqa: BLE001
        s = f"{type(e).__name__}: {e}".lower()
        return all(n.lower() in s for n in needles)


def _resp(blocks, stop="end_turn"):
    return {"stopReason": stop, "output": {"message": {"role": "assistant", "content": blocks}}}


# --- layer 1: the pure parser ----------------------------------------------
check("[parse] single text block returned",
      _parse_converse_response(_resp([{"text": '{"candidates": []}'}])) == '{"candidates": []}')
check("[parse] multiple text blocks joined",
      _parse_converse_response(_resp([{"text": "a"}, {"text": "b"}])) == "ab")
check("[parse] reasoning block ignored, only final text kept",
      _parse_converse_response(_resp([{"reasoningContent": {"reasoningText": {"text": "thinking..."}}},
                                      {"text": "ANSWER"}])) == "ANSWER")
check("[parse] guardrail_intervened -> refusal RuntimeError",
      raises(lambda: _parse_converse_response(_resp([], stop="guardrail_intervened")),
             "refused", "guardrail"))
check("[parse] content_filtered -> refusal RuntimeError",
      raises(lambda: _parse_converse_response(_resp([{"text": "x"}], stop="content_filtered")),
             "refused"))
check("[parse] no text content -> RuntimeError",
      raises(lambda: _parse_converse_response(_resp([{"reasoningContent": {}}])), "no text"))
check("[parse] empty content list -> RuntimeError",
      raises(lambda: _parse_converse_response(_resp([])), "no text"))

# --- reasoning capture (logged, never returned to the pipeline) ------------
_reason_block = {"reasoningContent": {"reasoningText": {"text": "step 1: the bucket drifted..."}}}
check("[reason] reasoningContent text is extracted",
      _extract_reasoning(_resp([_reason_block, {"text": "ANSWER"}])) == "step 1: the bucket drifted...")
check("[reason] no reasoning block -> None", _extract_reasoning(_resp([{"text": "[]"}])) is None)
check("[reason] reasoning is NOT mixed into the returned answer",
      _parse_converse_response(_resp([_reason_block, {"text": "ANSWER"}])) == "ANSWER")

# --- transient classification for Bedrock-style errors ----------------------
check("[retry] ThrottlingException is transient",
      _is_transient(RuntimeError("An error occurred (ThrottlingException): Too many requests")))
check("[retry] ModelTimeoutException is transient",
      _is_transient(RuntimeError("An error occurred (ModelTimeoutException): timed out")))
check("[retry] ServiceUnavailableException is transient",
      _is_transient(RuntimeError("An error occurred (ServiceUnavailableException)")))
check("[retry] ValidationException (bad request) is NOT transient",
      not _is_transient(RuntimeError("An error occurred (ValidationException): bad modelId")))
check("[retry] guardrail refusal is NOT transient",
      not _is_transient(RuntimeError("model refused — guardrail/content filter intervened")))

# --- score_llm bucketing of the adapter's error strings --------------------
check("[score] throttle string -> throttle", _classify_error("An error occurred (ThrottlingException)") == "throttle")
check("[score] guardrail refusal string -> refusal",
      _classify_error("model refused — guardrail/content filter intervened (stopReason=guardrail_intervened)") == "refusal")
check("[score] validation error -> error_other", _classify_error("ValidationException: bad modelId") == "error_other")


# --- layer 2: end-to-end wiring with a FAKE boto3 --------------------------
class _FakeConverseClient:
    """Records converse kwargs and replays a scripted sequence of responses/exceptions."""
    def __init__(self, script):
        self._script = list(script)
        self.calls: list[dict] = []

    def converse(self, **kw):
        self.calls.append(kw)
        item = self._script[min(len(self.calls) - 1, len(self._script) - 1)]
        if isinstance(item, Exception):
            raise item
        return item


def _install_fake_boto3(client):
    mod = _types.ModuleType("boto3")
    captured = {}

    def _client(service, **kw):
        captured["service"] = service
        captured["kw"] = kw
        return client
    mod.client = _client
    _sys.modules["boto3"] = mod
    return captured


def _run_llm(script, *, retries=5):
    client = _FakeConverseClient(script)
    captured = _install_fake_boto3(client)
    try:
        llm = lc.make_bedrock_llm(model="deepseek.r1-v1:0", region="us-east-1",
                                  retries=retries, retry_base_delay=0.0)  # base_delay=0 -> no sleep
        return llm, client, captured
    finally:
        pass  # leave fake in sys.modules; harmless for the remaining checks


# construction is lazy: building the adapter must NOT import/need boto3
_sys.modules.pop("boto3", None)
_built = lc.make_bedrock_llm(model="deepseek.v3.2-v1:0", region="us-east-1")
check("[wire] make_bedrock_llm returns a LoggingLLM, no boto3 needed to construct",
      isinstance(_built, LoggingLLM) and _built.model == "deepseek.v3.2-v1:0" and _built.calls == [])

# happy path: one converse call returns JSON text
llm, client, captured = _run_llm([_resp([{"text": '{"candidates": [{"grid_cell": "pe_iam_trust"}]}'}])])
out = llm("recon facts here")
check("[wire] end-to-end returns parsed model text", out == '{"candidates": [{"grid_cell": "pe_iam_trust"}]}')
check("[wire] bedrock-runtime client requested with region", captured["service"] == "bedrock-runtime"
      and captured["kw"].get("region_name") == "us-east-1")
kw = client.calls[0]
check("[wire] SYSTEM_PROMPT passed in Converse system slot", kw["system"] == [{"text": SYSTEM_PROMPT}])
check("[wire] temperature pinned at 0 in inferenceConfig", kw["inferenceConfig"]["temperature"] == lc.TEMPERATURE)
check("[wire] maxTokens forwarded, default 8192 (reasoning headroom)",
      kw["inferenceConfig"]["maxTokens"] == 8192)
check("[wire] user prompt carried in messages", kw["messages"][0]["content"][0]["text"] == "recon facts here")
check("[wire] modelId forwarded", kw["modelId"] == "deepseek.r1-v1:0")
check("[wire] LoggingLLM recorded the call with response", len(llm.calls) == 1 and "response" in llm.calls[0])

# reasoning + stopReason are logged alongside the answer, but NOT folded into the returned text
llm_r, client_r, _ = _run_llm([_resp([{"reasoningContent": {"reasoningText": {"text": "thinking hard"}}},
                                      {"text": "[]"}], stop="end_turn")])
_ans = llm_r("x")
check("[wire] reasoning model: answer is the text only, reasoning excluded", _ans == "[]")
check("[wire] reasoning + stop_reason captured in the log record",
      llm_r.calls[-1].get("reasoning") == "thinking hard"
      and llm_r.calls[-1].get("stop_reason") == "end_turn")

# a truncated response (no text) still logs its reasoning + stopReason=max_tokens, for diagnosis
llm_t, _, _ = _run_llm([_resp([{"reasoningContent": {"reasoningText": {"text": "ran out mid-thought"}}}],
                              stop="max_tokens")])
check("[wire] truncated call logs reasoning + stop_reason even though it raised",
      raises(lambda: llm_t("x"), "no text")
      and llm_t.calls[-1].get("stop_reason") == "max_tokens"
      and llm_t.calls[-1].get("reasoning") == "ran out mid-thought")

# retry: two throttles then success -> 3 converse calls, returns the success text
llm2, client2, _ = _run_llm([RuntimeError("ThrottlingException: Too many requests"),
                             RuntimeError("ThrottlingException: Too many requests"),
                             _resp([{"text": "OK"}])])
check("[wire] transient throttles retried then succeed", llm2("x") == "OK" and len(client2.calls) == 3)

# guardrail refusal: raised at once, recorded, and NOT retried (exactly 1 converse call)
llm3, client3, _ = _run_llm([_resp([], stop="guardrail_intervened")])
check("[wire] guardrail refusal raises, is logged, and is NOT retried",
      raises(lambda: llm3("x"), "refused") and len(client3.calls) == 1
      and "error" in llm3.calls[-1])

# ---------------------------------------------------------------------------
passed = sum(1 for _, ok in _checks if ok)
total = len(_checks)
print("=" * 72)
print("Bedrock Converse adapter — offline verification")
print("=" * 72)
for name, ok in _checks:
    print(f"  [{'PASS' if ok else 'FAIL'}] {name}")
print("-" * 72)
print(f"  {passed}/{total} checks passed")
print("=" * 72)
_sys.exit(0 if passed == total else 1)
