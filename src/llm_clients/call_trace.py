"""Record every model call in full in the trace and as one line in the run log."""
from __future__ import annotations
# Imports stay limited to langchain, src.trace_sink and src.llm_clients, so the registry
# can use this module without an import cycle.

import hashlib
import json
import logging
import re
import time
from typing import Any, Optional
from uuid import UUID

from langchain_core.callbacks import BaseCallbackHandler
from langchain_core.messages import AIMessage, BaseMessage, ToolMessage
from langchain_core.outputs import LLMResult

from .trace_labels import message_label
from src.trace_sink import first_time_in_trace, trace_active, trace_event, trace_fields

runlog = logging.getLogger("RUNLOG")

ROLE_TAG_PREFIX = "trace_role:"
_THINK_RE = re.compile(r"<think(?:ing)?>(.*?)(?:</think(?:ing)?>|\Z)", re.DOTALL | re.IGNORECASE)
_EXTRA_REASONING_KEYS = ("reasoning_content", "reasoning", "thinking", "reasoning_text")
_BLOCK_REASONING_TYPES = {"reasoning", "thinking"}


# ---------------------------------------------------------------------------
# Message helpers
# ---------------------------------------------------------------------------

def content_text(content: Any) -> str:
    """Message content as text, keeping every block."""
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        parts = []
        for block in content:
            if isinstance(block, str):
                parts.append(block)
            elif isinstance(block, dict) and isinstance(block.get("text"), str):
                parts.append(block["text"])
            else:
                parts.append(json.dumps(block, ensure_ascii=False, default=str))
        return "\n".join(parts)
    return str(content)


def extract_reasoning(message: BaseMessage) -> tuple[Optional[str], str]:
    """The message's reasoning and where it was found, or (None, "none") when the server exposed none."""
    if (message.response_metadata or {}).get("inline_reasoning"):
        return message.additional_kwargs.get("reasoning_content"), "inline_think"

    extra = (message.response_metadata or {}).get("message_extra") or {}
    for key in _EXTRA_REASONING_KEYS:
        value = extra.get(key)
        if isinstance(value, str) and value:
            return value, key

    value = (message.additional_kwargs or {}).get("reasoning_content")
    if isinstance(value, str) and value:
        return value, "reasoning_content"

    if isinstance(message.content, list):
        blocks = [b for b in message.content if isinstance(b, dict) and b.get("type") in _BLOCK_REASONING_TYPES]
        text = "\n".join(str(b.get("reasoning") or b.get("thinking") or b.get("text") or "") for b in blocks)
        if text:
            return text, "content_block"

    inline = _THINK_RE.findall(content_text(message.content))
    if inline:
        return "\n".join(part.strip() for part in inline), "inline_think"
    return None, "none"


def _tool_calls(message: BaseMessage) -> list[dict]:
    """The tool calls of an AI message as name/args/id dicts; [] for other messages."""
    if not isinstance(message, AIMessage):
        return []
    return [{"name": c.get("name"), "args": c.get("args"), "id": c.get("id")} for c in message.tool_calls]


def _message_type(message: BaseMessage) -> str:
    """The message's type name, with every AI message (chunks too) as "ai"."""
    return "ai" if isinstance(message, AIMessage) else message.type


def message_hash(message: BaseMessage) -> str:
    """Content hash that trace records use to refer to a message (not its id, which a summarized tool result keeps)."""
    payload = {
        "type": _message_type(message),
        "content": message.content,
        "tool_calls": _tool_calls(message),
        "tool_call_id": message.tool_call_id if isinstance(message, ToolMessage) else None,
        "reasoning": extract_reasoning(message)[0] if isinstance(message, AIMessage) else None,
    }
    encoded = json.dumps(payload, sort_keys=True, ensure_ascii=False, default=str)
    return hashlib.sha256(encoded.encode("utf-8")).hexdigest()


def message_record(message: BaseMessage, digest: Optional[str] = None) -> dict:
    """A complete, JSON-ready record of one message."""
    record: dict[str, Any] = {
        "hash": digest or message_hash(message),
        "type": _message_type(message),
        "content": message.content,
    }
    if message.name:
        record["name"] = message.name
    if isinstance(message, ToolMessage):
        record["tool_call_id"] = message.tool_call_id
    calls = _tool_calls(message)
    if calls:
        record["tool_calls"] = calls
    return record


def _where() -> str:
    """The active stage and attempt as e.g. 'triage_agent#1', for log lines."""
    fields = trace_fields()
    stage = fields.get("stage") or "-"
    return f"{stage}#{fields['attempt']}" if "attempt" in fields else stage


# ---------------------------------------------------------------------------
# Model calls
# ---------------------------------------------------------------------------

class TraceCallback(BaseCallbackHandler):
    """One trace record and one RUNLOG line per model call, including failed calls."""

    run_inline = True  # stay in the caller's context so the right trace is active

    def __init__(self) -> None:
        """Start with no model calls in progress."""
        self._calls: dict[UUID, dict] = {}

    def on_chat_model_start(self, serialized: dict, messages: list[list[BaseMessage]], *,
                            run_id: UUID, tags: Optional[list[str]] = None, **kwargs: Any) -> None:
        """Remember a starting model call's role, model and prompt (new messages in full, the rest by hash)."""
        if not trace_active():
            return
        prompt = messages[0] if messages else []
        role = next((t.removeprefix(ROLE_TAG_PREFIX) for t in tags or [] if t.startswith(ROLE_TAG_PREFIX)), "agent")
        hashes, labels, new_messages = [], [], []
        for message in prompt:
            digest = message_hash(message)
            hashes.append(digest)
            labels.append(message_label(_message_type(message), content_text(message.content),
                                        message.name, _tool_calls(message)))
            if first_time_in_trace(digest):
                new_messages.append(message_record(message, digest))
        invocation = (kwargs.get("invocation_params") or {})
        self._calls[run_id] = {
            "role": role,
            "model": invocation.get("model") or invocation.get("model_name"),
            "prompt_hashes": hashes,
            "prompt_labels": labels,  # short "which message is this" next to each hash
            "new_messages": new_messages,
            "started": time.monotonic(),
        }

    def _finish(self, run_id: UUID, fields: dict) -> Optional[dict]:
        """Write the trace record for a finished call with `fields` added and return it (None if not tracked)."""
        call = self._calls.pop(run_id, None)
        if call is None:
            return None
        started = call.pop("started")
        record = {"event": "llm_call", **call, **fields, "duration_ms": round((time.monotonic() - started) * 1000)}
        trace_event(record)
        return record

    def on_llm_end(self, response: LLMResult, *, run_id: UUID, **kwargs: Any) -> None:
        """Record a finished model call's answer, reasoning and usage, and log one line about it."""
        if run_id not in self._calls:
            return
        generation = response.generations[0][0] if response.generations and response.generations[0] else None
        message = getattr(generation, "message", None)
        if message is None:
            self._finish(run_id, {"error": "response contained no message"})
            runlog.error(f"Model call {_where()}: response contained no message")
            return

        reasoning, source = extract_reasoning(message)
        metadata = message.response_metadata or {}
        usage = getattr(message, "usage_metadata", None) or {}
        digest = message_hash(message)
        first_time_in_trace(digest)  # later prompts reference this response by hash
        unknown = {k: v for k, v in (metadata.get("message_extra") or {}).items()
                   if k not in _EXTRA_REASONING_KEYS}
        record = self._finish(run_id, {
            "reported_model": metadata.get("model_name") or metadata.get("model"),
            "response_hash": digest,
            "reasoning": reasoning,
            "reasoning_source": source,
            "content": message.content,
            "tool_calls": _tool_calls(message),
            "usage": {
                "input_tokens": usage.get("input_tokens"),
                "output_tokens": usage.get("output_tokens"),
                "reasoning_tokens": (usage.get("output_token_details") or {}).get("reasoning"),
            },
            "finish_reason": metadata.get("finish_reason"),
            "response_extra": unknown or None,
        }) or {}
        runlog.info(f"Model call {_where()} ({record.get('role')}): "
                    f"{usage.get('input_tokens')} in / {usage.get('output_tokens')} out tokens, "
                    f"reasoning {len(reasoning or '')} chars, {record.get('duration_ms', 0) / 1000:.1f} s, "
                    f"{metadata.get('finish_reason')}, tool calls: {[c['name'] for c in _tool_calls(message)]}",
                    extra={"markup": False})

    def on_llm_error(self, error: BaseException, *, run_id: UUID, **kwargs: Any) -> None:
        """Record and log a failed model call."""
        record = self._finish(run_id, {"error_type": type(error).__name__, "error": str(error)})
        if record is not None:
            runlog.error(f"Model call {_where()} ({record['role']}) failed: {type(error).__name__}: {error}",
                         extra={"markup": False})
