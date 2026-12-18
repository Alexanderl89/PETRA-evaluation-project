"""Give a trace message a short label (which prompt, input or result it is) instead of its full text."""
import functools
import json
from typing import Any, Optional

_TEXT_CHARS = 60   # how much of a free-text message the label shows


def _one_line(text: str, limit: int = _TEXT_CHARS) -> str:
    """The first non-empty line of `text`, cut to `limit` characters."""
    line = next((part.strip() for part in text.splitlines() if part.strip()), "")
    return line if len(line) <= limit else line[:limit] + "…"


@functools.cache
def _known_prompts() -> tuple[dict[str, str], tuple[tuple[str, str], ...]]:
    """The stage prompts by text, and (start of text, label) for the summarizer prompts and inputs."""
    # Imported on first use: these modules import the registry, which imports the tracing.
    from src.agents.prompts import NessusAnalysSysPrompts, priority_system_prompt
    from src.agents.middlewares import summary_mw, tool_ctx_control_mw

    stage = {prompt.value: prompt.name for prompt in NessusAnalysSysPrompts}
    starts = (
        (priority_system_prompt(1).split("\n")[0], "system:PRIORITY"),  # its text depends on the ranking's TOP_N
        (summary_mw.SUMMARY_SYSTEM_TEMPLATE.split("\n")[0], "system:summary"),
        (tool_ctx_control_mw.SUMMARY_SYSTEM_TEMPLATE.split("\n")[0], "system:tool-summary"),
        (summary_mw.SUMMARY_HUMAN_TEMPLATE.split("\n")[0], "summary input"),
        (summary_mw.QUESTION_SYSTEM_TEMPLATE.split("\n")[0], "system:condense"),
        (summary_mw.QUESTION_CONDENSE_INSTRUCTIONS.split("{")[0], "condense segment"),  # the text before its first value
        (tool_ctx_control_mw.MESSAGE_CONDENSE_INSTRUCTIONS[:40], "condense input"),
        ("**Initial message:**", "tool-summary input"),
        ("**Previous Summary:**", "tool-summary input"),
    )
    return stage, starts


def _input_label(text: str) -> Optional[str]:
    """`input: N items id, id, … (+ context) (size)` for a stage payload; None when `text` is not one."""
    try:
        data = json.loads(text)
    except ValueError:
        return None
    if not isinstance(data, dict):
        return None
    items = data.get("items")
    if items is None and "id" in data and "plugin_output" in data:
        items = [data]  # one finding on its own, as strip sends it
    if items is None:
        items = (data.get("to_enrich") or {}).get("items")
    if not isinstance(items, list):
        return None
    ids = [str(item.get("id")) for item in items if isinstance(item, dict)]
    shown = ", ".join(ids[:3]) + (", …" if len(ids) > 3 else "")
    context = len((data.get("context") or {}).get("items") or [])
    extra = f" + {context} context" if context else ""
    return f"input: {len(ids)} item{'' if len(ids) == 1 else 's'} {shown}{extra} ({len(text):,} chars)"


def message_label(kind: str, text: str, name: Optional[str] = None,
                  tool_calls: Optional[list[dict[str, Any]]] = None) -> str:
    """A short label for one message, e.g. `system:STRIP`, `input: 1 item T4.V20 (39,813 chars)` or `feedback: …`."""
    stripped = text.lstrip()
    stage, starts = _known_prompts()
    if kind == "system" and text in stage:
        return f"system:{stage[text]}"
    for start, label in starts:
        if start and stripped.startswith(start):
            return label
    if kind == "system":
        return f"system ({len(text):,} chars)"
    if kind == "human":
        if (label := _input_label(text)) is not None:
            return label
        if stripped.startswith(("#", "Your reply", "Your last reply")) or "Return ONLY these ids" in text \
                or "Return the complete priority order" in text:
            meaningful = "\n".join(line for line in text.splitlines() if not line.startswith("#"))
            return f"feedback: {_one_line(meaningful)}"
        return f"human: {_one_line(text)} ({len(text):,} chars)"
    if kind == "ai":
        calls = ", ".join(str(c.get("name")) for c in tool_calls or [])
        return f"ai: calls {calls}" if calls else f"ai ({len(text):,} chars)"
    if kind == "tool":
        return f"tool {name or ''} ({len(text):,} chars)".replace("  ", " ")
    return f"{kind} ({len(text):,} chars)"
