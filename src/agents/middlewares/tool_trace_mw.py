"""Record every tool call of an agent in full in the trace and as one line in the run log."""
import json
import logging
from typing import Any

from langchain.agents.middleware import AgentMiddleware
from langchain_core.messages import ToolMessage
from langgraph.errors import GraphBubbleUp

from src.llm_clients.call_trace import content_text, message_hash
from src.llm_clients.reconnect import ServerUnreachableError
from src.trace_sink import first_time_in_trace, trace_event

runlog = logging.getLogger("RUNLOG")

_ARGS_PREVIEW_CHARS = 120


# ---------------------------------------------------------------------------
# Tool calls
# ---------------------------------------------------------------------------

def _args_preview(args: Any) -> str:
    """Tool arguments as JSON, cut to _ARGS_PREVIEW_CHARS for log lines."""
    text = json.dumps(args, ensure_ascii=False, default=str)
    return text if len(text) <= _ARGS_PREVIEW_CHARS else text[:_ARGS_PREVIEW_CHARS] + "..."


class ToolTraceMiddleware(AgentMiddleware):
    """One trace record and one RUNLOG line per tool call, including failed calls."""

    async def awrap_tool_call(self, request, handler):
        """Run the tool and record its raw result; a tool failure is returned to the model as an error message."""
        call = request.tool_call
        name, args = call.get("name"), call.get("args")
        try:
            result = await handler(request)
        except GraphBubbleUp:
            raise  # LangGraph control flow (interrupts), not a tool failure
        except ServerUnreachableError:
            raise  # the model server is gone (e.g. while condensing tool output): stops the run
        except Exception as exc:
            trace_event({"event": "tool_error", "tool": name, "tool_call_id": call.get("id"), "args": args,
                         "error_type": type(exc).__name__, "error": str(exc)})
            runlog.error(f"Tool {name}({_args_preview(args)}) failed: {type(exc).__name__}: {exc}",
                         extra={"markup": False})
            # Returned to the model instead of raised, so a failing tool (e.g. Tavily
            # unreachable) does not crash the agent call and the model can use another tool.
            return ToolMessage(content=f"Tool error: {type(exc).__name__}: {exc}",
                               tool_call_id=call.get("id"), name=name, status="error")
        if isinstance(result, ToolMessage):  # a Command passes through unchanged
            digest = message_hash(result)
            first_time_in_trace(digest)  # later prompts reference this result by hash
            trace_event({"event": "tool_result", "hash": digest, "tool": name, "tool_call_id": call.get("id"),
                         "args": args, "status": result.status, "content": result.content})
            runlog.info(f"Tool {name}({_args_preview(args)}): {len(content_text(result.content))} chars"
                        f"{' (error status)' if result.status == 'error' else ''}", extra={"markup": False})
        return result
