"""Factories for the agent middlewares, sized from the current model's context."""
from langchain.agents.middleware import AgentMiddleware
from src.llm_clients import context_share, resolve_llm_api
from .tool_trace_mw import ToolTraceMiddleware
from .tool_ctx_control_mw import ToolCtxControlMiddleware
from .summary_mw import CustomSummaryMiddleware
from typing import Any


AnyMiddleware = AgentMiddleware[Any, Any, Any]


def _summary_llm():
    """A copy of the active client tagged as summarizer, so the trace can tell its calls from agent calls."""
    return resolve_llm_api().model_copy(update={"tags": ["trace_role:summary"]})


class CustomMW:
    """The middlewares the pipeline uses, with limits as shares of the model's context."""

    @staticmethod
    def tool_trace() -> AnyMiddleware:
        """The tool trace middleware; it must be last in the list (innermost) to record raw tool output."""
        return ToolTraceMiddleware()

    @staticmethod
    def tool_ctx_control(**kwargs) -> AnyMiddleware:
        """The tool-output summarizer, triggered at 40% of the context."""
        return ToolCtxControlMiddleware(llm=_summary_llm(),
                                        trigger=context_share(0.40),
                                        splitSize=context_share(0.30),
                                        maxInitialMessageTokens=context_share(0.15),
                                        **kwargs)

    @staticmethod
    def summarization(question_share: float = 0.45, **kwargs) -> AnyMiddleware:
        """The conversation summarizer, triggered at 70% of the context; a first message over `question_share` is shortened."""
        return CustomSummaryMiddleware(llm=_summary_llm(),
                                       trigger=context_share(0.70),
                                       max_question_tokens=context_share(question_share),
                                       summary_chunk_size=context_share(0.30),
                                       context_tokens=context_share(1.0),
                                       **kwargs)
