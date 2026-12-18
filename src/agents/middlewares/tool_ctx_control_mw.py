"""Agent middleware that summarizes a tool output too large for the context."""
from __future__ import annotations

import logging
from collections.abc import Awaitable, Callable, Sequence

from langchain.agents.middleware import AgentMiddleware
from langchain.tools.tool_node import ToolCallRequest
from langchain_core.language_models import BaseChatModel
from langchain_core.messages import BaseMessage, HumanMessage, SystemMessage, ToolMessage
from langgraph.types import Command

from src.context_budget.tokens import split_text_by_tokens, token_counter_text

logger = logging.getLogger("RUNLOG")  # the target's log file; warnings also reach the console

DEFAULT_SYS_PROMPT = "No agent system instructions were available. Summarize the tool output faithfully, preserving concrete facts, numbers, and findings."

SUMMARY_SYSTEM_TEMPLATE = """You are summarizing a large tool output so it fits within the agent's context limit.

The agent you are assisting operates under the following system instructions:

---
{agent_sys_prompt}
---

Using those instructions as your guide for what matters, extract and preserve the information from the tool output that the agent will need to continue its task. Discard formatting noise, repeated boilerplate, and anything irrelevant to the agent's stated goals. Reply with the summary only, in plain text, not in the agent's reply format."""

MESSAGE_CONDENSE_INSTRUCTIONS = "The text below is the user's original message/request. It's too large to repeat in full alongside every segment being summarized, so condense it - preserve every specific detail, constraint, and sub-question; only cut redundancy and filler."


class ToolCtxControlMiddleware(AgentMiddleware):
    """Replace a tool output over `trigger` tokens with an LLM summary made segment by segment."""

    def __init__(
        self,
        llm: BaseChatModel,
        sys_prompt: str | None = None,
        trigger: int = 100_000,
        splitSize: int = 80_000,
        maxInitialMessageTokens: int = 40_000,
        **kwargs,
    ):
        """Store the summarizer client and token limits; `sys_prompt` is the agent's own prompt, which create_agent keeps out of state."""
        super().__init__(**kwargs)

        self.trigger = trigger
        self.split_size = splitSize
        self.sys_prompt = sys_prompt
        self.max_initial_message_tokens = maxInitialMessageTokens
        self.llm = llm

    async def awrap_tool_call(
        self,
        request: ToolCallRequest,
        handler: Callable[[ToolCallRequest], Awaitable[ToolMessage | Command]],
    ) -> ToolMessage | Command:
        """Run the tool and return its result, summarized when it is over `trigger` tokens."""
        try:
            result = await handler(request)

            if not isinstance(result, ToolMessage):
                return result

            result_content = str(result.content)
            token_count = token_counter_text(result_content)

            if token_count <= self.trigger:
                return result

            logger.info(f"Tool output size (~{token_count} tokens) exceeds trigger ({self.trigger} tokens). Summarizing...")

            messages = request.state.get("messages", [])

            # Pull the agent's real system prompt and initial user message
            # out of the live conversation, wherever they actually sit,
            # instead of assuming fixed positions.
            sys_prompt = self._resolve_sys_prompt(messages)
            initial_message = self._resolve_initial_message(messages)

            content = await self.summarize(initial_message, result_content, sys_prompt)

            output_tokens = token_counter_text(content)

            logger.info(f"Tool Context Control Middleware - summarized tool output from ~{token_count} to ~{output_tokens} tokens")

            # Preserve the original ToolMessage metadata instead of
            # constructing a brand-new ToolMessage with only the
            # tool_call_id.
            return result.model_copy(update={"content": content})

        except Exception as e:
            logger.error(f"Tool execution failed: {e}", extra={"markup": False})
            raise

    def _resolve_sys_prompt(self, messages: Sequence[BaseMessage]) -> str:
        """The agent's prompt to steer the summary: the given one, else one in state, else a default."""
        if self.sys_prompt:
            return self.sys_prompt

        system_message = next((m for m in messages if isinstance(m, SystemMessage)), None)

        if system_message is None:
            logger.debug("No SystemMessage found in state; using the default prompt.")
            return DEFAULT_SYS_PROMPT

        return str(system_message.content)

    def _resolve_initial_message(self, messages: Sequence[BaseMessage]) -> str:
        """The first HumanMessage's text (the agent's task input), or "" when there is none."""
        human_message = next((m for m in messages if isinstance(m, HumanMessage)), None)

        if human_message is None:
            return ""

        return str(human_message.content)

    async def _condense_initial_message_if_needed(self, message: str) -> str:
        """Condense `message` with the LLM when it is over the limit, since it is repeated with every segment."""
        if not message:
            return message

        message_tokens = token_counter_text(message)

        if message_tokens <= self.max_initial_message_tokens:
            return message

        logger.debug(f"Initial message is large (~{message_tokens} tokens); condensing to fit within ~{self.max_initial_message_tokens} tokens.")

        segments = split_text_by_tokens(message, self.max_initial_message_tokens)
        condensed = ""

        for segment in segments:
            if condensed:
                prompt = f"{MESSAGE_CONDENSE_INSTRUCTIONS}\n\n**Condensed so far:**\n{condensed}\n\n**Next part:**\n{segment}"
            else:
                prompt = f"{MESSAGE_CONDENSE_INSTRUCTIONS}\n\n{segment}"

            response = await self.llm.ainvoke([HumanMessage(content=prompt)])
            condensed = str(response.content)

        logger.debug(f"Condensed initial message from ~{message_tokens} to ~{token_counter_text(condensed)} tokens")

        return condensed

    async def summarize(self, initial_message: str, content: str, sys_prompt: str) -> str:
        """Summarize `content` segment by segment, each on top of the summary so far, steered by `sys_prompt`."""
        initial_message = await self._condense_initial_message_if_needed(initial_message)
        initial_message_block = f"**Initial message:**\n{initial_message}" if initial_message else ""

        segments = split_text_by_tokens(content, self.split_size)

        logger.debug(f"Summarizing content in {len(segments)} segments")

        summary_system_message = SystemMessage(content=SUMMARY_SYSTEM_TEMPLATE.format(agent_sys_prompt=sys_prompt))

        previous_summary = ""

        for i, segment in enumerate(segments):
            logger.debug(f"Processing segment {i + 1}/{len(segments)}")

            # This is intentionally your original prompt structure.
            messages = [
                summary_system_message,
                HumanMessage(
                    content=f"{initial_message_block}\n\n**Previous Summary:**\n{previous_summary}\n\n**Current Segment:**\n{segment}"
                ),
            ]

            response = await self.llm.ainvoke(messages)

            previous_summary = str(response.content)
            logger.debug("Segment summary generated")  # the summary text itself is in the trace

        summary = (
            "**Tool output summary**\n"
            "The original tool output exceeded the context limit "
            "and was automatically summarized.\n\n"
            f"{previous_summary}"
        )

        logger.debug(f"Final summary completed: ~{token_counter_text(summary)} estimated tokens")

        return summary