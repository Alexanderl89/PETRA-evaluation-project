"""Agent middleware that summarizes the conversation when it grows past a token limit."""
from __future__ import annotations

import logging
from typing import Sequence
from typing import Any

from langchain.agents.middleware import AgentMiddleware, AgentState
from langchain_core.messages import (
    AIMessage,
    BaseMessage,
    HumanMessage,
    RemoveMessage,
    SystemMessage,
    ToolMessage,
    AnyMessage
)
from langchain_core.language_models import BaseChatModel
from langgraph.graph.message import REMOVE_ALL_MESSAGES
from langgraph.runtime import Runtime

from src.context_budget.tokens import CHARS_PER_TOKEN, split_text_by_tokens, token_counter, token_counter_text

logger = logging.getLogger("RUNLOG")  # the target's log file; warnings also reach the console

DEFAULT_SYS_PROMPT = "No agent system instructions were available. Summarize the conversation faithfully, preserving concrete facts, numbers, decisions, and open next steps."

SUMMARY_SYSTEM_TEMPLATE = """You are condensing a long conversation history so it fits within the agent's context limit.

The agent you are assisting operates under the following system instructions:

---
{sys_prompt}
---

Using those instructions as your guide for what matters, summarize the conversation excerpt you're given below. Keep all relevant information that may be required or needed to answer the user's original question."""

SUMMARY_HUMAN_TEMPLATE = """**User's original question:**
{initial_question}

--------------------------

{messages}"""

QUESTION_SYSTEM_TEMPLATE = """You are shortening one part of a request that is too large for an agent's context limit.

The agent will work on the shortened request under the following system instructions:

---
{sys_prompt}
---

Use those instructions only as a guide to what matters. Do not do the agent's task and do not use its reply format: reply with the shortened text only, in plain text, with no JSON, no code fence and nothing before or after it."""

QUESTION_CONDENSE_INSTRUCTIONS = """Shorten the part below, part {index} of {count} of the request. Keep every distinct fact, number, version, name and identifier, and every port and service label such as [443/tcp https]. Only remove repetition and filler. If it is a long list of similar lines, keep representative lines and say how many there were. Reply with at most about {max_chars} characters.

**Part {index} of {count}:**

{segment}"""

# A part this small that still gets an empty or cut-off reply is not split again: the request fails.
MIN_SEGMENT_TOKENS = 200

SUMMARY_SEPARATOR = "\n\nSUMMARY OF PREVIOUS CONTEXT:\n\n"

class CustomSummaryMiddleware(AgentMiddleware):
    """Before each model call, condense an oversized first question and summarize old history past `trigger` tokens."""
 
    def __init__(
        self,
        llm: BaseChatModel,
        trigger: int = 120_000,
        summary_chunk_size: int = 80_000,
        max_question_tokens: int = 80_000,
        context_tokens: int = 180_000,
        sys_prompt: str | None = None,
        **kwargs,
    ):
        """Store the summarizer client and token limits; `sys_prompt` is the agent's own prompt, which create_agent keeps out of state."""
        super().__init__(**kwargs)
 
        self.llm = llm
        self.sys_prompt = sys_prompt
        self.trigger = trigger
        self.summary_chunk_size = summary_chunk_size
        self.max_question_tokens = max_question_tokens
        self.context_tokens = context_tokens  # what one request to the model may use, its reply included
        self.question_segment_size = max_question_tokens // 2
        self._condensed: dict[str, str] = {}  # first question -> its shortened text, reused by later tries
 
    async def abefore_model(self, state: AgentState, runtime: Runtime) -> dict[str, Any] | None:
        """Return the shortened message list when the question or history is too large, else None."""
 
        messages = state.get("messages", [])
        
        if not messages:
            logger.debug("Summary Middleware - Processing messages")
            logger.debug("Currently no messages to check")
            return None
 
        changed = False
 
        # CHECK AND UPDATE INTIAL MESSAGE
        initial_question = self._resolve_initial_question(messages)
        question_tokens = token_counter_text(initial_question)
 
        if question_tokens > self.max_question_tokens:
            logger.debug("Summary Middleware - Processing messages")
            logger.debug(f"Initial question is to large (~{question_tokens} tokens); condensing to fit within ~{self.max_question_tokens} tokens.")
            # A failure is raised, not swallowed: sending the original would overflow the
            # context for sure, and the target then fails with the real cause.
            messages = await self._condense_initial_question(initial_question, messages)
            changed = True
            
            new_initial_question = self._resolve_initial_question(messages)
            logger.debug(f"Condensed initial question from ~{question_tokens} to ~{token_counter_text(new_initial_question)} tokens")
 
        total_token_count = self._get_token_count(messages)
        if total_token_count < self.trigger:
            return self._replace_all(messages) if changed else None
        
        # CHECK THE WHOLE MESSAGE LIST AND SUMMARIZE
        logger.info(f"Token limit reached (~{total_token_count}/{self.trigger}). Summarizing conversation history...")
        
        keep_messages = self._determine_messages_to_keep(messages)
        first_msg = self._find_first_human_message(messages)
        sys_msg = self._find_sys_prompt(messages)
 
        extended_keep_messages = ([first_msg] + keep_messages) if first_msg else keep_messages
        extended_keep_messages = ([sys_msg] + extended_keep_messages) if sys_msg else extended_keep_messages
 
        keep_ids = {id(message) for message in extended_keep_messages}
        messages_to_summarize =  [message for message in messages if id(message) not in keep_ids]
 
        if not messages_to_summarize:
            return self._replace_all(messages) if changed else None
 
        logger.info(f"Summary Middleware - total={len(messages)}, summarize={len(messages_to_summarize)}, keep={len(keep_messages)}")
 
 
        # A failure is raised, not swallowed: the unsummarized history would overflow the context.
        summary = await self._summarize_messages(messages_to_summarize,messages)
 
        new_messages = []
 
        if sys_msg:
            new_messages.append(sys_msg)
 
        initial_question = self._resolve_initial_question(messages)
        first_msg_content = f"{initial_question}{SUMMARY_SEPARATOR}{summary}" if summary else initial_question
 
        if first_msg:
            # Build a new message rather than mutating first_msg in place: the
            # original object is still referenced in the caller's state list, and
            # REMOVE_ALL reassigns ids anyway. model_copy keeps any other attrs.
            new_messages.append(first_msg.model_copy(update={"content": first_msg_content}))
        else:
            new_messages.append(HumanMessage(content=first_msg_content))
 
        new_messages += keep_messages
        new_token_count = self._get_token_count(new_messages)
 
        logger.info(f"Context summarized: {len(messages)} messages reduced to {len(new_messages)} messages")
        logger.info(f"Context reduced from ~{total_token_count} to ~{new_token_count} estimated tokens")
 
        return self._replace_all(new_messages)
 
    @staticmethod
    def _replace_all(messages: Sequence[BaseMessage]) -> dict[str, Any]:
        """State update that replaces the whole message list with `messages`."""
        return {"messages": [RemoveMessage(id=REMOVE_ALL_MESSAGES), *messages]}
 
    @staticmethod
    def _format_for_summary(message: BaseMessage) -> str:
        """One message as `role: text` for the summarizer, including tool calls and tool names."""
        role = message.type
        if isinstance(message, ToolMessage):
            role = f"tool result ({message.name or message.tool_call_id})"
        text = message.content if isinstance(message.content, str) else str(message.content)
        if isinstance(message, AIMessage) and message.tool_calls:
            calls = "; ".join(f"{c['name']}({c['args']})" for c in message.tool_calls)
            text = f"{text}\n[tool calls: {calls}]" if text else f"[tool calls: {calls}]"
        return f"{role}: {text}"
 
    def _get_token_count(self, messages: Sequence[BaseMessage]) -> int:
        """Approximate tokens of `messages`."""
        return token_counter(messages)
 
    def _find_sys_prompt(self, messages: Sequence[BaseMessage]) -> SystemMessage | None:
        """The first SystemMessage in `messages`, if any."""
        return next((m for m in messages if isinstance(m, SystemMessage)), None)
    
    def _resolve_sys_prompt(self, messages: Sequence[BaseMessage]) -> str:
        """The agent's system prompt for grounding the summary: the given one, else one in state, else a default."""
        if self.sys_prompt:
            return self.sys_prompt
 
        system_message = self._find_sys_prompt(messages)
 
        if system_message is None:
            logger.debug("No SystemMessage found in state; using default_sys_prompt.")
            return DEFAULT_SYS_PROMPT
 
        return str(system_message.content)
 
    def _find_first_human_message(self, messages: Sequence[BaseMessage]) -> HumanMessage | None:
        """The first HumanMessage in `messages`, if any."""
        return next((m for m in messages if isinstance(m, HumanMessage)), None)
 
    def _resolve_previous_summary(self,messages: Sequence[BaseMessage]) -> str:
        """The summary already appended to the first question, or "" when there is none."""
        human_message = self._find_first_human_message(messages)
        
        if human_message is None:
            return ""
 
        content = str(human_message.content)
 
        if SUMMARY_SEPARATOR not in content:
            return ""
 
        return content.split(SUMMARY_SEPARATOR, 1)[1]
 
    def _resolve_initial_question(self, messages: Sequence[BaseMessage]) -> str:
        """The first HumanMessage's text without any summary appended to it."""
        human_message = self._find_first_human_message(messages)
 
        if human_message is None:
            return ""
 
        return str(human_message.content).split(SUMMARY_SEPARATOR)[0]
 
    def _determine_messages_to_keep(self, messages: Sequence[BaseMessage]) -> list[BaseMessage]:
        """The newest turn to keep unsummarized: the last AIMessage and the messages after it."""
        keep: list[BaseMessage] = []
        for msg in reversed(messages):
 
            if isinstance(msg, HumanMessage):
                keep.insert(0,msg)
 
            if isinstance(msg, ToolMessage):
                keep.insert(0,msg)
 
            if isinstance(msg, AIMessage):
                keep.insert(0,msg)
                break
  
        return keep
 
    async def _condense_initial_question(self,initial_question:str, messages: Sequence[BaseMessage]) -> list[BaseMessage]:
        """The messages with the first question shortened to max_question_tokens, reusing an earlier shortening of the same text."""
        condensed = self._condensed.get(initial_question)
        if condensed is None:
            condensed = await self._condense_text(initial_question, self._resolve_sys_prompt(messages))
            self._condensed[initial_question] = condensed

        previous_summary = self._resolve_previous_summary(messages)
        new_content = f"{condensed}{SUMMARY_SEPARATOR}{previous_summary}" if previous_summary else condensed

        first_human_message = self._find_first_human_message(messages)
        updated_messages = (
                    [m.model_copy(update={"content": new_content}) if m is first_human_message else m for m in messages]
                    if first_human_message is not None else list(messages)
                )

        return updated_messages

    async def _condense_text(self, text: str, sys_prompt: str) -> str:
        """`text` shortened in rounds until it fits max_question_tokens, each round reading every part once; raises when it cannot."""
        system = SystemMessage(content=QUESTION_SYSTEM_TEMPLATE.format(sys_prompt=sys_prompt))
        segment_tokens = self._segment_tokens(system)
        before, rounds = token_counter_text(text), 0
        while token_counter_text(text) > self.max_question_tokens:
            rounds += 1
            segments = split_text_by_tokens(text, segment_tokens)
            # Each part gets its share of the limit, and never more than its own size.
            max_chars = max(1, min(int(self.max_question_tokens * CHARS_PER_TOKEN / len(segments)),
                                   int(segment_tokens * CHARS_PER_TOKEN)))
            parts = []
            for index, segment in enumerate(segments, start=1):
                logger.debug(f"Summary Middleware - round {rounds}, shortening part {index}/{len(segments)}")
                parts.append(await self._condense_segment(system, segment, index, len(segments), max_chars))
            shorter = "\n\n".join(parts)
            if token_counter_text(shorter) >= token_counter_text(text):
                raise RuntimeError(f"Shortening the request did not make it shorter in round {rounds} "
                                   f"(~{token_counter_text(text)} tokens); it would not fit the model's context.")
            text = shorter
        logger.info(f"Summary Middleware - first message too large (~{before} tokens, limit {self.max_question_tokens}); "
                    f"shortened to ~{token_counter_text(text)} tokens in {rounds} round(s)")
        return text

    def _segment_tokens(self, system: SystemMessage) -> int:
        """The largest part that fits one request with room for an equally large reply; raises when the context is too small."""
        overhead = token_counter_text(system.content) + token_counter_text(
            QUESTION_CONDENSE_INSTRUCTIONS.format(index=0, count=0, max_chars=0, segment=""))
        room = (self.context_tokens - overhead) // 2
        if room < MIN_SEGMENT_TOKENS:
            raise RuntimeError(f"The model's context ({self.context_tokens} tokens) is too small to shorten the request.")
        return min(self.question_segment_size, room)

    async def _condense_segment(self, system: SystemMessage, segment: str, index: int, count: int, max_chars: int) -> str:
        """One part shortened; an empty or cut-off reply is never used: the part is split in two and both halves are shortened."""
        response = await self.llm.ainvoke([system, HumanMessage(content=QUESTION_CONDENSE_INSTRUCTIONS.format(
            index=index, count=count, max_chars=max_chars, segment=segment))])
        text = str(response.content).strip()
        cut = (getattr(response, "response_metadata", None) or {}).get("finish_reason") == "length"
        if text and not cut:
            return text
        size = token_counter_text(segment)
        if size <= MIN_SEGMENT_TOKENS:
            raise RuntimeError(f"Part {index}/{count} of the request got an {'cut-off' if cut else 'empty'} reply "
                               f"and is too small to split ({size} tokens).")
        logger.debug(f"Summary Middleware - part {index}/{count}: {'cut-off' if cut else 'empty'} reply; splitting it in two")
        halves = split_text_by_tokens(segment, max(size // 2, 1))
        return "\n\n".join([await self._condense_segment(system, half, index, count, max(1, max_chars // len(halves)))
                             for half in halves])
 
    async def _summarize_messages(self, summarize_messages: Sequence[BaseMessage], 
                                  messages: Sequence[BaseMessage]) -> str:
        """Summarize `summarize_messages` chunk by chunk, each chunk on top of the summary so far."""
        messages_formatted = "\n--------------------------\n".join(self._format_for_summary(message) for message in summarize_messages)
 
        chunks = split_text_by_tokens(messages_formatted, self.summary_chunk_size)
 
        logger.info(f"Summary Middleware - processing history in {len(chunks)} summary chunk(s)")
 
        sys_prompt = self._resolve_sys_prompt(messages)
        summary_system_message = SystemMessage(content=SUMMARY_SYSTEM_TEMPLATE.format(sys_prompt=sys_prompt))
 
        initial_question = self._resolve_initial_question(messages)
        previous_summary = self._resolve_previous_summary(messages)
        for index, chunk in enumerate(chunks, start=1):
            logger.debug(f"Summary Middleware - processing chunk {index}/{len(chunks)}")
 
            # Preserve your original prompt.
            #
            # On subsequent chunks, the previous summary becomes part
            # of the context being summarized.
            if previous_summary:
                summary_input = f"SUMMARY OF PREVIOUS CHUNKS:\n\n{previous_summary}\n\nNEXT PART OF CONVERSATION:\n\n{chunk}"
            else:
                summary_input = chunk
 
            human_message = HumanMessage(
                content=SUMMARY_HUMAN_TEMPLATE.format(initial_question=initial_question, messages=summary_input)
            )
 
            response = await self.llm.ainvoke([summary_system_message, human_message])
 
            previous_summary = str(response.content)
 
        return previous_summary