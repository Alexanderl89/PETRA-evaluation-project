import logging
import pytest
from langchain.messages import HumanMessage, AIMessage, ToolMessage, RemoveMessage
from langchain.agents.middleware import AgentState

logger = logging.getLogger("TEST-MIDDLEWARE")
logger.setLevel(logging.DEBUG)

# The middleware's summarization entry point is the async ``abefore_model`` and it
# decides whether to summarize from an *approximate token count of the messages
# themselves* (src/context_budget/tokens.py token_counter), not from any response_metadata the
# messages carry. So these tests drive the trigger with a low threshold the real
# message text clears, and mock the summarizer LLM's async ``ainvoke``.
TRIGGER = 10


# ============================================
# MOCK LLM FIXTURES
# ============================================

@pytest.fixture
def mock_llm(mocker):
    """Mock LLM for summary generation. The middleware calls ``ainvoke``; the
    returned object exposes ``.content`` (the generated summary text)."""
    llm = mocker.Mock()
    mock_response = mocker.Mock()
    mock_response.content = "This is a summary of the conversation."
    mock_response.id = "TEST ID"
    llm.ainvoke = mocker.AsyncMock(return_value=mock_response)
    return llm

@pytest.fixture
def mock_runtime(mocker):
    """Mock Runtime object."""
    return mocker.Mock()

# ============================================
# MESSAGE FIXTURES
# ============================================

@pytest.fixture
def simple_messages():
    return [
        HumanMessage(content="Initial question"),
        AIMessage(content="First response"),
        HumanMessage(content="Follow up question"),
        AIMessage(content="Second response"),
        HumanMessage(content="Another question"),
        AIMessage(content="Third response"),
    ]

@pytest.fixture
def messages_default():
    return [HumanMessage(content="Initial question"),
        AIMessage(content="First response",
                  tool_calls=[{"id": "call_121", "name": "tool1", "args": {}}]),
        ToolMessage(content="First tool result", tool_call_id="call_121"),
        AIMessage(content="Second response",
                  tool_calls=[{"id": "call_122", "name": "tool2", "args": {}}]),
        ToolMessage(content="Second tool result", tool_call_id="call_122")]


# ============================================
# BASIC FUNCTIONALITY TESTS
# ============================================

# ============================================
# MESSAGE NOT BREAKING CHAIN
# ============================================

async def _run_summary_before_model(mock_llm, mock_runtime, messages, trigger):
    """Shared helper: build a CustomSummaryMiddleware and run the async
    ``abefore_model`` over the given messages. Not test_-prefixed so pytest
    never collects it as a test itself; used by both test_summary_simple and
    test_summary_update_two_iterations so neither invokes the other."""
    from src.agents.middlewares.summary_mw import CustomSummaryMiddleware

    middleware = CustomSummaryMiddleware(llm=mock_llm, trigger=trigger)
    state = AgentState(messages=messages)
    return await middleware.abefore_model(state, mock_runtime)


def _assert_separator_between(full_text, before, after):
    """Assert `before` and `after` both appear as substrings of full_text,
    in that order, with some separator/header text between them - without
    pinning to the exact reconstructed string."""
    assert before in full_text
    assert after in full_text
    start_of_before = full_text.index(before)
    end_of_before = start_of_before + len(before)
    start_of_after = full_text.index(after, end_of_before)
    assert start_of_after > end_of_before, (
        f"expected {after!r} to appear after {before!r} with a separator in between, "
        f"got: {full_text!r}"
    )
    separator = full_text[end_of_before:start_of_after]
    assert separator.strip() != "", (
        f"expected some separator/header text between {before!r} and {after!r}, "
        f"got none: {full_text!r}"
    )


@pytest.fixture
async def summarized_messages(mock_llm, mock_runtime, simple_messages):
    """Run the middleware once over simple_messages (same setup
    test_summary_simple exercises) and hand back the summarized tail
    (result['messages'][1:]) for tests that need a pre-summarized starting
    point, without calling test_summary_simple as a function.

    result['messages'][0] is the RemoveMessage(REMOVE_ALL) sentinel the
    middleware prepends, so the tail (the rebuilt first message + kept
    messages) starts at index 1.
    """
    result = await _run_summary_before_model(mock_llm, mock_runtime, simple_messages, trigger=TRIGGER)
    return result['messages'][1:]


async def test_summary_simple(mock_llm, mock_runtime, simple_messages):
    """Once the trigger token threshold is crossed, abefore_model replaces the older
    messages with a single summary-bearing first message, keeping only that plus the
    latest message (a RemoveMessage(REMOVE_ALL) sentinel leads the returned list)."""
    messages = simple_messages

    result = await _run_summary_before_model(mock_llm, mock_runtime, messages, trigger=TRIGGER)

    assert result is not None
    assert "messages" in result
    # [RemoveMessage(REMOVE_ALL), HumanMessage(first + summary), last AIMessage]
    assert len(result['messages']) == 3
    assert messages[-1] in result['messages']

    logger.info(f"MESSAGES : {result['messages']}")

    _assert_separator_between(
        result['messages'][1].content,
        messages[0].content,
        str(mock_llm.ainvoke.return_value.content),
    )

async def test_summary_end_with_pending_tool_call(mock_llm, mock_runtime, messages_default):
    """When the last AIMessage has pending tool_calls with no matching ToolMessage yet,
    _determine_messages_to_keep keeps just that final message (it never returns the whole
    conversation), so summarization still runs and the pending-tool-call message is the
    retained tail."""
    messages = messages_default + [
        AIMessage(content="Third response",
                  tool_calls=[{"id": "call_123", "name": "tool3", "args": {}}])
    ]

    result = await _run_summary_before_model(mock_llm, mock_runtime, messages, trigger=TRIGGER)

    assert result is not None
    assert "messages" in result
    # [RemoveMessage, HumanMessage(first + summary), pending-tool-call AIMessage]
    assert len(result['messages']) == 3
    assert messages[-1] in result['messages']
    assert messages[-2] not in result['messages']

async def test_summary_update_two_iterations(mock_llm, mock_runtime, summarized_messages):
    """Running abefore_model a second time, starting from an already-summarized history,
    re-triggers summarization and folds the new content into an updated summary message
    rather than stacking summaries endlessly."""
    messages = summarized_messages
    messages += [AIMessage(content="Second iteration")]

    mock_llm.ainvoke.return_value.content = "Second iteration update!"
    result = await _run_summary_before_model(mock_llm, mock_runtime, messages, trigger=TRIGGER)

    assert result is not None
    assert "messages" in result
    assert len(result['messages']) == 3
    assert messages[-1] in result['messages']

    logger.info(f"MESSAGES : {result['messages']}")

    _assert_separator_between(
        result['messages'][1].content,
        "Initial question",
        "Second iteration update!",
    )


@pytest.mark.asyncio
async def test_failed_condense_of_a_too_large_question_raises_instead_of_sending_it(mock_llm, mock_runtime):
    """Sending the original would overflow the context for sure, so the error fails the target."""
    from src.agents.middlewares.summary_mw import CustomSummaryMiddleware

    mock_llm.ainvoke.side_effect = ConnectionError("Connection error.")
    middleware = CustomSummaryMiddleware(llm=mock_llm, max_question_tokens=100)
    state = AgentState(messages=[HumanMessage(content="x " * 2_000)])
    with pytest.raises(ConnectionError):
        await middleware.abefore_model(state, mock_runtime)


@pytest.mark.asyncio
async def test_failed_history_summary_raises_instead_of_sending_the_history(mock_llm, mock_runtime, simple_messages):
    """The unsummarized history is over the trigger, so it is not sent; the error fails the target."""
    from src.agents.middlewares.summary_mw import CustomSummaryMiddleware

    mock_llm.ainvoke.side_effect = RuntimeError("summary failed")
    middleware = CustomSummaryMiddleware(llm=mock_llm, trigger=TRIGGER)
    with pytest.raises(RuntimeError, match="summary failed"):
        await middleware.abefore_model(AgentState(messages=simple_messages), mock_runtime)


@pytest.mark.asyncio
async def test_tool_summary_is_steered_by_the_stage_prompt(mock_llm):
    """create_agent keeps the system prompt out of state, so the stage's prompt is passed in."""
    from src.agents.middlewares.tool_ctx_control_mw import DEFAULT_SYS_PROMPT, ToolCtxControlMiddleware

    middleware = ToolCtxControlMiddleware(llm=mock_llm, sys_prompt="ENRICH TASK", trigger=10, splitSize=1_000)
    sys_prompt = middleware._resolve_sys_prompt([HumanMessage(content="input")])
    assert sys_prompt == "ENRICH TASK"
    await middleware.summarize("input", "tool output " * 50, sys_prompt)
    system_message = mock_llm.ainvoke.call_args.args[0][0]
    assert "ENRICH TASK" in system_message.content

    without = ToolCtxControlMiddleware(llm=mock_llm)
    assert without._resolve_sys_prompt([HumanMessage(content="input")]) == DEFAULT_SYS_PROMPT


# ============================================
# PINNED: what does not change when an oversized first message is handled differently
# ============================================

HISTORY_SYSTEM = ("You are condensing a long conversation history so it fits within the agent's context limit.\n\n"
                  "The agent you are assisting operates under the following system instructions:\n\n---\nSTAGE PROMPT\n---\n\n"
                  "Using those instructions as your guide for what matters, summarize the conversation excerpt you're given "
                  "below. Keep all relevant information that may be required or needed to answer the user's original question.")
HISTORY_HUMAN = ("**User's original question:**\nInitial question\n\n--------------------------\n\n"
                 "ai: First response\n--------------------------\nhuman: Follow up question\n--------------------------\n"
                 "ai: Second response\n--------------------------\nhuman: Another question")


@pytest.mark.asyncio
async def test_history_summary_sends_and_returns_exactly_what_it_did(mock_llm, mock_runtime, simple_messages):
    from src.agents.middlewares.summary_mw import CustomSummaryMiddleware

    mock_llm.ainvoke.return_value.content = "SUMMARY"
    middleware = CustomSummaryMiddleware(llm=mock_llm, trigger=TRIGGER, sys_prompt="STAGE PROMPT")
    result = await middleware.abefore_model(AgentState(messages=simple_messages), mock_runtime)
    assert [m.content for m in mock_llm.ainvoke.call_args.args[0]] == [HISTORY_SYSTEM, HISTORY_HUMAN]
    assert [(type(m).__name__, m.content) for m in result["messages"][1:]] == [
        ("HumanMessage", "Initial question\n\nSUMMARY OF PREVIOUS CONTEXT:\n\nSUMMARY"), ("AIMessage", "Third response")]


@pytest.mark.asyncio
async def test_a_first_message_that_fits_is_sent_unchanged(mock_llm, mock_runtime):
    from src.agents.middlewares.summary_mw import CustomSummaryMiddleware

    middleware = CustomSummaryMiddleware(llm=mock_llm, trigger=10_000, max_question_tokens=1_000, context_tokens=4_000)
    assert await middleware.abefore_model(AgentState(messages=[HumanMessage(content="x " * 500)]), mock_runtime) is None
    mock_llm.ainvoke.assert_not_called()


# ============================================
# A first message that is too large: read in full, shortened in rounds, within the limits
# ============================================

def reply(content, finish="stop"):
    return AIMessage(content=content, response_metadata={"finish_reason": finish})


class ScriptedLLM:
    """A summarizer that answers each request with `answer(part)` and records the requests."""

    def __init__(self, answer):
        self.answer, self.requests = answer, []

    async def ainvoke(self, messages):
        self.requests.append(messages)
        return self.answer(messages[1].content.split(":**\n\n", 1)[1])


def part_of(request) -> str:
    return request[1].content.split(":**\n\n", 1)[1]


def shorten(llm, text, max_question_tokens=1_000, context_tokens=4_000, sys_prompt="STAGE PROMPT"):
    from src.agents.middlewares.summary_mw import CustomSummaryMiddleware
    middleware = CustomSummaryMiddleware(llm=llm, trigger=10**9, max_question_tokens=max_question_tokens,
                                         context_tokens=context_tokens, sys_prompt=sys_prompt)
    return middleware, middleware.abefore_model(AgentState(messages=[HumanMessage(content=text)]), None)


LONG = "".join(f"line {k:05} of evidence on 443/tcp\n" for k in range(2_000))  # ~ 38,000 tokens estimated


@pytest.mark.asyncio
async def test_every_part_is_read_once_and_the_result_fits():
    from src.context_budget.tokens import token_counter_text
    llm = ScriptedLLM(lambda part: reply(f"S{len(part)}"))
    _, run = shorten(llm, LONG)
    result = await run
    assert "".join(part_of(r) for r in llm.requests) == LONG  # every character, once, in order
    assert token_counter_text(result["messages"][1].content) <= 1_000
    for request in llm.requests:  # each request leaves room for a reply as large as its part
        assert sum(token_counter_text(m.content) for m in request) + token_counter_text(part_of(request)) <= 4_000


@pytest.mark.asyncio
async def test_the_agent_prompt_guides_a_plain_text_shortening():
    llm = ScriptedLLM(lambda part: reply("short"))
    _, run = shorten(llm, LONG, sys_prompt="Return ONLY a JSON block with an id")
    await run
    system = llm.requests[0][0].content
    assert "Return ONLY a JSON block with an id" in system and "plain text" in system and "no JSON" in system
    assert "[443/tcp https]" in llm.requests[0][1].content  # labels are kept


@pytest.mark.asyncio
async def test_a_text_still_too_long_after_one_round_is_shortened_again():
    from src.context_budget.tokens import token_counter_text
    llm = ScriptedLLM(lambda part: reply(part[: len(part) // 3]))  # every reply is a third of its part
    _, run = shorten(llm, LONG)
    result = await run
    assert token_counter_text(result["messages"][1].content) <= 1_000
    first = [r for r in llm.requests if "of evidence" in part_of(r) and part_of(r).startswith("line 00000")]
    assert len(first) >= 2  # the start of the text was read again in a later round


@pytest.mark.parametrize("bad", [reply(""), reply("cut", "length")])
@pytest.mark.asyncio
async def test_an_empty_or_cut_off_reply_is_never_used_its_part_is_split_up(bad):
    calls = []

    def answer(part):
        calls.append(part)
        return bad if len(calls) == 1 else reply(f"S{len(part)}")
    llm = ScriptedLLM(answer)
    _, run = shorten(llm, LONG)
    result = await run
    from src.context_budget.tokens import split_text_by_tokens, token_counter_text
    first_part = calls[0]
    pieces = len(split_text_by_tokens(first_part, token_counter_text(first_part) // 2))  # two, or three when rounding
    assert pieces in (2, 3) and "".join(calls[1:1 + pieces]) == first_part  # the same part again, split up
    assert bad.content not in result["messages"][1].content.split("\n\n")


@pytest.mark.asyncio
async def test_a_small_part_that_still_gets_empty_replies_fails_the_request():
    llm = ScriptedLLM(lambda part: reply(""))
    _, run = shorten(llm, LONG)
    with pytest.raises(RuntimeError, match="too small to split"):
        await run


@pytest.mark.asyncio
async def test_a_round_that_does_not_make_the_text_shorter_fails_the_request():
    llm = ScriptedLLM(lambda part: reply(part + " more"))
    _, run = shorten(llm, LONG)
    with pytest.raises(RuntimeError, match="did not make it shorter"):
        await run


@pytest.mark.asyncio
async def test_a_context_too_small_to_shorten_in_fails_before_any_request():
    llm = ScriptedLLM(lambda part: reply("short"))
    _, run = shorten(llm, LONG, context_tokens=300)
    with pytest.raises(RuntimeError, match="too small to shorten"):
        await run
    assert llm.requests == []


@pytest.mark.asyncio
async def test_a_retry_with_the_same_middleware_reuses_the_shortened_text():
    llm = ScriptedLLM(lambda part: reply("short"))
    middleware, run = shorten(llm, LONG)
    first = await run
    count = len(llm.requests)
    again = await middleware.abefore_model(AgentState(messages=[HumanMessage(content=LONG)]), None)
    assert len(llm.requests) == count and again["messages"][1].content == first["messages"][1].content


def test_shortening_requests_have_their_own_trace_labels():
    from src.agents.middlewares.summary_mw import QUESTION_CONDENSE_INSTRUCTIONS, QUESTION_SYSTEM_TEMPLATE
    from src.llm_clients.trace_labels import message_label
    assert message_label("system", QUESTION_SYSTEM_TEMPLATE.format(sys_prompt="S")) == "system:condense"
    part = QUESTION_CONDENSE_INSTRUCTIONS.format(index=1, count=2, max_chars=9, segment="abc")
    assert message_label("human", part) == "condense segment"


def test_triage_and_enrich_rate_only_by_the_scale_and_describe_their_output_only_by_the_schema():
    from src.agents.prompts import NessusAnalysSysPrompts as Prompts
    from src.agents.prompts.nessus_analys_sys import _SEVERITY_LEVELS
    from src.agents.middlewares.tool_ctx_control_mw import SUMMARY_SYSTEM_TEMPLATE
    for prompt in (Prompts.TRIAGE, Prompts.TRIAGE_PART, Prompts.ENRICH):
        text = prompt.value
        assert _SEVERITY_LEVELS in text and '"$defs"' in text  # the scale, and the schema
        for gone in ("lean to the lower band", "SAME scale", "inconclusive", "RIGHT NOW", "return ONE small",
                     "- `justification`:", "- `title`:"):
            assert gone not in text, gone
    assert "plain text, not in the agent's reply format" in SUMMARY_SYSTEM_TEMPLATE
