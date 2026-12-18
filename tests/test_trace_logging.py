"""Tests that every tool call is recorded in the trace with the input the model sent.

The paper's check of what went to outside services (Section 5.6, evaluation/tool_inputs.py) reads these records.
"""
import json
from types import SimpleNamespace

import pytest
from langchain.agents import create_agent
from langchain_core.messages import HumanMessage, ToolMessage
from langchain_core.tools import tool

from fake_llm_server import FakeRouter
from src.agents.middlewares import CustomMW
from src.agents.middlewares.tool_trace_mw import ToolTraceMiddleware
from src.llm_clients.registry import ModelRegistry
from src.logging_setup import target_file_log
from src.trace_sink import trace_scope


@pytest.fixture
def router(tmp_path, monkeypatch):
    """A fake local model server that the real client talks to."""
    server = FakeRouter(["model-a"]).start()
    config = tmp_path / "model_config.json"
    config.write_text(json.dumps({"default_model": "model-a", "base_url": server.base_url}))
    monkeypatch.setenv("MODEL_CONFIG_PATH", str(config))
    monkeypatch.setenv("NO_PROXY", "127.0.0.1")
    monkeypatch.setenv("no_proxy", "127.0.0.1")
    ModelRegistry._instance = None
    yield server
    server.stop()
    ModelRegistry._instance = None


def read_trace(path):
    """Every record of a trace file."""
    return [json.loads(line) for line in path.read_text().splitlines()]


def tool_request(args=None, state=None):
    """A tool call request as the middleware receives it."""
    return SimpleNamespace(tool_call={"name": "tool", "id": "c1", "args": args or {}}, state=state)


async def test_tool_call_is_traced_in_full_and_logged_in_one_line(tmp_path):
    message = ToolMessage(content=[{"type": "text", "text": "BLOCK-ONE"}, {"type": "text", "text": "BLOCK-TWO"}],
                          tool_call_id="c1", name="tool")

    async def handler(_):
        return message

    trace, log = tmp_path / "t_trace.jsonl", tmp_path / "t.log"
    with target_file_log(log, trace_path=trace):
        await ToolTraceMiddleware().awrap_tool_call(tool_request({"q": 1}), handler)
    record = read_trace(trace)[0]
    assert record["event"] == "tool_result" and record["args"] == {"q": 1}
    assert "BLOCK-ONE" in json.dumps(record["content"]) and "BLOCK-TWO" in json.dumps(record["content"])
    assert 'Tool tool({"q": 1}): 19 chars' in log.read_text() and "BLOCK-ONE" not in log.read_text()


async def test_tool_error_is_recorded_with_its_input(tmp_path):
    async def handler(_):
        raise RuntimeError("tool broke")

    trace, log = tmp_path / "t_trace.jsonl", tmp_path / "t.log"
    with target_file_log(log, trace_path=trace):
        result = await ToolTraceMiddleware().awrap_tool_call(tool_request({"q": 2}), handler)
    assert result.status == "error" and "RuntimeError: tool broke" in result.content
    record = read_trace(trace)[0]
    assert record["event"] == "tool_error" and record["args"] == {"q": 2}


async def test_real_agent_tool_loop_records_the_tool_input(router, tmp_path):
    @tool
    def lookup(query: str) -> str:
        """Look something up."""
        return f"RAW-RESULT-FOR-{query}"

    router.scripted_messages = [{
        "role": "assistant", "content": "",
        "tool_calls": [{"id": "call-1", "type": "function",
                        "function": {"name": "lookup", "arguments": "{\"query\": \"cve\"}"}}],
    }]
    trace = tmp_path / "t_trace.jsonl"
    agent = create_agent(model=ModelRegistry().client(), tools=[lookup], system_prompt="SYSTEM PROMPT TEXT",
                         middleware=[CustomMW.summarization(sys_prompt="SYSTEM PROMPT TEXT"),
                                     CustomMW.tool_ctx_control(), CustomMW.tool_trace()])
    with target_file_log(tmp_path / "t.log", trace_path=trace, trace_meta={"target": "h"}):
        with trace_scope(stage="enrich_agent", attempt=0):
            await agent.ainvoke({"messages": [HumanMessage(content="find it")]})
    tools = [r for r in read_trace(trace) if r["event"] == "tool_result"]
    assert [(t["tool"], t["args"]) for t in tools] == [("lookup", {"query": "cve"})]
