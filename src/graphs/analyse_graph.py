"""The per-target Nessus analysis graph: strip, triage and enrich, saved after every stage."""
import json
import logging
import enum
import re
from typing import Any, Dict, List, Literal, Optional, Sequence, cast
from langchain.messages import HumanMessage
from langgraph.graph import StateGraph, END, START
from langgraph.types import Command
from src.agents import invoke_agent
from src.agents.middlewares import CustomMW
from src.agents.validated_agent import HasId, invoke_until_valid
from src.agents.prompts import NessusAnalysSysPrompts
from src.config import get_config
from src.llm_clients import context_share
from src.context_budget import payload_tokens, split_by_budget, string_part_sizes
from src.llm_clients.call_trace import content_text
from src.path_handlers import PathHandler
from src.trace_sink import trace_scope
from src.models.validation import vary_repeated_feedback
from src.models.nessus_analys_models import (
    TargetState, Finding,
    NessusAnalysState, NessusAnalyseStateMap,
    TriageDecisionSet,
    EnrichmentResultSet,
)
from src.models.io import json_dump_state, json_load_state
from src.html_printing import update_report_page
from src.tools import ToolName

runlog = logging.getLogger("RUNLOG")  # the target's log file; warnings also reach the console
console = logging.getLogger("APP")    # the console


MAX_STRIP_CHARS = 4000  # strip shortens plugin output longer than this
STRIP_TRIES = 3  # tries for one strip reply that is neither empty nor cut off
WHOLE_SHARE = 0.45
TRIAGE_PART_SHARE = 0.45
ENRICH_PART_SHARE = 0.25
STRIP_SHARE = 0.25        # strip's request is shortened above this, so the model reads less in one go
MAX_PART_FINDINGS = 150   # the most findings in one triage or enrich request, or one ranking group
CONTEXT_FIELDS = ("id", "port", "protocol", "svc_name", "title", "summary", "severity", "justification")


_FENCE_RE = re.compile(r"^```[\w-]*\n(.*)\n```$", re.DOTALL)


class StripFailed(RuntimeError):
    """A finding's plugin output could not be condensed; the target stops."""

class NodeName(enum.StrEnum):
    """The graph's node names, also stored as a target's `next_node`."""
    RESUME = "resume"
    STRIP_AGENT = "strip_agent"
    TRIAGE_AGENT = "triage_agent"
    ENRICH_AGENT = "enrich_agent"
    COMPLETED_GRAPH = "completed_graph"

COMPLETE = "complete" # Assigned to next_node when it is completed
STATE_NAME = "nessus_analysis" # Name of the state file
GRAPH_END = cast(Literal["__end__"], END) # LangGraph types END as a plain str



def load_or_init(target: TargetState, resume: bool = False) -> NessusAnalysState:
    """The target's saved state (unless --force without `resume`), else a fresh state starting at strip."""
    loaded = None
    if resume or not get_config().force:
        loaded = json_load_state(NessusAnalysState, PathHandler.state_file(STATE_NAME, target.host))

    if loaded:
        return loaded
    return NessusAnalysState(
        host=target.host, hostname=target.hostname, os=target.os, findings=target.findings,
        next_node=NodeName.STRIP_AGENT,
    )

async def _save(state: NessusAnalysState) -> None:
    """Save the target's state and refresh the report, so it updates live during the run."""
    json_dump_state(state, PathHandler.state_file(STATE_NAME, state.host))
    await update_report_page()

def _merge_dicts_by_id(bases: Sequence[HasId], overlays: Sequence[HasId]) -> List[Dict[str, Any]]:
    """Each overlay joined with its same-id base as one dict (overlay fields win), for building a payload only."""
    bases_by_id = {b.id: b for b in bases}
    merged: List[Dict[str, Any]] = []
    for overlay in overlays:
        base = bases_by_id.get(overlay.id)
        base_fields = base.model_dump() if base else {}
        merged.append({**base_fields, **overlay.model_dump()})
    return merged


def _ports(port: str) -> set:
    """The ports in a finding's `port`, which lists several ports when one finding was found on several."""
    return {p.strip() for p in port.split(",")}


def _port_key(finding: Finding) -> tuple:
    """Sort key: by the lowest port, numeric ports in order, then named ports, then protocol."""
    return min((0, int(p)) if p.isdigit() else (1, p) for p in _ports(finding.port)), finding.protocol


def _parts(findings: List[Finding], budget: int, context: Optional[List[Dict[str, Any]]] = None) -> List[List[Finding]]:
    """Split findings, sorted by port, into parts of at most `budget` tokens and MAX_PART_FINDINGS findings, counting each context finding on one of a part's ports once."""
    if not context:
        return split_by_budget(sorted(findings, key=_port_key), budget, max_items=MAX_PART_FINDINGS)
    by_port: Dict[str, List[int]] = {}
    for index, item in enumerate(context):
        for port in _ports(item.get("port") or ""):
            by_port.setdefault(port, []).append(index)
    extra = {index: payload_tokens({"context": {"items": [item]}}) for index, item in enumerate(context)}
    return split_by_budget(sorted(findings, key=_port_key), budget, max_items=MAX_PART_FINDINGS,
                           keys_of=lambda f: [k for p in _ports(f.port) for k in by_port.get(p, [])], extra=extra)


def _log_parts(text: str, parts: Sequence[Sequence[Finding]]) -> None:
    """Log `text` with the number of parts and their sizes, in the terminal too when there are several parts."""
    line = f"{text} in {len(parts)} part{'' if len(parts) == 1 else 's'}: {string_part_sizes(parts)}"
    runlog.info(line)
    if len(parts) > 1:
        console.info(line, extra={"markup": False})

# ---------------------------------------------------------------------------
# Resume / entry
# ---------------------------------------------------------------------------
async def resume(state: NessusAnalysState) -> Command[Literal[
        NodeName.STRIP_AGENT, NodeName.TRIAGE_AGENT, NodeName.ENRICH_AGENT,
        NodeName.COMPLETED_GRAPH, "__end__"]]:
    """Route the target to its saved `next_node` (or end it when it is complete or has no findings)."""
    if not state.host:
        runlog.info("No target to check")
        return Command(goto=GRAPH_END)

    if not state.findings and state.next_node != COMPLETE:
        # Nothing to analyse, so the target is done (and shows as done in the report).
        done: Dict[str, Any] = {NessusAnalyseStateMap.NEXT_NODE: COMPLETE, "failed_stage": None, "failed_error": None}
        await _save(state.model_copy(update=done))
        runlog.info(f"No findings on {state.host}; nothing to analyse.")
        return Command(update=done, goto=GRAPH_END)

    if state.next_node == COMPLETE:
        runlog.info(f"Nessus analysis for target {state.host} already finalized.")
        return Command(goto=GRAPH_END)

    goto: Any = state.next_node or NodeName.STRIP_AGENT  # saved state stores a plain str
    # A new attempt clears the last failure; it is set again if this run also fails.
    cleared: Dict[str, Any] = {"failed_stage": None, "failed_error": None}
    # Persist now so the live report shows this target as in-progress immediately.
    await _save(state.model_copy(update=cleared))
    runlog.info(f"Nessus analysis on {state.host}: next {goto}")
    return Command(update=cleared, goto=goto)

# ---------------------------------------------------------------------------
# Stage 1 — strip (LLM-condense oversized findings' free text only)
# ---------------------------------------------------------------------------
async def strip_agent(state: NessusAnalysState):
    """Condense every plugin output over MAX_STRIP_CHARS with the strip agent; raises StripFailed when one can't be."""
    runlog.debug(f"Start strip on: {state.host}")

    # Findings condensed in an earlier attempt are kept, so a restart only strips the rest.
    done = {f.id: f for f in state.stripped_findings}
    stripped: List[Finding] = []
    for finding in state.findings:
        if finding.id in done:
            stripped.append(done[finding.id])
            continue
        size = len(finding.plugin_output)
        if size <= MAX_STRIP_CHARS:
            stripped.append(finding)
            continue

        runlog.debug(f"Stripping down finding. Plugin output: {size} chars, finding id: {finding.id}, target: {state.host}.")
        output = await _strip_output(finding, state.host)
        if output is None:
            # Stop the target: unstripped output can be huge, so it never goes on to triage.
            # The target is then marked failed at strip; a rerun resumes it.
            raise StripFailed(f"Could not condense the plugin output of {finding.id} ({size} chars).")
        # Overlay just the condensed plugin_output onto the original finding.
        stripped.append(finding.model_copy(update={"plugin_output": output}))
        # next_node stays at strip, so a partial list never reaches triage.
        await _save(state.model_copy(update={NessusAnalyseStateMap.STRIPPED_FINDINGS: stripped}))

    update: Dict[str, Any] = {
        NessusAnalyseStateMap.STRIPPED_FINDINGS: stripped,
        NessusAnalyseStateMap.NEXT_NODE: NodeName.TRIAGE_AGENT,
    }
    await _save(state.model_copy(update=update))
    return update

async def _strip_output(finding: Finding, host: str) -> Optional[str]:
    """The finding's plugin output shortened by the strip agent, or None when no try gave a usable reply."""
    prompt = NessusAnalysSysPrompts.STRIP
    base_message = HumanMessage(content=json.dumps(finding.model_dump(), indent=2))
    # Created once, so a later try reuses its summary.
    middleware = [CustomMW.summarization(sys_prompt=prompt, question_share=STRIP_SHARE)]
    messages, sent = [base_message], []
    for attempt in range(STRIP_TRIES):
        with trace_scope(stage=NodeName.STRIP_AGENT.value, attempt=attempt):
            response = await invoke_agent(messages=messages, system_prompt=prompt, middleware=middleware)
        reply = response["messages"][-1]
        text = _string_plain_reply(content_text(reply.content))
        cut = (reply.response_metadata or {}).get("finish_reason") == "length"
        if text and not cut:
            return text
        note = (("Your last reply was cut off by the output limit." if cut else "Your last reply was empty.")
                + " Reply with the shortened plugin_output only, as plain text.")
        runlog.debug(f"Host: {host}, strip of {finding.id}: {note}")
        messages = [base_message, HumanMessage(content=vary_repeated_feedback(note, sent, attempt + 1))]
        sent.append(note)
    runlog.warning(f"Host: {host}, strip of {finding.id}: no usable reply in {STRIP_TRIES} tries.")
    return None


def _string_plain_reply(text: str) -> str:
    """A reply without surrounding whitespace and without one code fence around all of it."""
    text = text.strip()
    match = _FENCE_RE.match(text)
    return match.group(1).strip() if match else text

# ---------------------------------------------------------------------------
# Stage 2 — triage (assign a severity band per finding)
# ---------------------------------------------------------------------------
async def triage_agent(state: NessusAnalysState) -> Command[Literal[
        NodeName.ENRICH_AGENT, "__end__"]]:
    """Give every stripped finding a severity, in one request or in parts by port when the host is too large."""
    runlog.debug(f"Start severity triage on: {state.host}")
    findings = state.stripped_findings
    # Only the findings without a decision are sent: in one request when they fit,
    # otherwise in parts by port, each part saved at once so a restart sends only the rest.
    triaged = list(state.triage)
    done = {t.id for t in triaged}
    remaining = [f for f in findings if f.id not in done]
    fits = (len(remaining) <= MAX_PART_FINDINGS
            and payload_tokens({"items": [f.model_dump() for f in remaining]}) <= context_share(WHOLE_SHARE))
    parts = [remaining] if fits else _parts(remaining, context_share(TRIAGE_PART_SHARE))
    whole_host = fits and not done  # the request holds every finding of the host
    if not whole_host:
        _log_parts(f"Triage on {state.host}: {len(remaining)}/{len(findings)} findings left", parts)

    for number, part in enumerate(parts, start=1):
        if not part:
            continue
        decisions = await invoke_until_valid(
            system_prompt=NessusAnalysSysPrompts.TRIAGE if whole_host else NessusAnalysSysPrompts.TRIAGE_PART,
            scheme=TriageDecisionSet,
            payload=json.dumps({"items": [f.model_dump() for f in part]}, indent=2),
            host=state.host,
            input_items=part,
            stage=NodeName.TRIAGE_AGENT.value,
        )
        if decisions is None:
            runlog.info(f"Triage failed validation for all attempts on {state.host}; stopping.")
            return Command(goto=GRAPH_END)
        triaged += decisions.items
        if len(parts) > 1:
            runlog.info(f"Triage on {state.host}: part {number}/{len(parts)} done")
            await _save(state.model_copy(update={NessusAnalyseStateMap.TRIAGE: triaged}))

    # Store the triage decisions as-is ({id, severity, justification}), keyed by id.
    # The finding context is re-joined by id when a later stage needs it.
    update: Dict[str, Any] = {
        NessusAnalyseStateMap.TRIAGE: triaged,
        NessusAnalyseStateMap.NEXT_NODE: NodeName.ENRICH_AGENT,
    }
    await _save(state.model_copy(update=update))
    return Command(update=update, goto=NodeName.ENRICH_AGENT)

# ---------------------------------------------------------------------------
# Stage 3 — enrich (research the low+ findings)
# ---------------------------------------------------------------------------
async def enrich_agent(state: NessusAnalysState) -> Command[Literal[
        NodeName.COMPLETED_GRAPH, "__end__"]]:
    """Research the findings triage rated low or higher with the tools; info findings are sent as context only."""

    contex_only = [t for t in state.triage if t.severity == "info"]
    to_enrich = [t for t in state.triage if t.severity != "info"]

    if not to_enrich:
        runlog.info(f"No low+ findings to enrich on {state.host}")
        update: Dict[str, Any] = {
            NessusAnalyseStateMap.ENRICHED: [],
            NessusAnalyseStateMap.NEXT_NODE: NodeName.COMPLETED_GRAPH,
        }
        await _save(state.model_copy(update=update))
        return Command(update=update, goto=NodeName.COMPLETED_GRAPH)


    runlog.debug(f"Start enrichment for {len(to_enrich)} findings on {state.host}")

    if contex_only:
        runlog.debug(f"Keeping {len(contex_only)} 'info' finding(s) as context only on {state.host}")


    to_enrich_ids = {t.id for t in to_enrich}
    to_enrich_findings = [f for f in state.stripped_findings if f.id in to_enrich_ids]
    # Info findings are background: their triage view is enough, without description and plugin output.
    context = [{k: v for k, v in item.items() if k in CONTEXT_FIELDS}
               for item in _merge_dicts_by_id(state.stripped_findings, contex_only)]

    # Only the findings not enriched yet are sent: in one request with all the context
    # when they fit, otherwise in parts by port, each with the context of its own ports.
    enriched = list(state.enriched)
    done = {e.id for e in enriched}
    remaining = [f for f in to_enrich_findings if f.id not in done]
    fits = (len(remaining) <= MAX_PART_FINDINGS
            and payload_tokens({"context": {"items": context}, "to_enrich": {"items": [f.model_dump() for f in remaining]}})
            <= context_share(WHOLE_SHARE))
    if fits:
        parts = [remaining]
    else:
        parts = _parts(remaining, context_share(ENRICH_PART_SHARE), context=context)
        _log_parts(f"Enrichment on {state.host}: {len(remaining)}/{len(to_enrich_findings)} findings left", parts)

    for number, part in enumerate(parts, start=1):
        if not part:
            continue
        ports = set().union(*(_ports(f.port) for f in part))
        payload = {
            "context": {"items": context if fits else [c for c in context if _ports(c.get("port") or "") & ports]},
            "to_enrich": {"items": [f.model_dump() for f in part]},
        }
        results = await invoke_until_valid(
            system_prompt=NessusAnalysSysPrompts.ENRICH,
            scheme=EnrichmentResultSet,
            payload=json.dumps(payload,indent=2),
            input_items=part,
            host=state.host,
            # tool_trace is last, so it is innermost and records raw tool output
            # before tool_ctx_control can replace it with a summary.
            middleware=[CustomMW.summarization(sys_prompt=NessusAnalysSysPrompts.ENRICH),
                        CustomMW.tool_ctx_control(sys_prompt=NessusAnalysSysPrompts.ENRICH),
                        CustomMW.tool_trace()],
            tools=[ToolName.ADVISORY_CVE, ToolName.ADVISORY_GHSA, ToolName.ADVISORY_PACKAGE,
                   ToolName.NVD_BY_CVE, ToolName.CIRCL_BY_CVE, ToolName.KEV_BY_CVE, ToolName.EPSS_BY_CVE,
                   ToolName.EXPLOIT_BY_CVE, ToolName.HACKTRICKS_SEARCH,
                   ToolName.TAVILY_SEARCH, ToolName.SEARXNG_WEB_SEARCH, ToolName.SEARXNG_SUGGESTIONS,
                   ToolName.WEB_URL_READ],
            stage=NodeName.ENRICH_AGENT.value,
        )
        if results is None:
            runlog.info(f"Enrichment failed validation for all attempts on {state.host}; stopping.")
            return Command(goto=GRAPH_END)
        enriched += results.items
        if len(parts) > 1:
            runlog.info(f"Enrichment on {state.host}: part {number}/{len(parts)} done")
            await _save(state.model_copy(update={NessusAnalyseStateMap.ENRICHED: enriched}))

    runlog.debug(f"Enrichment on {state.host}: enriched {len(enriched)} finding(s)")
    update: Dict[str, Any] = {
        NessusAnalyseStateMap.ENRICHED: enriched,
        NessusAnalyseStateMap.NEXT_NODE: NodeName.COMPLETED_GRAPH,
    }
    await _save(state.model_copy(update=update))
    return Command(update=update, goto=NodeName.COMPLETED_GRAPH)

# ---------------------------------------------------------------------------
# Terminal
# ---------------------------------------------------------------------------
async def completed_graph(state: NessusAnalysState):
    """Mark the target complete."""
    runlog.info(f"Completed Nessus analysis for target {state.host}.")
    update: Dict[str, Any] = {NessusAnalyseStateMap.NEXT_NODE: COMPLETE}
    await _save(state.model_copy(update=update))
    return update


# ---------------------------------------------------------------------------
# Graph assembly
# ---------------------------------------------------------------------------
def build_nessus_analyse_graph():
    """Build and compile the per-target graph: resume -> strip -> triage -> enrich -> complete."""
    # No input_schema=TargetState: callers now send a full NessusAnalysState
    # (resolved by load_or_init), and TargetState would strip next_node/triage/enriched.
    graph = StateGraph(NessusAnalysState, output_schema=NessusAnalysState)

    graph.add_node(NodeName.RESUME, resume)
    graph.add_node(NodeName.STRIP_AGENT, strip_agent)
    graph.add_node(NodeName.TRIAGE_AGENT, triage_agent)
    graph.add_node(NodeName.ENRICH_AGENT, enrich_agent)
    graph.add_node(NodeName.COMPLETED_GRAPH, completed_graph)

    # triage_agent and enrich_agent route themselves with Command(goto=...),
    # so they get no declared edges here (an edge would fan the node out to
    # both its Command target and the edge target).
    graph.add_edge(START, NodeName.RESUME)
    graph.add_edge(NodeName.STRIP_AGENT, NodeName.TRIAGE_AGENT)
    graph.add_edge(NodeName.COMPLETED_GRAPH, END)

    return graph.compile()
