"""Rank the enriched findings of all targets by how urgently a tester should examine them."""
import itertools
import logging
from typing import List, Optional, cast

from langchain.messages import HumanMessage

from src.agents import invoke_agent
from src.agents.middlewares import CustomMW
from src.agents.prompts import priority_system_prompt
from src.context_budget import split_by_budget, string_part_sizes
from src.graphs.analyse_graph import MAX_PART_FINDINGS, WHOLE_SHARE
from src.llm_clients import context_share
from src.logging_setup import target_file_log
from src.models.io import json_dump_state
from src.models.nessus_analys_models import (
    NessusAnalysState, PriorityEntry, PriorityList, SavedRanking, TriageDecision, TriageDecisionSet,
)
from src.models.validation import check_top_reply, vary_repeated_feedback
from src.path_handlers import PathHandler
from src.trace_sink import trace_scope

logger = logging.getLogger("APP")     # the console
runlog = logging.getLogger("RUNLOG")  # the active log file; warnings also reach the console

TOP_N = 10  # how many findings each request returns and each group keeps; the prompt asks for this many
RETRY_LIMIT = 5
RANKING = "priority_list"  # name of the ranking's log, trace and state file


async def run_prioritization(analysed: List[NessusAnalysState]) -> Optional[SavedRanking]:
    """Rank the non-info enriched findings of all targets and save the top TOP_N only when every request was valid."""
    f_all = []
    for target in analysed:
        f_all += [f for f in target.enriched if f.severity != "info"]

    if not f_all:
        logger.info("Nothing to prioritize across targets (no low+ enriched findings).")
        return None

    logger.info(f"Start priorization process on {len(f_all)} enriched vulnerabilitys.")
    # Rank on a compact view only: id + title + summary + severity + justification (the
    # enriched records already carry these, and model_validate drops enrichments/poc_links).
    compact = [TriageDecision.model_validate(f.model_dump()) for f in f_all]
    with target_file_log(PathHandler.log_file(RANKING), trace_path=PathHandler.trace_file(RANKING),
                         trace_meta={"target": "all"}):
        top = await _top_findings(compact, context_share(WHOLE_SHARE))
    if top is None:
        return None

    ranking = SavedRanking(items=top, ranked_from=len(compact))
    logger.info(f"Prioritized the top {len(top)} of {len(compact)} finding(s) across {len(analysed)} target(s).")
    json_dump_state(ranking, PathHandler.state_file(RANKING))
    return ranking


async def _top_findings(findings: List[TriageDecision], budget: int) -> Optional[List[PriorityEntry]]:
    """The TOP_N of `findings`, best first: rank groups that fit `budget`, keep each group's top and repeat; None when that fails."""
    for round_number in itertools.count(1):
        groups = split_by_budget(findings, budget, max_items=MAX_PART_FINDINGS)
        if len(groups) > 1 and all(len(group) <= TOP_N for group in groups):
            # Every group would keep all its findings, so the rounds would never end.
            runlog.warning(f"Round {round_number}: no group of more than {TOP_N} findings fits in one request "
                           f"({budget:,} tokens); no ranking is saved.")
            return None
        if len(groups) > 1:
            line = (f"Ranking round {round_number}: {len(findings)} findings in {len(groups)} groups: "
                    f"{string_part_sizes(groups)}")
            runlog.info(line)  # the log file
            logger.info(line)  # the terminal

        top: List[PriorityEntry] = []
        for number, group in enumerate(groups, start=1):
            label = f"Round {round_number}, group {number}/{len(groups)} ({len(group)} findings)"
            runlog.info(label)
            order = await _rank(group)
            if order is None:
                runlog.warning(f"{label} failed validation for {RETRY_LIMIT} retries; no ranking is saved.")
                return None
            top += order

        if len(top) <= TOP_N:  # only one group is left, so this is one order
            return top
        # Combined in report order: if the first group's findings always came first, a model
        # that repeats its input order would favour them.
        kept = {entry.id for entry in top}
        findings = [f for f in findings if f.id in kept]


async def _rank(items: List[TriageDecision]) -> Optional[List[PriorityEntry]]:
    """One ranking request (with retries) for `items`; their TOP_N most urgent ids in priority order, or None."""
    count = min(TOP_N, len(items))
    system_prompt = priority_system_prompt(TOP_N)
    base_message = HumanMessage(content=TriageDecisionSet(items=items).model_dump_json(indent=2))
    messages = [base_message]
    sent: List[str] = []  # the feedback of earlier retries
    middleware = [CustomMW.summarization(sys_prompt=system_prompt)]  # once, so tries reuse its summary
    for retry_attempt in range(RETRY_LIMIT + 1):
        if retry_attempt > 0:
            runlog.debug(f"Retry {retry_attempt}/{RETRY_LIMIT}")

        with trace_scope(stage="priority", attempt=retry_attempt):
            response = await invoke_agent(
                    messages=messages,
                    system_prompt=system_prompt,
                    middleware=middleware)

        order, feedback = check_top_reply(PriorityList, response["messages"][-1].content,
                                          [d.id for d in items], count)
        if order is not None:
            return cast(List[PriorityEntry], order)

        messages = [base_message, HumanMessage(content=vary_repeated_feedback(feedback, sent, retry_attempt + 1))]
        sent.append(feedback)
    return None
