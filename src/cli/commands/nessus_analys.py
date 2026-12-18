"""The `nessus-analysis` command: analyse a Nessus report's targets once per model and optionally rank the findings."""
# The flow, top to bottom (the numbers mark the steps below):
#   1. get_targets             read the Nessus report once and pick the targets
#   2. choose_models           the models to run (src/llm_clients/selection.py)
#   3. start_nessus_analysis   the workflow, once per model
#   4. run_prioritization      rank across targets (src/ranking.py), only when every target finished
#   5. a result line per model, and "Run finished" at the end
import asyncio
import enum
import hashlib
import logging
import time
from pathlib import Path
from typing import Dict, List, NoReturn, Optional, cast

import typer
from langgraph.graph import START, StateGraph, END
from langgraph.types import Send

from src.config import get_config, init_config
from src.graphs import build_nessus_analyse_graph, load_or_init, run_target_graph, COMPLETE
from src.graphs.analyse_graph import STATE_NAME
from src.html_printing import update_report_page
from src.llm_clients import (
    ModelLoadError, ModelRegistry, ServerUnreachableError, choose_models, string_at_a_time, string_model_lines,
)
from src.logging_setup import target_file_log
from src.models.io import json_dump_state, json_load_state
from src.models.nessus_analys_models import (
    NessusAnalysMainState, NessusAnalysStateMap, NessusAnalysState, TargetState,
    ReportInfo, RunInfo,
)
from src.path_handlers import PathHandler
from src.ranking import RANKING, run_prioritization
from src.tools import load_tools, tool_problems
from src.run_status import target_running
from ..cli_input import nessusTarget, parse_nessus, parse_comma_separated, parse_input_file, to_finding
from ..cli_options import (
    ProjectPathOption, NessusReportOption,
    IPTargetInputOption, IPTargetFileOption,
    PrioritizeOption, RerankOption,
    AllModelsOption, ModelOption,
)

logger = logging.getLogger("APP")     # the console
runlog = logging.getLogger("RUNLOG")  # the active log file; warnings also reach the console


class NodeName(enum.StrEnum):
    """The node names of the fan-out graph over targets."""
    RUN_TARGET = "run_nessus_analyse_graph"

TARGET_RUN = "nessus_analysis"  # name of a target's log and trace file
REPORT_INFO = "report.json"    # in the project folder: which report its metadata came from
METADATA_FORMAT = 2             # format of metadata/<host>.json; a project with another needs a new folder
RUN_INFO = "run_info.json"      # in the model folder; the report reads it


# ---------------------------------------------------------------------------
# The command
# ---------------------------------------------------------------------------

def nessus_analysis(
    ctx: typer.Context,
    report_input: NessusReportOption = None,
    target_input: IPTargetInputOption = None,
    target_file: IPTargetFileOption = None,
    project_path: ProjectPathOption = None,
    prioritize: PrioritizeOption = False,
    rerank: RerankOption = False,
    all_models: AllModelsOption = False,
    model_names: ModelOption = None,
    ):
    """Analyse the report's targets with the chosen models, and rank them with -p."""
    state = ctx.obj
    if not report_input and not project_path:
        # A new project gets a new folder, and it would have no report data.
        _stop("Give a report with -r <report>, or an existing project with -o/--project to use its saved report data.")
    init_config(force=state.force, project_path=project_path)

    targets = get_targets(report_input, target_input, target_file)             # 1
    models = choose_models(all_models, model_names)                                # 2
    asyncio.run(run_models(models, targets, prioritize, rerank))                # 3-5


async def run_models(models: List[str], targets: List[TargetState], prioritize: bool, rerank: bool):
    """Run the workflow once per model, each model in its own folder under the project."""
    _log_models(models)
    await load_tools()
    results: Dict[str, str] = {}
    for model_name in models:
        logger.info(f"Running model {model_name} ({string_at_a_time(ModelRegistry().parallel_slots(model_name))})",
                    extra={"markup": False})

        try:
            ModelRegistry().set_default(model_name)
            PathHandler.set_relative_base(PathHandler.to_dirname(model_name))
            if any(load_or_init(t).next_node != COMPLETE for t in targets) or ranking_due(prioritize, rerank):
                await ModelRegistry().check_loads(model_name)  # raises ModelLoadError

            states = await start_nessus_analysis(targets, ModelRegistry().parallel_slots())   # 3
            unfinished = [s.host for s in states if s.next_node != COMPLETE]

            if (prioritize or rerank) and unfinished:                           # 4
                logger.warning(f"Skipping ranking: {len(unfinished)} target(s) did not finish.")
            elif ranking_due(prioritize, rerank):
                if rerank or get_config().force:
                    _clear_run_files(RANKING)  # the ranking's time then covers only this ranking
                await run_prioritization(states)
            elif prioritize:
                logger.info("A ranking already exists; use --rerank to rank again.")
            await update_report_page()

            results[model_name] = f"{len(unfinished)} target(s) incomplete" if unfinished else "complete"
        except ServerUnreachableError as exc:
            # Every model uses the same server, so the whole run stops; a rerun resumes it.
            logger.error(f"Model server unreachable, stopping the run: {exc}", extra={"markup": False})
            results[model_name] = "stopped: server unreachable"
            results.update({name: "not run" for name in models if name not in results})
            await update_report_page()
            break
        except ModelLoadError as exc:
            logger.error(f"Model {model_name} did not load, skipping it: {exc}", extra={"markup": False})
            results[model_name] = f"failed to load ({exc})"
        except Exception:
            logger.exception(f"Model {model_name} failed; continuing", extra={"markup": False})
            results[model_name] = "failed"
        logger.info(f"Model {model_name}: {results[model_name]}", extra={"markup": False})   # 5

    lines = ["Run finished:", *[f"  {name}: {result}" for name, result in results.items()]]
    logger.info("\n".join(lines), extra={"markup": False})
    with target_file_log(PathHandler.project_file("startup.log")):
        runlog.info("\n".join(lines), extra={"markup": False})
    if any(result != "complete" for result in results.values()):
        raise typer.Exit(code=1)


# ---------------------------------------------------------------------------
# 1. Targets
# ---------------------------------------------------------------------------
def get_targets(report_input: Optional[str], target_input: Optional[str] = None,
                target_file: Optional[str] = None) -> List[TargetState]:
    """The selected targets (all by default) of the project's report, from its saved metadata or read once from the report."""
    report = load_report(report_input)

    selected = set(parse_comma_separated(target_input) + parse_input_file(target_file))
    chosen = [h for h in report if not selected or h.host in selected]
    logger.info(f"Selected {len(chosen)}/{len(report)} target(s) from the report")

    return [TargetState(host=h.host, hostname=h.hostname, os=h.os, findings=[to_finding(f) for f in h.targetVulns])
            for h in chosen]


def load_report(report_input: Optional[str]) -> List[nessusTarget]:
    """The report's hosts: the project's saved metadata when it has it, else the report read, combined and saved (the first run)."""
    if report_input and not Path(report_input).is_file():
        _stop(f"Report not found: {report_input}")
    info = json_load_state(ReportInfo, PathHandler.project_file(REPORT_INFO))
    sha256 = hashlib.sha256(Path(report_input).read_bytes()).hexdigest() if report_input else None
    if info is not None:
        if info.format != METADATA_FORMAT:
            _stop(f"The project {PathHandler.project()} was made by another version of this program. "
                  "Use a new project folder with -o/--project.")
        if sha256 and sha256 != info.sha256:
            _stop(f"{report_input} is not the report the project {PathHandler.project()} was made from ({info.file}), "
                  "so its findings would get other ids. Use a new project folder with -o/--project, or leave out -r.")
        hosts = [json_load_state(nessusTarget, PathHandler.metadata_file(h)) for h in info.hosts]
        if None in hosts:
            _stop(f"The report data in {PathHandler.project() / 'metadata'} is incomplete or damaged. "
                  "Use a new project folder with -o/--project.")
        logger.info(f"Using the report data saved in the project ({info.file}); the report is not read again",
                    extra={"markup": False})
        _log_report_size(cast(List[nessusTarget], hosts))
        return cast(List[nessusTarget], hosts)

    if any(p.is_dir() and p.name != "metadata" for p in PathHandler.project().iterdir()):
        _stop(f"The project {PathHandler.project()} has results but no report.json, so it was made by an older "
              "version of this program. Use a new project folder with -o/--project.")
    if not report_input:
        _stop(f"No report given and no saved report data in {PathHandler.project()}. Run it once with -r <report>.")
    report = parse_nessus(report_input)
    names = [PathHandler.to_filename(h.host) for h in report]
    if len(set(names)) < len(names):
        twice = sorted({h.host for h, n in zip(report, names) if names.count(n) > 1})
        _stop(f"The report has the same host more than once ({', '.join(twice)}), and each host gets one folder. "
              "Merge or remove the duplicates in Nessus and export the report again.")
    for host in report:
        json_dump_state(host, PathHandler.metadata_file(host.host))
    # Saved last, so it only exists when every host file was saved.
    json_dump_state(ReportInfo(format=METADATA_FORMAT, sha256=sha256, file=Path(report_input).name,
                               hosts=[h.host for h in report]), PathHandler.project_file(REPORT_INFO))
    _log_report_size(report)
    return report


def _log_report_size(report: List[nessusTarget]) -> None:
    """Print how many targets the report has, and how many report items were combined into how many findings."""
    items, findings = sum(h.report_items for h in report), sum(len(h.targetVulns) for h in report)
    logger.info(f"Report: {len(report)} target(s), {items:,} report item(s) combined into {findings:,} finding(s)")


def _stop(message: str) -> NoReturn:
    """Log `message` as an error and end the command before anything is run or written."""
    logger.error(message, extra={"markup": False})
    raise typer.Exit(code=1)


# ---------------------------------------------------------------------------
# 2. Models
# ---------------------------------------------------------------------------
def ranking_due(prioritize: bool, rerank: bool) -> bool:
    """Whether this model should (re)rank: asked for, and --rerank, --force or no ranking saved yet."""
    return (prioritize or rerank) and (rerank or get_config().force or not PathHandler.state_file(RANKING).exists())


def _log_models(models: List[str]) -> None:
    """Print the models to run, with their context per request and targets at a time, and save them to startup.log."""
    lines = string_model_lines(models)
    logger.info("\n".join(lines), extra={"markup": False})
    with target_file_log(PathHandler.project_file("startup.log")):
        runlog.info("\n".join(lines), extra={"markup": False})
        for problem in tool_problems():
            runlog.warning(problem, extra={"markup": False})  # file and console


# ---------------------------------------------------------------------------
# 3. The workflow, for the current model
# ---------------------------------------------------------------------------
async def start_nessus_analysis(targets: List[TargetState], concurrency: int = 1) -> List[NessusAnalysState]:
    """Analyse the targets that are not complete, `concurrency` at a time, and return every target's state."""
    prepared = [load_or_init(t) for t in targets]
    completed = [s for s in prepared if s.next_node == COMPLETE]
    pending = [s for s in prepared if s.next_node != COMPLETE]
    logger.info(f"{len(completed)}/{len(prepared)} target(s) already complete; analysing {len(pending)} targets")
    _save_run_info(pending, concurrency)

    def dispatch_targets(state: NessusAnalysMainState):
        """One graph run per pending target, or the end when there are none."""
        if not state.target_list:
            return END
        return [Send(NodeName.RUN_TARGET, t) for t in state.target_list]

    _nessus_analyse_graph = build_nessus_analyse_graph()
    async def run_nessus_analyse_graph(state: NessusAnalysState):
        """Run one target's graph and return its final state, saved as failed when it did not complete."""
        if get_config().force:
            # Cleared when this target starts, not all at once, so the others keep theirs until their turn.
            _clear_run_files(TARGET_RUN, state.host)
        try:
            with target_running(PathHandler.folder(state.host)):  # the report shows it as running meanwhile
                analysis_result = await run_target_graph(_nessus_analyse_graph, state,
                                                         log_name=TARGET_RUN, trace_name=TARGET_RUN)
        except ServerUnreachableError as exc:
            _mark_failed(load_or_init(state, resume=True), f"{type(exc).__name__}: {exc}"[:300])
            raise
        # A crash returns no state; its progress is in the saved state file.
        if "host" in analysis_result:
            analysed = NessusAnalysState.model_validate(analysis_result)
        else:
            analysed = load_or_init(state, resume=True)
        if analysed.next_node != COMPLETE:
            _mark_failed(analysed, analysis_result.get("error"))
        logger.info(f"Target {state.host}: {analysed.next_node}")
        return {NessusAnalysStateMap.ANALYSED: [analysed]}

    graph = StateGraph(NessusAnalysMainState)
    graph.add_node(NodeName.RUN_TARGET, run_nessus_analyse_graph)
    graph.add_conditional_edges(START, dispatch_targets, [NodeName.RUN_TARGET, END])
    graph.add_edge(NodeName.RUN_TARGET, END)

    compiled_graph = graph.compile()
    state = NessusAnalysMainState(target_list=pending, analysed=completed)
    response = await compiled_graph.ainvoke(state, config={"max_concurrency": concurrency})
    return response["analysed"]


def _save_run_info(pending: List[NessusAnalysState], slots: int) -> None:
    """Save this run's start, settings and targets to the model folder, for the report's waiting targets and time left."""
    info = RunInfo(started=time.time(), slots=slots, forced=get_config().force,
                   targets={s.host: len(s.findings) for s in pending})
    json_dump_state(info, PathHandler.folder() / RUN_INFO)


def _clear_run_files(name: str, host: Optional[str] = None) -> None:
    """Delete the old `<name>.log` and `<name>_trace.jsonl` of a target (or of the model folder) so a new run starts them fresh."""
    PathHandler.log_file(name, host).unlink(missing_ok=True)
    PathHandler.trace_file(name, host).unlink(missing_ok=True)


def _mark_failed(analysed: NessusAnalysState, error: Optional[str]) -> None:
    """Save the stage `analysed` stopped at and why, so the report shows the target as failed."""
    analysed.failed_stage = analysed.next_node or "strip_agent"
    analysed.failed_error = error or f"No valid result at {analysed.failed_stage}."
    json_dump_state(analysed, PathHandler.state_file(STATE_NAME, analysed.host))
