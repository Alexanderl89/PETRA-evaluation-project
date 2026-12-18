"""Run one target's graph under that target's own log and trace file."""
from langgraph.graph.state import CompiledStateGraph
import logging
from typing import Any, Dict, Optional
from src.llm_clients import ServerUnreachableError
from src.models import BaseTargetState
from src.logging_setup import target_file_log
from src.path_handlers import PathHandler
from src.trace_sink import trace_event
runlog = logging.getLogger("RUNLOG")  # the target's log file; errors also reach the console
# ---------------------------------------------------------------------------
# Run one target's graph
# ---------------------------------------------------------------------------
async def run_target_graph(invoke_graph: CompiledStateGraph,
                           target_state: BaseTargetState,
                           log_name: str = "run",
                           trace_name: Optional[str] = None) -> Dict[str, Any] | Any:
    """Run a graph for one target with its own log and trace file, returning an error as {"error": ...} so other targets go on."""
    # ServerUnreachableError is raised instead: no target can run without the server.

    host = target_state.host
    trace_path = PathHandler.trace_file(trace_name, host) if trace_name else None
    with target_file_log(PathHandler.log_file(log_name, host), trace_path=trace_path, trace_meta={"target": host}):
        try:
            runlog.debug(f"Start running {invoke_graph.get_name()} for target: {target_state.host}")
            return await invoke_graph.ainvoke(target_state)
        except ServerUnreachableError as exc:
            trace_event({"event": "graph_error", "error_type": type(exc).__name__, "error": str(exc)})
            runlog.error(f"{invoke_graph.get_name()} stopped for target {target_state.host}: {exc}",
                         extra={"markup": False})
            raise
        except Exception as exc:
            trace_event({"event": "graph_error", "error_type": type(exc).__name__, "error": str(exc)})
            runlog.exception(f"{invoke_graph.get_name()} failed for target {target_state.host}.",
                             extra={"markup": False})
            return {"error": f"{type(exc).__name__}: {exc}"[:300]}
