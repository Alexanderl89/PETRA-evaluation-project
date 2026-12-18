"""Save each pipeline's graph as a diagram image."""
# draw_mermaid_png posts the graph's shape only (node and edge names, no target
# data) to the public mermaid.ink renderer, so it needs network access.
from pathlib import Path
from typing import Callable, Dict
import logging

from .analyse_graph import build_nessus_analyse_graph

logger = logging.getLogger("APP")

# name -> builder for the per-target pipeline graph.
PIPELINES: Dict[str, Callable] = {
    "nessus_analysis": build_nessus_analyse_graph,
}


def save_graph_png(compiled, path) -> Path:
    """Save a compiled graph as a PNG at `path` (Mermaid source `.mmd` if rendering fails) and return the file written."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    drawable = compiled.get_graph()
    try:
        drawable.draw_mermaid_png(output_file_path=str(path))
        return path
    except Exception as exc:
        fallback = path.with_suffix(".mmd")
        logger.warning(f"PNG render failed ({exc}); wrote Mermaid source to {fallback} instead.")
        fallback.write_text(drawable.draw_mermaid())
        return fallback


def save_all(out_dir: str = "diagrams") -> Dict[str, Path]:
    """Build every pipeline graph and save each as `<out_dir>/<name>.png`."""
    out = Path(out_dir)
    written: Dict[str, Path] = {}
    for name, build in PIPELINES.items():
        written[name] = save_graph_png(build(), out / f"{name}.png")
        logger.info(f"Diagram for '{name}' pipeline -> {written[name]}")
    return written
