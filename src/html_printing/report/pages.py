"""Write the report pages: the main comparison page at <project>/Targetanalysis.html and one page
per model at <project>/<model>/model_report.html. Each page is a single offline HTML file: the page
template with the stylesheet, the scripts and the page's data (JSON) written into it; the browser
draws the views from that data. The times per target and stage are also saved as
<project>/stage_times.csv.
"""
from __future__ import annotations
from functools import lru_cache
from html import escape
from pathlib import Path
from typing import Optional
import asyncio
import csv
import io
import json
import logging
import os
import re
import tempfile

from src.path_handlers import PathHandler
from .data import CSV_COLUMNS, collect, main_payload, model_payload, stage_time_rows

logger = logging.getLogger("APP")

ASSETS = Path(__file__).parent / "assets"
MAIN_PAGE = "Targetanalysis.html"
MODEL_PAGE = "model_report.html"
TIMES_CSV = "stage_times.csv"

_INDEX_LOCK = asyncio.Lock()


@lru_cache(maxsize=None)
def asset(name: str) -> str:
    """The text of one file in the assets folder (read once per process)."""
    return (ASSETS / name).read_text(encoding="utf-8")


def embed_json(payload: dict) -> str:
    """The payload as compact JSON that is safe inside a <script> element ('</' is written as '<\\/')."""
    return json.dumps(payload, ensure_ascii=False, separators=(",", ":")).replace("</", "<\\/")


def render_page(template: str, script: str, payload: dict) -> str:
    """One page: the template with the project name, stylesheet, data and scripts filled in (one pass,
    so text inside the data can never be taken for a placeholder)."""
    parts = {"PROJECT": escape(payload["project"]), "CSS": asset("report.css"), "DATA": embed_json(payload),
             "SCORING_JS": asset("scoring.js"), "COMMON_JS": asset("common.js"), "HELP_JS": asset("help.js"),
             "PAGE_JS": asset(script)}
    return re.sub(r"\{\{([A-Z_]+)\}\}", lambda m: parts[m.group(1)], asset(template))


def atomic_write_text(path: Path, text: str) -> None:
    """Write `path` through a temporary file and a rename, so a reader never sees half a page."""
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(text)
        os.replace(tmp, path)
    except OSError:
        logger.warning("Failed to write report page %s", path, exc_info=True)
        try:
            os.unlink(tmp)
        except OSError:
            pass


def times_csv(data: dict) -> str:
    """The text of stage_times.csv: the time and the findings handled per model, target and stage."""
    out = io.StringIO()
    writer = csv.DictWriter(out, CSV_COLUMNS, lineterminator="\n")
    writer.writeheader()
    writer.writerows(stage_time_rows(data))
    return out.getvalue()


def build_report(project: Path) -> Path:
    """Read the project from disk and write the main page, every model page and the times CSV;
    returns the main page's path."""
    data = collect(project)
    main = project / MAIN_PAGE
    atomic_write_text(main, render_page("main.html", "main.js", main_payload(data)))
    for model in data["models"]:
        atomic_write_text(project / model["name"] / MODEL_PAGE, render_page("model.html", "model.js", model_payload(data, model["name"])))
    atomic_write_text(project / TIMES_CSV, times_csv(data))
    logger.debug("Wrote HTML report to: %s", main)
    return main


async def build_index_page(target_list: Optional[list] = None) -> Path:
    """Rebuild the current project's report pages, one rebuild at a time. `target_list` is accepted
    for the callers' sake but unused: everything is read from disk."""
    async with _INDEX_LOCK:
        return build_report(PathHandler.project())
