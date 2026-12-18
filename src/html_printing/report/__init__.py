"""HTML report generation: the main comparison page plus one page per model, rebuilt from disk.

Only exports the entry points the rest of the codebase needs to call.
"""
from .pages import build_index_page, build_report
from pathlib import Path
from typing import Optional


async def update_report_page(target_list: Optional[list] = None) -> Path:
    """Rebuild the current project's report pages; returns the main page's path."""
    return await build_index_page(target_list)
