"""Shared helpers for reading the run's state files for the report."""
from __future__ import annotations
from pathlib import Path
from typing import Optional, Type, TypeVar
import logging

from pydantic import BaseModel, ValidationError

from src.models.io.load_dump_states import json_load_state

logger = logging.getLogger("APP")

_T = TypeVar("_T", bound=BaseModel)


def _tolerant_load(model_cls: Type[_T], path: Path) -> Optional[_T]:
    """Load `path` as `model_cls`, treating "doesn't exist" and "exists but doesn't fully validate
    yet" (mid-write) the same way — both read as "no data yet", not an error. Every per-target state
    loader across every page type should go through this rather than hand-rolling the same
    try/except, which is exactly the duplication this extraction exists to remove."""
    try:
        return json_load_state(model_cls, path)
    except ValidationError:
        logger.debug("%s exists but doesn't fully validate yet", path)
        return None
