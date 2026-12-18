"""Choose the models a run uses, and describe them for the start of the run."""
import logging
from typing import List, Optional, cast

from src.context_budget.tokens import CHARS_PER_TOKEN
from .registry import ModelRegistry

logger = logging.getLogger("APP")


def choose_models(all_models: bool, model_names: Optional[List[str]]) -> List[str]:
    """All models on the server, the named ones (repeated -m or comma-separated), or the default. An unknown name runs the default."""
    registry = ModelRegistry()
    default = cast(str, registry.default_model)
    models: List[str] = []
    named = [n.strip() for names in model_names or [] for n in names.split(",") if n.strip()]
    for model_name in (list(registry.models) if all_models else named or [default]):
        if registry.models and model_name not in registry.models:
            logger.warning(f"Model '{model_name}' not found, running default '{default}' instead.",
                           extra={"markup": False})
            model_name = default
        if model_name not in models:
            models.append(model_name)
    return models


def string_at_a_time(slots: int) -> str:
    """'N target(s) at a time' for a model's parallel slot count."""
    return f"{slots} target{'' if slots == 1 else 's'} at a time"


def string_model_lines(models: List[str]) -> List[str]:
    """One line about the server, then one per model with its context per request and targets at a time."""
    registry = ModelRegistry()
    lines = [f"Models to run ({len(models)}) on {registry.base_url}, "
             f"Token estimates at {CHARS_PER_TOKEN} chars/token for every model:"]
    for name in models:
        reported = registry.server_limits(name)[0]
        context = (f"{reported:,} context-size" if reported else
                   f"context not reported, using {registry.context_per_request(name):,} tokens per request")
        lines.append(f"  {name}: {context} · {string_at_a_time(registry.parallel_slots(name))}")
    return lines
