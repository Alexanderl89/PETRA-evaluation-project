"""Measure and split items by their estimated tokens, so each request stays within a budget."""
import json
from typing import Any, Callable, Dict, Hashable, Iterable, List, Optional, Sequence, TypeVar

from pydantic import BaseModel

from .tokens import token_counter_text

ItemT = TypeVar("ItemT", bound=BaseModel)


def payload_tokens(value: Any) -> int:
    """Estimated tokens of a payload as it is sent (indented JSON)."""
    return token_counter_text(json.dumps(value, indent=2))


def split_by_budget(items: Sequence[ItemT], budget: int,
                    keys_of: Optional[Callable[[ItemT], Iterable[Hashable]]] = None,
                    extra: Optional[Dict[Any, int]] = None, max_items: Optional[int] = None) -> List[List[ItemT]]:
    """Split items, in the given order, into parts of at most `budget` tokens and `max_items` items, plus the `extra` cost of each of an item's keys once per part.

    An item that is over the budget on its own gets a part of its own.
    """
    parts: List[List[ItemT]] = []
    current: List[ItemT] = []
    size, counted = 0, set()
    for item in items:
        # Measured as it is sent: inside {"items": [...]}, where it is indented deeper.
        own = payload_tokens({"items": [item.model_dump()]})
        keys = set(keys_of(item)) if keys_of else set()
        cost = own + sum((extra or {}).get(k, 0) for k in keys - counted)
        if current and (size + cost > budget or (max_items is not None and len(current) >= max_items)):
            parts.append(current)
            current, size, counted = [], 0, set()
            cost = own + sum((extra or {}).get(k, 0) for k in keys)
        current.append(item)
        size += cost
        counted |= keys
    if current:
        parts.append(current)
    return parts


def string_part_sizes(parts: Sequence[Sequence[Any]]) -> str:
    """The number of items in each part, e.g. `177 + 166 + 40`."""
    return " + ".join(str(len(part)) for part in parts)
