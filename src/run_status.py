"""Track which targets this process is analysing right now, so the report can show them as running."""
# Keyed by target folder (model + target), since the same host appears under every model.
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator

_running: set[Path] = set()


@contextmanager
def target_running(folder: Path) -> Iterator[None]:
    """Mark the target in `folder` as being analysed for the duration of the block."""
    key = folder.resolve()
    _running.add(key)
    try:
        yield
    finally:
        _running.discard(key)


def is_running(folder: Path) -> bool:
    """Whether the target in `folder` is being analysed by this process right now."""
    return folder.resolve() in _running
