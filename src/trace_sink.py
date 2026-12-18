"""Write the per-target JSONL trace: one redacted JSON record per line, for the current task."""
import contextvars
import json
import logging
import threading
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from src.redaction import redact_data

_current_trace: contextvars.ContextVar[Optional["_TraceSink"]] = contextvars.ContextVar("current_trace", default=None)
_trace_fields: contextvars.ContextVar[Optional[dict]] = contextvars.ContextVar("trace_fields", default=None)


class _TraceSink:
    """Appends one JSON record per line to a trace file."""

    def __init__(self, path: Path, meta: Optional[dict] = None):
        """Open the sink at `path`, continuing the record count of an existing file."""
        self.path = path
        self.meta = dict(meta or {})
        self.seen: set[str] = set()
        self._lock = threading.Lock()
        self.seq = 0
        if path.exists():  # a resumed run keeps counting from the existing file
            with path.open("rb") as f:
                self.seq = sum(1 for _ in f)

    def write(self, record: dict) -> None:
        """Append `record` with its number, time, the sink's meta and the scope fields."""
        with self._lock:
            self.seq += 1
            # Local time like the .log files, with the UTC offset so it stays unambiguous.
            now = datetime.now(timezone.utc).astimezone().isoformat(timespec="milliseconds")
            entry = {"seq": self.seq, "ts": now, **self.meta, **trace_fields(), **record}
            line = json.dumps(redact_data(entry), ensure_ascii=False, default=str)
            with self.path.open("a", encoding="utf-8") as f:
                f.write(line + "\n")


@contextmanager
def open_trace(path: Path, meta: Optional[dict] = None):
    """Write trace records to `path` for the duration of the block (this task only)."""
    path.parent.mkdir(parents=True, exist_ok=True)
    token = _current_trace.set(_TraceSink(path, meta))
    try:
        yield
    finally:
        _current_trace.reset(token)


def trace_active() -> bool:
    """Whether this task has a trace open."""
    return _current_trace.get() is not None


def trace_event(record: dict) -> None:
    """Write one record to the active trace, if any; never raises, so tracing can't fail an analysis."""
    sink = _current_trace.get()
    if sink is None:
        return
    try:
        sink.write(record)
    except Exception as exc:
        logging.getLogger("RUNLOG").warning(f"Could not write trace record: {type(exc).__name__}",
                                            extra={"markup": False})


def first_time_in_trace(key: str) -> bool:
    """True the first time `key` is stored in the active trace."""
    sink = _current_trace.get()
    if sink is None or key in sink.seen:
        return False
    sink.seen.add(key)
    return True


def trace_fields() -> dict:
    """The fields (e.g. stage, attempt) that trace_scope adds to records right now."""
    return dict(_trace_fields.get() or {})


@contextmanager
def trace_scope(**fields):
    """Add fields such as stage and attempt to every trace record in this block."""
    token = _trace_fields.set({**trace_fields(), **fields})
    try:
        yield
    finally:
        _trace_fields.reset(token)
