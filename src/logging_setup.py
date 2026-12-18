"""Set up the two loggers: APP for the console and RUNLOG for the active log file."""
# APP     the console: INFO, or DEBUG with --debug; never written to a file.
# RUNLOG  the active log file (a target's nessus_analysis.log, startup.log,
#         priority_list.log), always DEBUG; its warnings and errors also reach the
#         console. Full prompts and answers are not logged; they are in the trace.
import contextvars
import copy
import logging
from contextlib import contextmanager, nullcontext
from pathlib import Path
from typing import Optional

from rich.errors import MarkupError
from rich.logging import RichHandler

from src.redaction import redact
from src.trace_sink import open_trace

APP = "APP"
RUNLOG = "RUNLOG"
_CONSOLE_FORMAT = "%(module)-30s - %(message)s"
_FILE_FORMAT = "%(asctime)-23s %(module)s.%(funcName)-27s - %(message)s"

_active_file: contextvars.ContextVar[Optional[logging.Handler]] = contextvars.ContextVar("active_log_file", default=None)


class _SafeRichHandler(RichHandler):
    """Console handler that prints text with invalid Rich markup (e.g. `[/x]` from a model) literally instead of failing."""

    def render_message(self, record: logging.LogRecord, message: str):
        """Render with markup, or without it when the markup is invalid."""
        try:
            return super().render_message(record, message)
        except MarkupError:
            plain = copy.copy(record)
            plain.markup = False
            return super().render_message(plain, message)


class _ActiveFileHandler(logging.Handler):
    """Write RUNLOG records to the current task's log file, so targets running at once never mix their logs."""

    def emit(self, record: logging.LogRecord) -> None:
        """Write the record, redacted and with any exception on one line, to the task's file (if any)."""
        handler = _active_file.get()
        if handler is None:
            return
        file_record = copy.copy(record)  # the console handler sees the same record
        message = record.getMessage()
        if record.exc_info and record.exc_info[0]:
            message = f"{message} | {record.exc_info[0].__name__}: {record.exc_info[1]}"
        file_record.msg, file_record.args = redact(message), None
        file_record.exc_info = file_record.exc_text = None
        handler.emit(file_record)


def _console(level: int) -> logging.Handler:
    """A console handler at `level`."""
    handler = _SafeRichHandler(show_time=False, show_path=False, markup=True)
    handler.setFormatter(logging.Formatter(_CONSOLE_FORMAT))
    handler.setLevel(level)
    return handler


def _setup_loggers(debug: bool = False) -> None:
    """Give APP and RUNLOG their handlers and keep them from passing records on."""
    app = logging.getLogger(APP)
    app.handlers = [_console(logging.DEBUG if debug else logging.INFO)]
    runlog = logging.getLogger(RUNLOG)
    runlog.handlers = [_ActiveFileHandler(), _console(logging.WARNING)]
    for logger in (app, runlog):
        logger.setLevel(logging.DEBUG)
        logger.propagate = False


def configure_logging(debug: bool = False) -> None:
    """Set up logging once for the CLI, with third-party loggers quiet unless they error."""
    logging.basicConfig(level=logging.INFO, format="%(name)s[%(funcName)s] - %(message)s",
                        handlers=[RichHandler(show_time=False, show_path=False, markup=True)])
    for name in ("mcp.client.streamable_http", "httpx", "httpx2", "bm25s"):
        logging.getLogger(name).setLevel(logging.ERROR)
    _setup_loggers(debug)


@contextmanager
def target_file_log(log_path: Path, trace_path: Optional[Path] = None, trace_meta: Optional[dict] = None):
    """Send this task's RUNLOG to `log_path` (and its trace to `trace_path`) for the duration of the block."""
    log_path.parent.mkdir(parents=True, exist_ok=True)
    handler = logging.FileHandler(log_path, mode="a", encoding="utf-8")
    handler.setFormatter(logging.Formatter(_FILE_FORMAT))
    token = _active_file.set(handler)
    try:
        with open_trace(trace_path, trace_meta) if trace_path else nullcontext():
            yield log_path
    finally:
        _active_file.reset(token)
        handler.close()


# Set up at import, so RUNLOG text can never fall through to another handler.
_setup_loggers()
