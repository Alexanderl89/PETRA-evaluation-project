"""Wait out a dropped connection to the model server and resend, or stop the run when it stays gone."""
import asyncio
import logging
import time
from typing import Awaitable, Callable, Dict, Optional, TypeVar

import httpx
import openai

from src.trace_sink import trace_event

# The tunnel to the server drops now and then and comes back by itself. Only broken
# connections are resent: a timeout or an HTTP error answer would fail again.

runlog = logging.getLogger("RUNLOG")  # the target's log file; warnings also reach the console
console = logging.getLogger("APP")    # the console only

RECONNECT_ATTEMPTS = 2    # resends per request after a dropped connection
RECONNECT_WAIT_S = 300    # how long to wait for the server after one drop
RECONNECT_CHECK_S = 30    # time between checks while waiting

T = TypeVar("T")


class ServerUnreachableError(RuntimeError):
    """The model server stayed unreachable, so the whole run stops."""


def is_dropped_connection(exc: BaseException) -> bool:
    """True when `exc` means the connection to the server broke, not a timeout or an HTTP error answer."""
    if isinstance(exc, (openai.APITimeoutError, httpx.TimeoutException)):  # subclasses of the two below
        return False
    return isinstance(exc, (openai.APIConnectionError, httpx.TransportError))


async def _server_answers(base_url: str, headers: Dict[str, str]) -> bool:
    """Ask the server for its model list once; True when it answers successfully."""
    try:
        async with httpx.AsyncClient(timeout=10.0) as http:
            response = await http.get(f"{base_url.rstrip('/')}/models", headers=headers)
        return response.is_success
    except httpx.HTTPError:
        return False


async def wait_for_server(base_url: str, headers: Dict[str, str]) -> Optional[float]:
    """Check the server every RECONNECT_CHECK_S; return the seconds waited once it answers, or None after RECONNECT_WAIT_S."""
    start = time.monotonic()
    while time.monotonic() - start < RECONNECT_WAIT_S:
        await asyncio.sleep(RECONNECT_CHECK_S)
        if await _server_answers(base_url, headers):
            return time.monotonic() - start
    return None


async def with_reconnect(send: Callable[[], Awaitable[T]], base_url: str, headers: Dict[str, str]) -> T:
    """Await `send()`; after a dropped connection wait for the server and send again, at most RECONNECT_ATTEMPTS times."""
    for attempt in range(1, RECONNECT_ATTEMPTS + 2):
        try:
            return await send()
        except Exception as exc:
            if not is_dropped_connection(exc):
                raise
            error = f"{type(exc).__name__}: {exc}"
            if attempt > RECONNECT_ATTEMPTS:
                raise ServerUnreachableError(
                    f"The connection to {base_url} dropped {attempt} times for one request ({error}).") from exc
            trace_event({"event": "connection_lost", "attempt": attempt, "error": error})
            runlog.warning(f"Connection to the model server lost ({error}); checking every {RECONNECT_CHECK_S} s "
                           f"for up to {RECONNECT_WAIT_S // 60} min, then resending ({attempt}/{RECONNECT_ATTEMPTS}).",
                           extra={"markup": False})
            waited = await wait_for_server(base_url, headers)
            if waited is None:
                raise ServerUnreachableError(
                    f"{base_url} did not answer within {RECONNECT_WAIT_S // 60} min after a dropped "
                    f"connection ({error}).") from exc
            trace_event({"event": "connection_restored", "attempt": attempt, "waited_s": round(waited)})
            back = f"Connection to the model server restored after {waited:.0f} s; resending the request."
            runlog.info(back, extra={"markup": False})   # the target's log, next to the warning
            console.info(back, extra={"markup": False})  # and the console, where the warning was shown
    raise AssertionError("unreachable")  # the loop always returns or raises
