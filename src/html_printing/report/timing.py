"""Work out how long targets, stages and models took from the trace files the run already writes."""
# A trace record is written when something finishes: an `llm_call` at the end of a model
# call (with its `duration_ms`), a `tool_result` / `tool_error` when a tool returns. So a
# model call covers [ts - duration, ts], and its tools run from its end to their results.
# Only these busy intervals count, so the time a run was stopped (between two runs) is
# never counted, and parallel targets are counted once in a model's total (union).
#
# A dropped connection is not the model's time. `connection_lost` / `connection_restored`
# mark the wait for the server, but not which model call it belongs to. When one call was
# in progress, that call counts only from its last resend (the failed requests and the
# waits are left out). With parallel calls only the waits are. A call that ended because
# the server never came back is left out completely.
from __future__ import annotations
from datetime import datetime
from pathlib import Path
from typing import Dict, Iterable, List, NamedTuple, Optional, Tuple
import json

Interval = Tuple[float, float]  # (start, end) in seconds since the epoch
StageInterval = Tuple[Optional[str], Interval]

_TOOL_EVENTS = ("tool_result", "tool_error")
_UNREACHABLE = "ServerUnreachableError"
_SLACK = 0.05  # a call's start is worked out from its rounded duration, so it can be slightly late


class Call(NamedTuple):
    """One model call in a trace."""
    stage: Optional[str]
    span: Interval
    unreachable: bool  # it ended because the server never came back
    tokens: Optional[int] = None  # its output tokens, when the trace has them


class Outage(NamedTuple):
    """One wait for the server, and the call that was in progress when that is known."""
    wait: Interval
    owner: Optional[Call]


class TraceTimes(NamedTuple):
    """A trace's busy intervals, the seconds per stage left out for dropped connections, and its model and tool use."""
    busy: List[StageInterval]
    lost: Dict[Optional[str], float]
    calls: List[Interval] = []    # the model calls' own time, without waits for the server
    tools: List[Interval] = []    # the tools' time, without waits for the server
    output_tokens: int = 0        # summed over the calls that reported them
    token_seconds: float = 0.0    # the own time of those calls


_cache: Dict[Path, Tuple[Tuple[int, int], TraceTimes]] = {}


def _timestamp(record: dict) -> Optional[float]:
    """The record's `ts` as seconds since the epoch, or None when it is missing or unreadable."""
    try:
        return datetime.fromisoformat(record["ts"]).timestamp()
    except (KeyError, TypeError, ValueError):
        return None


def _read_records(path: Path) -> List[Tuple[float, dict]]:
    """The records of one trace file that have a time, each with it."""
    records = []
    with path.open(encoding="utf-8") as f:
        for line in f:
            try:
                record = json.loads(line)
            except json.JSONDecodeError:
                continue  # a line still being written
            ts = _timestamp(record)
            if ts is not None:
                records.append((ts, record))
    return records


def _calls_and_tools(records: List[Tuple[float, dict]]) -> Tuple[List[Call], List[StageInterval]]:
    """The model calls and the tool intervals in a trace, with lost connections still included."""
    calls: List[Call] = []
    tools: List[StageInterval] = []
    for end, record in records:
        event, stage = record.get("event"), record.get("stage")
        if event == "llm_call" and isinstance(record.get("duration_ms"), (int, float)):
            tokens = (record.get("usage") or {}).get("output_tokens")
            calls.append(Call(stage, (end - record["duration_ms"] / 1000, end), record.get("error_type") == _UNREACHABLE,
                              tokens if isinstance(tokens, int) else None))
        elif event in _TOOL_EVENTS and calls and end >= calls[-1].span[1]:
            tools.append((stage, (calls[-1].span[1], end)))
    return calls, tools


def _waits(records: List[Tuple[float, dict]]) -> List[Interval]:
    """The waits that ended with the server back, each from its connection drop.

    A drop is matched by the recorded wait, not by order: a stopped run leaves a drop without an end."""
    drops = [ts for ts, record in records if record.get("event") == "connection_lost"]
    waits = []
    for back, record in records:
        if record.get("event") != "connection_restored":
            continue
        start = back - (record.get("waited_s") or 0)
        before = [ts for ts in drops if ts <= back]
        waits.append((min(before, key=lambda ts: abs(ts - start)) if before else start, back))
    return waits


def _in_progress(calls: List[Call], ts: float) -> List[Call]:
    """The calls that were in progress at `ts`."""
    return [c for c in calls if c.span[0] - _SLACK <= ts <= c.span[1]]


def _outages(records: List[Tuple[float, dict]], calls: List[Call]) -> List[Outage]:
    """Every wait for the server in a trace, with the call it belongs to when only one was in progress."""
    outages = []
    for wait in _waits(records):
        active = _in_progress(calls, wait[0])
        outages.append(Outage(wait, active[0] if len(active) == 1 else None))
    drops = [ts for ts, record in records if record.get("event") == "connection_lost"]
    for call in (c for c in calls if c.unreachable):  # its last wait has no end of its own
        during = [ts for ts in drops if call.span[0] - _SLACK <= ts <= call.span[1]]
        outages.append(Outage((max(during, default=call.span[1]), call.span[1]), call))
    return outages


def _subtract(span: Interval, holes: Iterable[Interval]) -> List[Interval]:
    """The parts of `span` that no hole covers."""
    parts, start = [], span[0]
    for hole_start, hole_end in sorted(holes):
        if hole_end <= start or hole_start >= span[1]:
            continue
        if hole_start > start:
            parts.append((start, hole_start))
        start = max(start, hole_end)
    if start < span[1]:
        parts.append((start, span[1]))
    return parts


def _kept_call(call: Call, outages: List[Outage]) -> List[Interval]:
    """The parts of a model call that were the model's own time, without the waits for the server and its failed requests."""
    if call.unreachable:
        return []
    own = [(call.span[0], o.wait[1]) for o in outages if o.owner is call]
    return _subtract(call.span, [o.wait for o in outages] + own)


def _kept_tool(span: Interval, outages: List[Outage]) -> List[Interval]:
    """The parts of a tool interval that were not lost to a dropped connection."""
    # From the failed request's start when its call is known, so a tool interval can't count it instead.
    return _subtract(span, [(o.owner.span[0] if o.owner else o.wait[0], o.wait[1]) for o in outages])


def _seconds_by_stage(intervals: Iterable[StageInterval]) -> Dict[Optional[str], float]:
    """Seconds per stage, with the intervals that have no stage under None."""
    stages: Dict[Optional[str], List[Interval]] = {}
    for stage, interval in intervals:
        stages.setdefault(stage, []).append(interval)
    return {stage: union_seconds(spans) for stage, spans in stages.items()}


def _read_times(path: Path) -> TraceTimes:
    """One trace file's busy intervals, the time left out for dropped connections, and its model and tool use."""
    records = _read_records(path)
    calls, tools = _calls_and_tools(records)
    outages = _outages(records, calls)
    kept_calls = [(call, _kept_call(call, outages)) for call in calls]
    kept_tools = [(stage, part) for stage, span in tools for part in _kept_tool(span, outages)]
    busy = [*((call.stage, part) for call, parts in kept_calls for part in parts), *kept_tools]
    lost: Dict[Optional[str], float] = {}
    if outages:
        kept = _seconds_by_stage(busy)
        everything = [*((c.stage, c.span) for c in calls), *tools]
        lost = {stage: total - kept.get(stage, 0.0) for stage, total in _seconds_by_stage(everything).items()
                if total - kept.get(stage, 0.0) > 0}
    reported = [(call.tokens, parts) for call, parts in kept_calls if call.tokens is not None]
    return TraceTimes(busy, lost, [part for _call, parts in kept_calls for part in parts], [span for _s, span in kept_tools],
                      sum(tokens for tokens, _parts in reported),
                      sum(end - start for _tokens, parts in reported for start, end in parts))


def trace_times(path: Path) -> TraceTimes:
    """A trace file's times (empty when there is none), re-read only when the file changed."""
    try:
        stat = path.stat()
    except OSError:
        return TraceTimes([], {})
    key = (stat.st_size, stat.st_mtime_ns)
    cached = _cache.get(path)
    if cached is None or cached[0] != key:
        cached = (key, _read_times(path))
        _cache[path] = cached
    return cached[1]


def union_seconds(intervals: Iterable[Interval]) -> float:
    """Total seconds covered by `intervals`, counting overlapping time once."""
    total, current = 0.0, None
    for start, end in sorted(intervals):
        if current is None or start > current[1]:
            if current is not None:
                total += current[1] - current[0]
            current = [start, end]
        else:
            current[1] = max(current[1], end)
    if current is not None:
        total += current[1] - current[0]
    return total


def stage_seconds(intervals: Iterable[StageInterval]) -> Dict[str, float]:
    """Seconds per stage, in the order the stages first appear; records without a stage are left out."""
    return {stage: seconds for stage, seconds in _seconds_by_stage(intervals).items() if stage}


def seconds_left(rate: float, remaining: Iterable[Tuple[int, float]], slots: int) -> float:
    """Seconds until the remaining targets, each (findings, seconds already spent), are done with
    `slots` running at a time and `rate` seconds per finding; never less than the largest one needs."""
    work = [max(0.0, findings * rate - spent) for findings, spent in remaining]
    return max(sum(work) / max(slots, 1), max(work, default=0.0))


def duration(seconds: float) -> str:
    """Seconds as a short text: '41s', '6m 41s' or '3h 12m'."""
    s = int(round(seconds))
    if s < 60:
        return f"{s}s"
    if s < 3600:
        return f"{s // 60}m {s % 60:02d}s"
    return f"{s // 3600}h {s % 3600 // 60:02d}m"
