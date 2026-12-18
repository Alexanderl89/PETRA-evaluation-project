"""The `show-trace` command: print a trace (`*_trace.jsonl`) as a readable conversation."""
# A trace stores each message once and later records refer to it by hash; this puts
# the conversation back together in order.
import ipaddress
import itertools
import json
import os
import pydoc
import sys
from pathlib import Path
from typing import Callable, Iterable, Iterator, List, Optional

import typer
from typing_extensions import Annotated

from src.llm_clients.call_trace import content_text
from src.llm_clients.trace_labels import message_label
from src.config import project_dir
from src.graphs.analyse_graph import STATE_NAME


def _resolve(path: Path) -> Path:
    """A trace file, or the single trace in a target folder."""
    if path.is_dir():
        traces = sorted(path.glob("*_trace.jsonl"))
        if len(traces) != 1:
            raise typer.BadParameter(f"Expected one *_trace.jsonl in {path}, found {len(traces)}.")
        return traces[0]
    if not path.is_file():
        raise typer.BadParameter(f"No trace found at {path}.")
    return path


Style = Callable[..., str]
_PREVIEW_CHARS = 100   # how much of an answer or tool output the compact view shows
_ARGS_CHARS = 80
_COLORS = {"system": "blue", "input": "green", "human": "green", "feedback": "yellow", "answer": "white",
           "ai": "white", "tool": "magenta", "summary": "cyan", "condense": "cyan", "tool-summary": "cyan"}


def _plain(text: str, **_style) -> str:
    """No styling (output that is not a terminal)."""
    return text


def _color_of(label: str) -> str:
    """The colour for a message label, from its first word."""
    return _COLORS.get(label.split(":")[0].split(" ")[0], "white")


def _preview(text: str, limit: int = _PREVIEW_CHARS) -> str:
    """`text` on one line, cut to `limit` characters."""
    flat = " ".join(text.split())
    return flat if len(flat) <= limit else flat[:limit] + "…"


def _calls_text(calls: Optional[list]) -> str:
    """Tool calls as `tool call: name(args)` lines."""
    return "\n".join(f"tool call: {c.get('name')}({json.dumps(c.get('args'), ensure_ascii=False)})"
                     for c in calls or [])


def _calls_short(calls: Optional[list]) -> str:
    """Tool calls on one line as `name(args)`, with long arguments cut."""
    return ", ".join(f"{c.get('name')}({_preview(json.dumps(c.get('args'), ensure_ascii=False), _ARGS_CHARS)})"
                     for c in calls or [])


def _message_text(record: dict) -> tuple[str, str]:
    """A message record's kind (type, or tool name) and its text including tool calls."""
    kind = record.get("type", "?")
    if kind == "tool":
        kind = f"tool {record.get('name') or ''}".strip()
    text = "\n".join(t for t in (content_text(record.get("content")), _calls_text(record.get("tool_calls"))) if t)
    return kind, text


def _build_store(records: list[dict]) -> dict:
    """Every message the trace contains, as hash -> {kind, label, text}."""
    store: dict = {}
    for r in records:
        for message in r.get("new_messages") or []:
            kind, text = _message_text(message)
            label = message_label(message.get("type", "?"), content_text(message.get("content")),
                                  message.get("name"), message.get("tool_calls"))
            store[message["hash"]] = {"kind": kind, "label": label, "text": text}
        if r.get("event") == "llm_call" and r.get("response_hash"):
            text = _message_text({"content": r.get("content"), "tool_calls": r.get("tool_calls")})[1]
            store[r["response_hash"]] = {"kind": "ai", "label": f"answer #{r.get('seq')}", "text": text}
        if r.get("event") == "tool_result" and r.get("hash"):
            text = content_text(r.get("content"))
            store[r["hash"]] = {"kind": f"tool {r.get('tool')}", "text": text,
                                "label": f"tool {r.get('tool')} #{r.get('seq')} ({len(text):,} chars)"}
    return store


def _where(r: dict) -> str:
    """A record's stage and attempt, e.g. 'triage_agent#1'."""
    stage = r.get("stage") or "-"
    return f"{stage}#{r['attempt']}" if "attempt" in r else stage


def _call_header(r: dict, style: Style) -> str:
    """The first line of a model call: number, time, stage, role, model, tokens, duration and outcome."""
    usage = r.get("usage") or {}
    outcome = r.get("finish_reason") or ("ERROR" if r.get("error") else "")
    color = "green" if outcome == "stop" else "red" if outcome == "ERROR" else "yellow"
    number = style(f"=== #{r.get('seq')}", bold=True)
    tokens = (style(f"in {usage['input_tokens']} / out {usage.get('output_tokens')} tokens", dim=True)
              if usage.get("input_tokens") is not None else "")
    seconds = (r.get("duration_ms") or 0) / 1000
    return (f"\n{number} {str(r.get('ts', ''))[11:19]}  {style(_where(r), fg='cyan')}  {r.get('role')}  "
            f"{style(str(r.get('model')), fg='magenta')}  {tokens}  {seconds:.1f} s  {style(outcome, fg=color)}")


def _render_call(r: dict, store: dict, shown: set, reasoning: bool, style: Style) -> Iterator[str]:
    """Full text blocks for one model call: header, messages not shown before, reasoning and answer (or the error)."""
    yield _call_header(r, style)
    hashes = r.get("prompt_hashes") or []
    earlier = sum(1 for h in hashes if h in shown)
    if earlier:
        yield style(f"({earlier} earlier message(s) not repeated)", dim=True)
    for digest in hashes:
        if digest in shown:
            continue
        shown.add(digest)
        message = store.get(digest, {"kind": "?", "label": "?", "text": "(message not in this trace)"})
        yield f"{style('--- ' + message['kind'], fg=_color_of(message['label']), bold=True)}\n{message['text']}"
    if r.get("error"):
        yield style(f"!!! {r.get('error_type') or 'error'}: {r.get('error')}", fg="red", bold=True)
        return
    if reasoning and r.get("reasoning"):
        yield f"{style('--- reasoning (' + str(r.get('reasoning_source')) + ')', dim=True)}\n{r['reasoning']}"
    answer = "\n".join(t for t in (content_text(r.get("content") or ""), _calls_text(r.get("tool_calls"))) if t)
    yield f"{style('--- answer', fg='white', bold=True)}\n{answer}"
    if r.get("response_hash"):
        shown.add(r["response_hash"])


def _render_call_compact(r: dict, store: dict, shown: set, reasoning: bool, style: Style) -> Iterator[str]:
    """One model call in a few lines: header, the prompt as labels (earlier ones dimmed), reasoning size, answer preview."""
    lines = [_call_header(r, style)]
    labels = []
    for digest in r.get("prompt_hashes") or []:
        label = store.get(digest, {}).get("label", "? (not in this trace)")
        labels.append(style(label, fg=_color_of(label), dim=digest in shown))
        shown.add(digest)
    lines.append(f"    prompt: {' · '.join(labels)}")
    if r.get("error"):
        lines.append("    " + style(f"!!! {r.get('error_type') or 'error'}: {_preview(str(r.get('error')))}",
                                     fg="red", bold=True))
        return iter(lines)
    if reasoning and r.get("reasoning"):
        lines.append("    " + style(f"reasoning: {len(r['reasoning']):,} chars", dim=True))
    text = content_text(r.get("content") or "")
    answer = f"{_preview(text)} ({len(text):,} chars)" if text else ""
    calls = _calls_short(r.get("tool_calls"))
    lines.append(f"    {style('answer:', bold=True)} {answer}" + (f"  calls {style(calls, fg='magenta')}" if calls else ""))
    if r.get("response_hash"):
        shown.add(r["response_hash"])
    return iter(lines)


def _render_tool_result(r: dict, full: bool, style: Style) -> str:
    """One tool result: name, arguments and status, with its output in full or as a preview."""
    text = content_text(r.get("content"))
    args = json.dumps(r.get("args"), ensure_ascii=False)
    status = r.get("status") or ""
    number = style(f"=== #{r.get('seq')}", bold=True)
    head = (f"\n{number} {str(r.get('ts', ''))[11:19]}  "
            f"{style(_where(r), fg='cyan')}  {style('tool ' + str(r.get('tool')), fg='magenta')}"
            f"({args if full else _preview(args, _ARGS_CHARS)})  {style(status, fg='red' if status == 'error' else 'green')}")
    return f"{head}\n{text}" if full else f"{head}  {len(text):,} chars\n    {_preview(text)}"


def _render_other(r: dict, style: Style) -> str:
    """An error or any other trace event on one line."""
    if r.get("event") in ("tool_error", "graph_error"):
        name = f" {r.get('tool')}" if r.get("tool") else ""
        return "\n" + style(f"!!! #{r.get('seq')} {_where(r)}  {r.get('event')}{name}: "
                            f"{r.get('error_type')}: {r.get('error')}", fg="red", bold=True)
    details = {k: v for k, v in r.items() if k not in ("seq", "ts", "event", "target", "stage", "attempt")}
    return "\n" + style(f"--- #{r.get('seq')} {_where(r)}  {r.get('event')}  "
                        f"{_preview(json.dumps(details, ensure_ascii=False), 150)}", fg="yellow")


def render_trace(records: Iterable[dict], stage: Optional[str] = None, reasoning: bool = True,
                 full: bool = False, style: Style = _plain, seqs: Optional[set[int]] = None) -> Iterator[str]:
    """Readable text blocks for the trace records (compact unless `full`), optionally one stage or only the `seqs`."""
    records = list(records)
    store, shown = _build_store(records), set()
    render_call = _render_call if full else _render_call_compact
    for r in records:
        if (stage and r.get("stage") != stage) or (seqs and r.get("seq") not in seqs):
            continue
        event = r.get("event")
        if event == "llm_call":
            yield from render_call(r, store, shown, reasoning, style)
        elif event == "tool_result":
            shown.add(r.get("hash"))
            yield _render_tool_result(r, full, style)
        else:
            yield _render_other(r, style)


def render_message(records: Iterable[dict], digest: str, style: Style = _plain) -> Iterator[str]:
    """The one message whose hash is (or starts with) `digest`, in full with its label."""
    store = _build_store(list(records))
    hits = [h for h in store if h.startswith(digest)]
    if len(hits) != 1:
        raise typer.BadParameter(f"{'No' if not hits else len(hits)} message(s) in this trace match hash '{digest}'.")
    message = store[hits[0]]
    yield style(f"--- {message['label']}  ({hits[0][:12]}…)", fg=_color_of(message["label"]), bold=True)
    yield message["text"]


# ---------------------------------------------------------------------------
# Finding a trace in a project: model -> target -> stage
# ---------------------------------------------------------------------------

def _pick(title: str, options: list[str]) -> int:
    """Ask the user to choose one of `options` by number and return its index; no question when there is only one."""
    if len(options) == 1:
        return 0
    typer.echo(title)
    for number, option in enumerate(options, start=1):
        typer.echo(f"  {number:>2}) {option}")
    while True:
        choice = typer.prompt("Choose", type=int, default=1)
        if 1 <= choice <= len(options):
            return choice - 1
        typer.echo(f"Pick a number from 1 to {len(options)}.")


def _narrow(items: list[Path], query: Optional[str], what: str, key: Callable[[Path], str]) -> list[Path]:
    """The items whose name contains `query` (dots and underscores alike), only the exact match if one exists."""
    if not query:
        return items
    norm = lambda s: s.replace(".", "_").lower()
    hits = [p for p in items if norm(query) in norm(key(p))]
    if not hits:
        raise typer.BadParameter(f"No {what} matches '{query}'. Available: {', '.join(key(p) for p in items)}")
    return [p for p in hits if norm(key(p)) == norm(query)] or hits


def _model_dirs(project: Path) -> list[Path]:
    """The model folders in the project that hold at least one trace."""
    return sorted((d for d in project.iterdir() if d.is_dir() and any(d.glob("**/*_trace.jsonl"))),
                  key=lambda d: d.name.lower())


def _trace_name(trace: Path, model_dir: Path) -> str:
    """A trace's short name: its target (as an address) for a target trace, its file stem for a model-level one."""
    if trace.parent == model_dir:
        return trace.name.removesuffix("_trace.jsonl")
    name = trace.parent.name.replace("_", ".")
    return name if trace.name == f"{STATE_NAME}_trace.jsonl" else f"{name} · {trace.name.removesuffix('_trace.jsonl')}"


def _ip_key(name: str) -> tuple:
    """Sort key that orders addresses numerically and puts other names after them."""
    try:
        return (0, ipaddress.ip_address(name.split(" ")[0]), name)
    except ValueError:
        return (1, name)


def _trace_files(model_dir: Path) -> list[Path]:
    """Every trace of one model: the targets' traces by address, then model-level ones such as the ranking."""
    targets = sorted(model_dir.glob("*/*_trace.jsonl"), key=lambda t: _ip_key(_trace_name(t, model_dir)))
    return targets + sorted(model_dir.glob("*_trace.jsonl"))


def _target_status(folder: Path) -> str:
    """The target's status from its state file: complete, failed at X, in progress (X), or '' without one."""
    try:
        state = json.loads((folder / f"{STATE_NAME}_state.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return ""
    if state.get("next_node") == "complete":
        return "complete"
    if state.get("failed_stage"):
        return f"failed at {state['failed_stage']}"
    return f"in progress ({state['next_node']})" if state.get("next_node") else ""


def _choose_trace(project: Path, model: Optional[str], target: Optional[str]) -> Path:
    """Lead the user from a project folder to one trace: the model first, then the target or ranking."""
    if not project.is_dir():
        raise typer.BadParameter(f"No project folder at {project}.")
    models = _model_dirs(project)
    if not models:
        raise typer.BadParameter(f"No traces under {project}.")
    models = _narrow(models, model, "model", key=lambda d: d.name)
    model_dir = models[_pick(f"Models in {project}:", [d.name for d in models])]

    traces = _narrow(_trace_files(model_dir), target, "trace", key=lambda t: _trace_name(t, model_dir))
    width = max(len(_trace_name(t, model_dir)) for t in traces)
    labels = [f"{_trace_name(t, model_dir):<{width}}  "
              f"{'(ranking)' if t.parent == model_dir else _target_status(t.parent)}".rstrip() for t in traces]
    return traces[_pick(f"Traces for {model_dir.name}:", labels)]


def _stage_counts(records: list[dict]) -> dict[str, int]:
    """Model calls per stage, in the order the stages first appear in the trace."""
    counts: dict[str, int] = {}
    for r in records:
        if r.get("stage"):
            counts[r["stage"]] = counts.get(r["stage"], 0) + (r.get("event") == "llm_call")
    return counts


def _choose_stage(records: list[dict]) -> Optional[str]:
    """Ask which stage to show when the trace has more than one; None means all of them."""
    counts = _stage_counts(records)
    if len(counts) < 2:
        return None
    width = max(len(s) for s in counts)
    labels = ["all", *(f"{s:<{width}}  ({n} call{'' if n == 1 else 's'})" for s, n in counts.items())]
    index = _pick("Stages in this trace:", labels)
    return list(counts)[index - 1] if index else None


# ---------------------------------------------------------------------------
# The command
# ---------------------------------------------------------------------------

def _load_records(trace: Path) -> list[dict]:
    """The trace's records, skipping (and reporting) lines that are not valid JSON."""
    records = []
    for number, line in enumerate(trace.read_text(encoding="utf-8").splitlines(), start=1):
        try:
            records.append(json.loads(line))
        except ValueError:
            typer.echo(f"(line {number} is not valid JSON, skipped)", err=True)
    return records


def _output(blocks: Iterable[str], pager: bool) -> None:
    """Print the text blocks, through the pager when wanted and the output is a terminal."""
    if pager and sys.stdout.isatty():
        if "R" not in os.environ.get("LESS", ""):
            os.environ["LESS"] = (os.environ.get("LESS", "") + " -R").strip()  # let less show the colours
        pydoc.pager("\n".join(blocks) + "\n")  # $PAGER, else less
    else:
        for block in blocks:
            typer.echo(block)


def show_trace(
    path: Annotated[Optional[Path], typer.Argument(
        help="A *_trace.jsonl file or a target folder; leave out and use --project to choose from lists")] = None,
    project_path: Annotated[Optional[str], typer.Option(
        "-o", "--project", help="Project folder, as for nessus-analysis: a plain name goes under output/")] = None,
    model: Annotated[Optional[str], typer.Option("-m", "--model", help="Model folder, or part of its name")] = None,
    target: Annotated[Optional[str], typer.Option(
        "-t", "--target", help="Target (or 'priority_list'), or part of it, e.g. 142")] = None,
    stage: Annotated[Optional[str], typer.Option("--stage", help="Only this stage, e.g. triage_agent")] = None,
    no_reasoning: Annotated[bool, typer.Option("--no-reasoning", help="Leave out the model's reasoning")] = False,
    no_pager: Annotated[bool, typer.Option("--no-pager", help="Print straight to the terminal, without less")] = False,
    full: Annotated[bool, typer.Option("--full", help="Show every message, answer and tool output in full")] = False,
    hash_: Annotated[Optional[str], typer.Option(
        "--hash", help="Show only the message with this hash (or the start of it), in full")] = None,
    seq: Annotated[Optional[List[int]], typer.Option(
        "-s", "--seq", help="Show only record #N in full, with every prompt message (repeatable)")] = None,
) -> None:
    """Print a trace compactly (prompts as labels, previews of answers and tool output), or in full with --full."""
    if path is None and project_path is None:
        raise typer.BadParameter("Give a trace file or target folder, or --project to choose from lists.")
    trace = _resolve(path) if path is not None else _choose_trace(project_dir(project_path), model, target)
    records = _load_records(trace)
    style = typer.style if sys.stdout.isatty() else _plain
    if hash_:
        _output(render_message(records, hash_, style), not no_pager)
        return
    if seq:
        missing = sorted(set(seq) - {r.get("seq") for r in records})
        if missing:
            raise typer.BadParameter(f"No record #{', #'.join(map(str, missing))} in this trace "
                                     f"(#1 to #{len(records)}).")
    elif path is None and stage is None:
        stage = _choose_stage(records)
    header = style(f"Trace: {trace}  ({len(records)} records)" + (f"  stage {stage}" if stage else ""), bold=True)
    blocks = render_trace(records, stage=stage, reasoning=not no_reasoning, full=full or bool(seq),
                          style=style, seqs=set(seq or []))
    _output(itertools.chain([header], blocks), not no_pager)
