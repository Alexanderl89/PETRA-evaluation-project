"""List the input the models sent to their tools, per report and model, read from the per-target traces.

By default every tool is listed, so that everything sent to an outside service can be checked.
--web limits the list to the web tools:
  tavily_search, searxng_web_search (searxng_search in older runs), searxng_search_suggestions, web_url_read
hacktricks_search searches a local copy of HackTricks and sends nothing out.

Identical inputs are shown once, with how many times they were sent. Targets are not shown.

Usage:
  python evaluation/tool_inputs.py                              # every report under output/
  python evaluation/tool_inputs.py --report sectest_r3          # one report (repeatable)
  python evaluation/tool_inputs.py --tool web_url_read          # only this tool (repeatable)
  python evaluation/tool_inputs.py --web                        # only the web tools
"""
import argparse
import json
import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from report_data import OUTPUT, report_dir  # noqa: E402

WEB_TOOLS = ("tavily_search", "searxng_web_search", "searxng_search", "searxng_search_suggestions", "web_url_read")
TOOL_EVENTS = ("tool_result", "tool_error")


def _tool_calls(model_dir: Path, tools) -> Counter:
    """How often each (tool, input) pair was sent by one model, over all its targets; `tools` None means every tool."""
    calls = Counter()
    for trace in sorted(model_dir.glob("*/nessus_analysis_trace.jsonl")):
        for line in trace.read_text(encoding="utf-8").splitlines():
            if '"tool_' not in line:
                continue
            event = json.loads(line)
            if event.get("event") in TOOL_EVENTS and (tools is None or event.get("tool") in tools):
                calls[(event["tool"], json.dumps(event.get("args"), ensure_ascii=False, sort_keys=True))] += 1
    return calls


def string_input(args_json: str) -> str:
    """A tool input as `key: value` pairs on one line, strings without quotes."""
    args = json.loads(args_json)
    if not isinstance(args, dict):
        return str(args)
    return "  |  ".join(f"{key}: {value if isinstance(value, str) else json.dumps(value, ensure_ascii=False)}"
                        for key, value in args.items())


def string_model(name: str, calls: Counter) -> str:
    """One model's tool inputs, grouped by tool, most frequent first."""
    lines = [f"  {name}  ({sum(calls.values())} calls, {len(calls)} different inputs)"]
    for tool in sorted({tool for tool, _ in calls}):
        lines.append(f"    {tool}")
        mine = sorted(((n, args) for (t, args), n in calls.items() if t == tool), key=lambda x: (-x[0], x[1]))
        lines += [f"      {f'{n}x':>5}  {string_input(args)}" for n, args in mine]
    return "\n".join(lines)


def _report_names(chosen: list) -> list:
    """The report folders to read: the given ones, or every folder under output/ with model results."""
    if chosen:
        return chosen
    return sorted(d.name for d in OUTPUT.iterdir() if d.is_dir() and any(d.glob("*/*/nessus_analysis_trace.jsonl")))


def main() -> None:
    """Print the tool inputs of every model in the chosen reports."""
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--report", action="append", default=[], help="a folder name under output/ (repeatable)")
    ap.add_argument("--tool", action="append", default=[], help="only this tool (repeatable)")
    ap.add_argument("--web", action="store_true", help="only the web tools")
    args = ap.parse_args()
    tools = set(args.tool) if args.tool else set(WEB_TOOLS) if args.web else None

    for name in _report_names(args.report):
        folder = report_dir(name)
        print(f"\n=== {name} ===")
        for model_dir in sorted(d for d in folder.iterdir() if d.is_dir()):
            calls = _tool_calls(model_dir, tools)
            if calls:
                print(string_model(model_dir.name, calls))


if __name__ == "__main__":
    main()
