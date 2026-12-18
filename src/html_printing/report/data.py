"""Collect what the report shows from the files a run leaves in the project folder: the Nessus
metadata per host, each model's per-target state and trace, its latest run and its ranking.

Everything is read fresh from disk; nothing here writes. The result is plain dicts, so the page
builder can embed it as JSON for the browser to render.
"""
from __future__ import annotations
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Optional
import ipaddress
import logging

from src.models.io import json_load_dict
from src.models.nessus_analys_models import NessusAnalysState, RunInfo, SavedRanking
from src.path_handlers.filenames import to_filename
from src.run_status import is_running
from .common import _tolerant_load
from .timing import Interval, StageInterval, TraceTimes, seconds_left, stage_seconds, trace_times, union_seconds

logger = logging.getLogger("APP")

STATE_FILE = "nessus_analysis_state.json"
TARGET_TRACE = "nessus_analysis_trace.jsonl"
RANKING_STATE = "priority_list_state.json"
RANKING_TRACE = "priority_list_trace.jsonl"
RUN_INFO = "run_info.json"
STAGES = {"strip_agent": "strip", "triage_agent": "triage", "enrich_agent": "enrich"}
STAGE_ORDER = ("strip", "triage", "enrich", "ranking")
TARGET_STAGES = STAGE_ORDER[:3]  # the ranking is one step for the whole model
CLOCK_SLACK = 0.05  # a file's saved time can be a few milliseconds behind the clock
CSV_COLUMNS = ("model", "target", "status", "findings", "stage", "handled", "seconds", "connection_seconds_left_out")
NESSUS_SEVERITY = {4: "critical", 3: "high", 2: "medium", 1: "low", 0: "info"}


@dataclass
class ModelFiles:
    """What the report works out a model's numbers from but does not put on the pages, per target."""
    findings: dict[str, list] = field(default_factory=dict)
    spans: dict[str, list[StageInterval]] = field(default_factory=dict)
    saved: dict[str, float] = field(default_factory=dict)  # when the target's state was last saved
    run: Optional[RunInfo] = None


def ip_key(host: str) -> tuple:
    """Sort key that puts IP addresses in numeric order and anything else after them by name."""
    try:
        return (0, ipaddress.ip_address(host))
    except ValueError:
        return (1, host)


def model_folders(project: Path) -> list[Path]:
    """The project's model folders (every sub-folder except metadata/), in alphabetical order."""
    if not project.is_dir():
        return []
    return sorted((p for p in project.iterdir() if p.is_dir() and p.name != "metadata"), key=lambda p: p.name.lower())


def _nessus_severity(value) -> Optional[str]:
    """Nessus' numeric severity (0-4) as a word, or None when it is missing or not a number."""
    try:
        return NESSUS_SEVERITY.get(int(value))
    except (TypeError, ValueError):
        return None


def _where(finding: dict) -> dict:
    """Where a saved finding was found: short port and place labels, every port, and every place, sorted by port."""
    # Metadata from before findings were combined has one place in port, protocol and svc_name.
    instances = finding.get("instances") or [{"port": finding.get("port") or "", "protocol": finding.get("protocol") or "",
                                              "service": finding.get("svc_name") or ""}]
    port = lambda i: "" if i.get("port") is None else str(i["port"])  # port 0 is a port
    instances = sorted(instances, key=lambda i: _port_order(port(i)))
    ports = list(dict.fromkeys(port(i) for i in instances))
    places = list(dict.fromkeys(_string_place(port(i), i.get("protocol"), i.get("service")) for i in instances))
    return {"port": _string_first_three(ports), "place": _string_first_three(places),
            "ports": ports, "where": places if len(places) > 1 else []}


def _port_order(port: str) -> tuple:
    """A sort key that puts port numbers in numeric order, before named or empty ports."""
    return (0, int(port), "") if port.isdigit() else (1, 0, port)


def _string_place(port: str, protocol: Optional[str], service: Optional[str]) -> str:
    """One place as text, e.g. `443/tcp https`."""
    return " ".join(x for x in (f"{port}/{protocol}" if protocol else port, service or "") if x)


def _string_first_three(values: list) -> str:
    """Up to three values, then how many more, e.g. `443, 8443, 9443 +897 more`."""
    shown = ", ".join(values[:3])
    return f"{shown} +{len(values) - 3} more" if len(values) > 3 else shown


def target_entry(host: str, meta: Optional[dict], findings: list) -> dict:
    """One target with its host facts and Nessus findings, from the metadata file, or from the
    state's findings (without plugin data or Nessus severity) when there is no metadata."""
    if meta:
        vulns = [{"id": v["id"], "plugin_id": str(v.get("plugin_id") or ""), "name": v.get("plugin_name") or "(no name)",
                  "nessus": _nessus_severity(v.get("severity")), **_where(v)}
                 for v in meta.get("targetVulns") or [] if v.get("id")]
    else:
        vulns = [{"id": f.id, "plugin_id": "", "name": (f.description or f.id)[:80], "nessus": None,
                  "port": f.port, "place": _string_place(f.port, f.protocol, f.svc_name), "ports": f.port.split(", "),
                  "where": []}
                 for f in findings]
    ports = sorted({p for v in vulns for p in v["ports"] if p and p != "0"}, key=lambda p: (len(p), p))
    meta = meta or {}
    return {"host": host, "hostname": meta.get("hostname") or "", "os": meta.get("os") or "", "ports": ports, "vulns": vulns}


def _stage(node: Optional[str]) -> Optional[str]:
    """A pipeline node name as its short stage name ('triage_agent' -> 'triage')."""
    return STAGES.get(node, node) if node else None


def target_status(state: NessusAnalysState, folder: Path) -> str:
    """A target's status: done, running (being analysed by this process now), failed (its last run
    ended unfinished) or waiting (not started yet, or left unfinished)."""
    if state.next_node == "complete":
        return "done"
    if is_running(folder):
        return "running"
    return "failed" if state.failed_stage else "waiting"


def waiting_result(findings: int = 0) -> dict:
    """The result of a target a model has not started: waiting, with only its number of findings."""
    return {"dir": "", "status": "waiting", "failed_stage": None, "failed_error": None, "running_stage": None,
            "findings": findings, "handled": dict.fromkeys(TARGET_STAGES, 0), "stage_times": {}, "lost": {},
            "triage": [], "enriched": [], "files": []}


def handled_counts(state: NessusAnalysState) -> dict[str, int]:
    """How many findings each stage handled: condensed by strip, triaged and enriched."""
    original = {f.id: f.plugin_output for f in state.findings}
    condensed = sum(1 for f in state.stripped_findings if f.plugin_output != original.get(f.id, f.plugin_output))
    return {"strip": condensed, "triage": len(state.triage), "enrich": len(state.enriched)}


def target_result(folder: Path, state: NessusAnalysState) -> tuple[dict, TraceTimes]:
    """One model's result for one target (status, failure, triage, enrich output, findings handled,
    stage times, its files) and the target's trace times."""
    trace = trace_times(folder / TARGET_TRACE)
    status = target_status(state, folder)
    times = stage_seconds(trace.busy)
    result = {
        "dir": folder.name,
        "status": status,
        "failed_stage": _stage(state.failed_stage) if status == "failed" else None,
        "failed_error": state.failed_error if status == "failed" else None,
        "running_stage": _stage(state.next_node) if status == "running" else None,
        "findings": len(state.findings),
        "handled": handled_counts(state),
        "stage_times": {STAGES[k]: times[k] for k in STAGES if k in times},
        "lost": {STAGES[k]: trace.lost[k] for k in STAGES if k in trace.lost},
        "triage": [d.model_dump(mode="json") for d in state.triage],
        "enriched": [e.model_dump(mode="json") for e in state.enriched],
        "files": sorted(p.name for p in folder.iterdir() if p.is_file() and p.name.endswith(("_state.json", ".log"))),
    }
    return result, trace


def model_times(stage_times: list[dict], busy: list[Interval], ranking: list[Interval]) -> tuple[dict, float]:
    """A model's process time per stage (each stage added up over its targets, plus the ranking) and
    its elapsed time (the wall clock, with parallel targets counted once)."""
    process: dict[str, float] = {}
    for times in stage_times:
        for stage, seconds in times.items():
            process[stage] = process.get(stage, 0.0) + seconds
    if ranking:
        process["ranking"] = union_seconds(ranking)
    return {s: process[s] for s in STAGE_ORDER if s in process}, union_seconds([*busy, *ranking])


def model_usage(traces: list[TraceTimes]) -> dict:
    """A model's inference and tool time and output tokens, each target's (and the ranking's) added up like
    the process time; tokens per second only over the calls that reported their tokens (None when none did)."""
    tokens, seconds = sum(t.output_tokens for t in traces), sum(t.token_seconds for t in traces)
    return {"inference": sum(union_seconds(t.calls) for t in traces), "tools": sum(union_seconds(t.tools) for t in traces),
            "output_tokens": tokens if seconds else None, "tokens_per_s": tokens / seconds if seconds else None}


def lost_seconds(results: list[dict], ranking: float) -> dict[str, float]:
    """The seconds per stage left out of a model's times because the connection dropped."""
    lost = {stage: sum(r["lost"].get(stage, 0.0) for r in results) for stage in TARGET_STAGES}
    lost["ranking"] = ranking
    return {stage: seconds for stage, seconds in lost.items() if seconds}


def read_model(folder: Path) -> tuple[dict, ModelFiles]:
    """One model folder: its result per target it has a state for, its saved ranking and times, and
    the rest of what its numbers are worked out from."""
    results, files = {}, ModelFiles(run=_tolerant_load(RunInfo, folder / RUN_INFO))
    traces: list[TraceTimes] = []
    for target in sorted((p for p in folder.iterdir() if p.is_dir()), key=lambda p: p.name):
        state = _tolerant_load(NessusAnalysState, target / STATE_FILE)
        if state is None:
            continue
        results[state.host], trace = target_result(target, state)
        files.spans[state.host] = trace.busy
        traces.append(trace)
        files.findings[state.host] = state.findings
        files.saved[state.host] = (target / STATE_FILE).stat().st_mtime
    saved = _tolerant_load(SavedRanking, folder / RANKING_STATE)
    ranked = [e.id for e in saved.items] if saved else []
    ranking = trace_times(folder / RANKING_TRACE)
    busy = [interval for spans in files.spans.values() for _stage_name, interval in spans]
    process, elapsed = model_times([r["stage_times"] for r in results.values()], busy,
                                   [interval for _stage_name, interval in ranking.busy])
    model = {"name": folder.name, "results": results, "ranking": ranked,
             # An older file has no count, and holds every finding it ranked.
             "ranked_from": len(ranked) if saved is None or saved.ranked_from is None else saved.ranked_from,
             "process": process, "elapsed": elapsed, "usage": model_usage([*traces, ranking]),
             "lost": lost_seconds(list(results.values()), sum(ranking.lost.values()))}
    return model, files


def finish_model(model: dict, sizes: dict[str, int]) -> dict:
    """Give the model a waiting result for every project target it has not started (`sizes` has each
    target's number of findings), then its status: complete when every target is done, running when
    one is being analysed, else incomplete. A ranking is only shown for a complete model."""
    model["results"] = {host: model["results"].get(host) or waiting_result(size) for host, size in sizes.items()}
    statuses = [r["status"] for r in model["results"].values()]
    complete = bool(statuses) and all(s == "done" for s in statuses)
    model["status"] = "complete" if complete else "running" if "running" in statuses else "incomplete"
    if not complete:
        model["ranking"], model["ranked_from"] = [], 0
    return model


def _average(seconds: float, count: int) -> dict:
    """An average with the count behind it; its seconds are None when there is nothing to divide by."""
    return {"seconds": seconds / count if count else None, "n": count}


def stage_averages(model: dict) -> list[dict]:
    """A model's average times as table rows: one per target stage, the ranking (when it has a time)
    and overall. They use the finished targets (without those whose trace is missing). `finished` is
    those targets' time and `unfinished` the other targets' time. The ranking has no target, so its
    time is in the overall `finished` time but not in the overall averages."""
    ranking = model["process"].get("ranking")
    unfinished = [r["stage_times"] for r in model["results"].values() if r["status"] != "done"]
    done = [r for r in model["results"].values() if r["status"] == "done" and (r["stage_times"] or not r["findings"])]
    findings = sum(r["findings"] for r in done)
    rows, overall = [], 0.0
    for stage in TARGET_STAGES:
        used = [r for r in done if stage in r["stage_times"]]
        seconds = sum(r["stage_times"][stage] for r in used)
        overall += seconds
        rows.append({"stage": stage, "finished": seconds, "unfinished": sum(t.get(stage, 0.0) for t in unfinished),
                     "target_all": _average(seconds, len(done)), "target_used": _average(seconds, len(used)),
                     "finding_all": _average(seconds, findings),
                     "finding_handled": _average(seconds, sum(r["handled"][stage] for r in used))})
    none = dict.fromkeys(("target_all", "target_used", "finding_all", "finding_handled"))
    if ranking is not None:
        rows.append({**none, "stage": "ranking", "finished": ranking, "unfinished": 0.0,
                     "finding_handled": _average(ranking, model["ranked_from"])})
    rows.append({**none, "stage": "overall", "finished": overall + (ranking or 0.0),
                 "unfinished": sum(r["unfinished"] for r in rows),
                 "target_all": _average(overall, len(done)), "finding_all": _average(overall, findings)})
    return rows


def _clock(seconds: float) -> str:
    """Seconds since the epoch as a local date and time."""
    return datetime.fromtimestamp(seconds).strftime("%Y-%m-%d %H:%M")


def time_left(model: dict, files: ModelFiles) -> Optional[dict]:
    """How long a running model's targets still need, from its time per finding and the findings left,
    as of the last target that ended (None when it is not running or nothing has finished yet)."""
    run, results = files.run, model["results"]
    if run is None or model["status"] != "running":
        return None
    this_run = {host for host, saved in files.saved.items() if saved >= run.started - CLOCK_SLACK}
    ended = {h for h in run.targets if h in this_run and results[h]["status"] in ("done", "failed")}
    remaining = [h for h in run.targets if h not in ended]
    basis = [h for h, r in results.items() if r["status"] == "done" and r["findings"] and r["stage_times"]
             and (h in this_run or not run.forced)]
    if not basis or not remaining:
        return None
    rate = sum(sum(results[h]["stage_times"].values()) for h in basis) / sum(results[h]["findings"] for h in basis)
    as_of = max([run.started, *(files.saved[h] for h in ended)])

    def spent(host: str) -> float:
        """Seconds already spent on a target at `as_of` (with --force, only in this run)."""
        return sum(stage_seconds((stage, span) for stage, span in files.spans.get(host, [])
                                 if span[1] <= as_of and (span[0] >= run.started or not run.forced)).values())

    left = seconds_left(rate, [(run.targets[h], spent(h)) for h in remaining], run.slots)
    return {"seconds": left, "finish": _clock(as_of + left), "as_of": _clock(as_of),
            "basis": len(basis), "remaining": len(remaining), "slots": run.slots}


def collect(project: Path) -> dict:
    """Everything the report shows for a project: its targets (those analysed by any model, or
    selected in a model's latest run), every model in full, and how many hosts the Nessus report had."""
    read = [read_model(folder) for folder in model_folders(project)]
    findings: dict[str, list] = {}
    for _model, files in read:
        for host, items in files.findings.items():
            findings.setdefault(host, items)
    selected = {h for _model, files in read if files.run for h in files.run.targets}
    hosts = sorted(selected | set(findings), key=ip_key)
    targets = [target_entry(h, json_load_dict(project / "metadata" / f"{to_filename(h)}.json"), findings.get(h, []))
               for h in hosts]
    sizes = {t["host"]: len(t["vulns"]) for t in targets}
    models = []
    for model, files in read:
        finish_model(model, sizes)
        models.append({**model, "averages": stage_averages(model), "time_left": time_left(model, files)})
    in_report = len(list((project / "metadata").glob("*.json"))) if (project / "metadata").is_dir() else len(hosts)
    return {"project": project.name, "generated": datetime.now().strftime("%Y-%m-%d %H:%M"),
            "in_report": in_report, "targets": targets, "models": models}


def _target_rows(model: str, host: str, result: dict) -> list[dict]:
    """The stage_times.csv rows of one target: one per stage. Seconds are empty when the target was
    analysed but its trace is missing, so they are unknown rather than 0."""
    unknown = not result["stage_times"] and not result["lost"] and any(result["handled"].values())
    return [{"model": model, "target": host, "status": result["status"], "findings": result["findings"],
             "stage": stage, "handled": result["handled"][stage],
             "seconds": "" if unknown else result["stage_times"].get(stage, 0.0),
             "connection_seconds_left_out": "" if unknown else result["lost"].get(stage, 0.0)}
            for stage in TARGET_STAGES]


def stage_time_rows(data: dict) -> list[dict]:
    """The rows of stage_times.csv: one per model, target and stage, then one for the model's
    ranking (without a target) when it has a time."""
    rows = []
    for m in data["models"]:
        for host, result in m["results"].items():
            rows += _target_rows(m["name"], host, result)
        if "ranking" in m["process"]:
            rows.append({"model": m["name"], "target": "", "status": m["status"], "findings": "", "stage": "ranking",
                         "handled": m["ranked_from"] or "", "seconds": m["process"]["ranking"],
                         "connection_seconds_left_out": m["lost"].get("ranking", 0.0)})
    return rows


def _slim(item: dict) -> dict:
    """A triage or enrich item cut down for the main page: id, severity, and the reason above info."""
    slim = {"id": item["id"], "severity": item["severity"]}
    if item["severity"] != "info":
        slim["justification"] = item.get("justification", "")
    return slim


def main_payload(data: dict) -> dict:
    """The main page's data: every model's per-target status, times, severities and reasons, without
    the long texts (summaries, sources, PoC links), which live on the model pages."""
    models = []
    for m in data["models"]:
        results = {host: {**{k: v for k, v in r.items() if k not in ("triage", "enriched", "files")},
                          "triage": [_slim(d) for d in r["triage"]], "enriched": [_slim(e) for e in r["enriched"]]}
                   for host, r in m["results"].items()}
        models.append({**m, "results": results})
    return {**data, "models": models}


def model_payload(data: dict, name: str) -> dict:
    """One model page's data: that model in full, and the other models by name and status only."""
    model = next(m for m in data["models"] if m["name"] == name)
    others = [{"name": m["name"], "status": m["status"]} for m in data["models"]]
    return {k: v for k, v in data.items() if k != "models"} | {"model": model, "models": others}
