"""Reading a report for the evaluation scripts: its output folder under output/ and its .nessus file.

An output folder holds the report's findings (metadata/*.json), one folder per model with its per-target
states and, once it has finished, its ranking (priority_list_state.json), and the pentesters' selection
files p1_*.json, p2_*.json and p3_*.json. A selection file holds at most five selections, most important
first; a selection is one id, or a list of ids the pentester counts as the same vulnerability:

  {"ids": ["T3.V12", ["T5.V0", "T7.V4"]]}
"""
import json
import re
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

OUTPUT = Path(__file__).resolve().parent.parent / "output"
LEVELS = ["Info", "Low", "Medium", "High", "Critical"]
PENTESTERS = ("P1", "P2", "P3")
MAX_SELECTIONS = 5
RANK_TOP = 10  # ids kept from each model's ranking


def finding_order(finding_id: str) -> tuple:
    """A sort key that puts T2.V10 after T2.V9."""
    return tuple(int(n) for n in re.findall(r"\d+", finding_id))


def level(value) -> str:
    """A severity as one of LEVELS, from Nessus' 0–4 or a model's word; anything else is Info."""
    if isinstance(value, int) and 0 <= value < len(LEVELS):
        return LEVELS[value]
    word = str(value or "").strip().capitalize()
    return word if word in LEVELS else "Info"


def string_port(instance: dict) -> str:
    """'443/tcp (www)' for one port of a finding."""
    service = f" ({instance['service']})" if instance.get("service") else ""
    return f"{instance.get('port')}/{instance.get('protocol', '')}{service}"


def report_dir(name: str) -> Path:
    """The output folder of a report name; stops with the available names if there is none."""
    path = OUTPUT / name
    if name in (".", "..") or Path(name).name != name or not path.is_dir():
        available = ", ".join(sorted(d.name for d in OUTPUT.iterdir() if d.is_dir())) if OUTPUT.is_dir() else "none"
        sys.exit(f"No report {name!r} in {OUTPUT}. Available: {available}.")
    return path


def read_findings(folder: Path) -> dict:
    """Every finding of the report by id, from its saved metadata: plugin, description, host, ports and Nessus severity."""
    findings = {}
    for path in sorted((folder / "metadata").glob("*.json")):
        for v in json.loads(path.read_text())["targetVulns"]:
            findings[v["id"]] = {
                "id": v["id"], "plugin_id": str(v.get("plugin_id", "")), "name": v.get("plugin_name", ""),
                "description": v.get("description", ""), "host": v.get("host", ""), "hostname": v.get("hostname", ""),
                "ports": list(dict.fromkeys(string_port(i) for i in v.get("instances", []))),
                "severity": level(v.get("severity")),
            }
    if not findings:
        sys.exit(f"No findings in {folder / 'metadata'}.")
    return findings


def model_dirs(folder: Path) -> list:
    """The folders of the models that finished the report, that is, that have a saved ranking."""
    return [d for d in sorted(folder.iterdir()) if (d / "priority_list_state.json").is_file()]


def ranking(model_dir: Path) -> list:
    """A model's top RANK_TOP finding ids from its saved ranking, most important first."""
    items = json.loads((model_dir / "priority_list_state.json").read_text())["items"]
    return [item["id"] for item in items[:RANK_TOP]]


def states(model_dir: Path) -> list:
    """A model's per-target states (triage and enrichment results), one per target."""
    return [json.loads(p.read_text()) for p in sorted(model_dir.glob("*/nessus_analysis_state.json"))]


def _selections(path: Path) -> list:
    """A pentester file's selections, each as a list of ids (a single id becomes a list of one)."""
    entries = json.loads(path.read_text()).get("ids", [])
    return [[e] if isinstance(e, str) else list(e) for e in entries]


def _selection_problems(selections: list, findings: dict) -> list:
    """Why a pentester's selections are not valid: too many, empty, unknown or repeated ids."""
    problems = [f"{len(selections)} selections, at most {MAX_SELECTIONS}"] if len(selections) > MAX_SELECTIONS else []
    seen = set()
    for n, ids in enumerate(selections, start=1):
        if not ids:
            problems.append(f"selection {n} is empty")
        unknown = [i for i in ids if i not in findings]
        if unknown:
            problems.append(f"selection {n}: not findings of this report: {', '.join(unknown)}")
        repeated = [i for i in ids if i in seen]
        if repeated:
            problems.append(f"selection {n}: already selected: {', '.join(repeated)}")
        seen.update(ids)
    return problems


def pentesters(folder: Path, findings: dict) -> dict:
    """Each pentester's checked selections from p<n>_*.json; a missing file is left out with a note."""
    result = {}
    for name in PENTESTERS:
        paths = sorted(folder.glob(f"{name.lower()}_*.json"))
        if len(paths) > 1:
            sys.exit(f"{folder.name}: more than one file for {name}: {', '.join(p.name for p in paths)}.")
        if not paths:
            print(f"  note: no {name.lower()}_*.json, {name} is left out")
            continue
        selections = _selections(paths[0])
        problems = _selection_problems(selections, findings)
        if problems:
            sys.exit(f"{paths[0]}:\n  " + "\n  ".join(problems))
        result[name] = selections
    return result


def _float(text) -> float:
    """A score as a float, or -1 when it is missing or not a number."""
    try:
        return float(text)
    except (TypeError, ValueError):
        return -1.0


def read_nessus(nessus: Path) -> dict:
    """Every finding of a .nessus file by PETRA id, in report order: plugin ID, Nessus severity, highest CVSS v3, v4 and v2, and CVEs."""
    findings = {}
    for t, host in enumerate(ET.parse(nessus).getroot().iter("ReportHost")):
        first = {}
        for index, item in enumerate(host.findall("ReportItem")):
            plugin, severity = item.get("pluginID", ""), int(item.get("severity", "0") or "0")
            # The same key as combine_vulns in src/cli/cli_input.py, so the ids are PETRA's.
            key = (plugin, severity, item.findtext("description", default="").strip()) if plugin else ("item", index)
            fid = f"T{t}.V{first.setdefault(key, index)}"
            f = findings.setdefault(fid, {"plugin_id": plugin, "severity": severity, "cvss3": -1.0, "cvss4": -1.0,
                                          "cvss2": -1.0, "cves": set(), "order": (t, first[key])})
            f["cvss3"] = max(f["cvss3"], _float(item.findtext("cvss3_base_score")))
            f["cvss4"] = max(f["cvss4"], _float(item.findtext("cvss4_base_score")))
            f["cvss2"] = max(f["cvss2"], _float(item.findtext("cvss_base_score")))
            f["cves"].update(c.text.strip().upper() for c in item.findall("cve") if c.text)
    return findings
