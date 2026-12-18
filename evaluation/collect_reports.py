"""Collect what the evaluation needs from one or more reports into one JSON file per report.

A report is a folder name under output/, for example sectest_r1. From it, the script takes:

  rankings    every model's top 10 finding ids, in order (models without a saved ranking are left out)
  pentesters  P1, P2 and P3's selections from p1_*.json, p2_*.json and p3_*.json in the report folder
  texts       what each model wrote about its top 5 findings in enrichment (for the blind evaluation)
  findings    the Nessus side (plugin, description, host, ports) of the findings in any of the lists above

The pentester files and their checks are described in report_data.py.

Usage:
  python evaluation/collect_reports.py --report sectest_r1 --report sectest_r2

Writes evaluation/data/<report>.json. The files hold Nessus data and are not committed.
"""
import argparse
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from report_data import finding_order, model_dirs, pentesters, ranking, read_findings, report_dir, states  # noqa: E402

DATA_DIR = HERE / "data"
TEXT_TOP = 5     # findings per model whose enrichment text is kept


def _texts(model_dir: Path, ids: list) -> dict:
    """What the model wrote in enrichment about each of `ids`, by id; stops if one has no enrichment result."""
    enriched = {e["id"]: e for state in states(model_dir) for e in state.get("enriched", [])}
    missing = [i for i in ids if i not in enriched]
    if missing:
        sys.exit(f"{model_dir.name}: ranked findings without an enrichment result: {', '.join(missing)}.")
    keys = ("severity", "title", "summary", "justification", "enrichments", "poc_links")
    return {i: {k: enriched[i].get(k, [] if k in ("enrichments", "poc_links") else "") for k in keys} for i in ids}


def _collect(folder: Path) -> dict:
    """One report's evaluation data: rankings, pentester selections, model texts and the findings they use."""
    findings = read_findings(folder)
    models = model_dirs(folder)
    rankings = {d.name: ranking(d) for d in models}
    unknown = sorted({i for ids in rankings.values() for i in ids} - findings.keys(), key=finding_order)
    if unknown:
        sys.exit(f"{folder.name}: ranked ids that are not findings of this report: {', '.join(unknown)}.")
    texts = {d.name: _texts(d, rankings[d.name][:TEXT_TOP]) for d in models}
    selections = pentesters(folder, findings)
    used = {i for ids in rankings.values() for i in ids} | {i for s in selections.values() for ids in s for i in ids}
    # The blind pages show no severity, so the Nessus severity is left out of the data file.
    return {"report": folder.name, "rankings": rankings, "pentesters": selections, "texts": texts,
            "findings": {i: {k: v for k, v in findings[i].items() if k != "severity"}
                         for i in sorted(used, key=finding_order)}}


def _log_summary(data: dict, path: Path) -> None:
    """Print what was collected for one report."""
    print(f"  models: {', '.join(f'{m} ({len(ids)})' for m, ids in data['rankings'].items()) or 'none'}")
    print(f"  pentesters: {', '.join(f'{p} ({len(s)})' for p, s in data['pentesters'].items()) or 'none'}")
    print(f"  {len(data['findings'])} findings -> {path}")


def main() -> None:
    """Collect each given report and write its data file."""
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--report", action="append", required=True, help="a folder name under output/ (repeatable)")
    ap.add_argument("--out", type=Path, default=DATA_DIR, help=f"output folder (default: {DATA_DIR})")
    args = ap.parse_args()

    args.out.mkdir(parents=True, exist_ok=True)
    for name in args.report:
        print(f"{name}:")
        data = _collect(report_dir(name))
        path = args.out / f"{name}.json"
        path.write_text(json.dumps(data, ensure_ascii=False, indent=1) + "\n")
        _log_summary(data, path)


if __name__ == "__main__":
    main()
