"""Collect the analysis data of one or more reports into one Excel workbook, one sheet per report and one for the total.

Per report sheet:
  selected findings   every selected finding as a column; rows: each pentester's rank, Nessus' severity,
                      and each model's place in its top 10 with its severity, e.g. '1 (M)'
  per severity        how many findings each model and Nessus rated Info, Low, Medium, High and Critical
  same as Nessus      per model: how many findings it rated the same as Nessus
  Nessus Info         per model: what it rated the findings Nessus rated Info

The count tables are given for all findings and for the findings no pentester selected; for the latter, the
last two leave out the findings both Nessus and the model rated Info, so the last one counts the findings
Nessus rated Info, no pentester selected and the model rated above Info.
The "Totalt" sheet sums the count tables over the given reports.

A model's severity for a finding is its severity after enrichment, or after triage if the finding was not
enriched, or Info if the model has none. Models without a saved ranking have not finished
the report and are left out. Pentester files and their checks are described in report_data.py.

Usage:
  python evaluation/collect_analysis.py --report sectest_r1=R1 --report sectest_r2=R2 --report sectest_r3=R3

Writes evaluation/workbook/analysis.xlsx. It holds Nessus data and is not committed.
"""
import argparse
import sys
from collections import Counter
from pathlib import Path

from openpyxl import Workbook
from openpyxl.styles import Font

sys.path.insert(0, str(Path(__file__).resolve().parent))
from report_data import LEVELS, PENTESTERS, level, model_dirs, pentesters, ranking, read_findings, report_dir, states  # noqa: E402

HERE = Path(__file__).resolve().parent
OUT_FILE = HERE / "workbook" / "analysis.xlsx"
ABOVE_INFO = LEVELS[1:]
BOLD = Font(bold=True)
TITLE = Font(bold=True, size=13)
SELECTION_TITLE = ("Findings som pentestarna valt: varje pentestares plats, Nessus severity och varje modells plats "
                   "i topp 10 med severity inom parentes (1 (M) = plats 1, Medium; – = inte i topp 10)")
SCOPE_NAMES = {"alla": "alla findings", "ej valda": "findings som ingen pentestare valt"}
BOTH_INFO_NOTE = "; findings som både Nessus och modellen satte till Info är borttagna"
RAISED_TITLE = "Nessus satte Info, ingen pentestare valde, modellen satte över Info: antal per severity"
ABOVE_SUM, ALL_SUM = "Summa över Info", "Alla findings"


def _model_severities(model_dir: Path) -> dict:
    """A model's severity per finding id: after enrichment if there is one, otherwise after triage."""
    severities = {}
    for state in states(model_dir):
        severities.update({t["id"]: level(t.get("severity")) for t in state.get("triage", [])})
        severities.update({e["id"]: level(e.get("severity")) for e in state.get("enriched", [])})
    return severities


def _models(folder: Path) -> dict:
    """Every model with a saved ranking (so it finished the report), by name: its severities and its top 10."""
    models = {d.name: {"severities": _model_severities(d), "top": ranking(d)} for d in model_dirs(folder)}
    skipped = [d.name for d in sorted(folder.iterdir())
               if d.is_dir() and d.name not in models and any(d.glob("*/nessus_analysis_state.json"))]
    if skipped:
        print(f"  note: no ranking, left out: {', '.join(skipped)}")
    if not models:
        sys.exit(f"{folder.name}: no model with a ranking.")
    return models


def _string_place(place, severity: str) -> str:
    """'1 (M)' for place 1 at Medium, or '– (M)' outside the top 10."""
    return f"{place or '–'} ({severity[0]})"


def _selection_table(pentesters: dict, nessus: dict, models: dict) -> tuple:
    """The selected findings as columns (in order of first selection); rows: each pentester's rank, Nessus' severity, each model."""
    ids = list(dict.fromkeys(i for name in PENTESTERS for s in pentesters.get(name, []) for i in s))
    rank = {name: {i: n for n, s in enumerate(pentesters[name], start=1) for i in s} for name in pentesters}
    rows = [[f"{name} plats", *(rank[name].get(i, "–") for i in ids)] for name in PENTESTERS if name in pentesters]
    rows.append(["Nessus severity", *(nessus[i]["severity"][0] for i in ids)])
    for m, d in models.items():
        rows.append([m, *(_string_place(d["top"].index(i) + 1 if i in d["top"] else None,
                                        d["severities"].get(i, "Info")) for i in ids)])
    return ["Finding-id", *ids], rows


def _counts(report: dict) -> dict:
    """The report's count tables for all findings and for the unselected ones: {scope: {source: Counter}, ...}."""
    selected = {i for s in report["pentesters"].values() for ids in s for i in ids}
    scopes = {"alla": list(report["nessus"]), "ej valda": [i for i in report["nessus"] if i not in selected]}
    counts = {}
    for scope, ids in scopes.items():
        nessus = {i: report["nessus"][i]["severity"] for i in ids}
        counts[scope] = {
            "levels": {"Nessus": Counter(nessus.values()),
                       **{m: Counter(d["severities"].get(i, "Info") for i in ids) for m, d in report["models"].items()}},
            "pairs": {m: Counter((d["severities"].get(i, "Info"), nessus[i]) for i in ids)
                      for m, d in report["models"].items()},
        }
    return counts


def _add_counts(total: dict, counts: dict) -> None:
    """Add one report's count tables to the running total."""
    for scope, tables in counts.items():
        for kind, by_source in tables.items():
            for source, counter in by_source.items():
                total.setdefault(scope, {}).setdefault(kind, {}).setdefault(source, Counter()).update(counter)


def _write_table(ws, row: int, title: str, header: list, rows: list) -> int:
    """Write a titled table from `row` down; return the first free row after a blank line."""
    ws.cell(row, 1, title).font = TITLE
    for c, value in enumerate(header, start=1):
        ws.cell(row + 1, c, value).font = BOLD
    for r, values in enumerate(rows, start=row + 2):
        for c, value in enumerate(values, start=1):
            ws.cell(r, c, value)
    return row + len(rows) + 3


def _write_counts(ws, row: int, counts: dict) -> int:
    """Write the per-severity, same-as-Nessus and Nessus-Info tables for both scopes; return the first free row.

    For the unselected findings, those both Nessus and the model rated Info are left out of the last two tables."""
    for scope, tables in counts.items():
        skip_info = scope == "ej valda"
        levels, shown_scope = tables["levels"], SCOPE_NAMES[scope]
        row = _write_table(ws, row, f"Antal findings per severity ({shown_scope})",
                           ["Källa", *ABOVE_INFO, ABOVE_SUM, "Info", ALL_SUM],
                           [[s, *(c[l] for l in ABOVE_INFO), sum(c[l] for l in ABOVE_INFO), c["Info"], sum(c.values())]
                            for s, c in levels.items()])
        note = BOTH_INFO_NOTE if skip_info else ""
        same = []
        for m, p in tables["pairs"].items():
            both_info = p[("Info", "Info")] if skip_info else 0
            agree, total = sum(p[(l, l)] for l in LEVELS) - both_info, sum(p.values()) - both_info
            same.append([m, agree, total, round(100 * agree / max(total, 1), 1)])
        row = _write_table(ws, row, f"Modellen gav samma severity som Nessus ({shown_scope}{note})",
                           ["Modell", "Samma severity", "Jämförda findings", "Andel samma %"], same)
        if skip_info:
            title, shown, last = RAISED_TITLE, ABOVE_INFO, ABOVE_SUM
        else:
            title, shown, last = f"Findings som Nessus satte till Info: severity som modellen gav dem ({shown_scope})", LEVELS, ALL_SUM
        row = _write_table(ws, row, title, ["Modell", *shown, last],
                           [[m, *(p[(l, "Info")] for l in shown), sum(p[(l, "Info")] for l in shown)]
                            for m, p in tables["pairs"].items()])
    return row


def _write_report_sheet(wb, name: str, report: dict, counts: dict) -> None:
    """One report's sheet: the pentesters' selections, then the count tables."""
    ws = wb.create_sheet(name)
    header, rows = _selection_table(report["pentesters"], report["nessus"], report["models"])
    row = _write_table(ws, 1, SELECTION_TITLE, header, rows if len(header) > 1 else [["Ingen pentestare har valt någon finding"]])
    _write_counts(ws, row, counts)
    ws.column_dimensions["A"].width = 24


def _read_report(folder: str) -> dict:
    """One report's Nessus findings, model results and checked pentester selections."""
    path = report_dir(folder)
    nessus = read_findings(path)
    return {"nessus": nessus, "models": _models(path), "pentesters": pentesters(path, nessus)}


def main() -> None:
    """Write the workbook: one sheet per given report and a total sheet."""
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--report", action="append", required=True, metavar="FOLDER[=NAME]",
                    help="a folder name under output/, optionally with a sheet name, e.g. sectest_r1=R1 (repeatable)")
    ap.add_argument("--out", type=Path, default=OUT_FILE, help=f"the workbook to write (default: {OUT_FILE})")
    args = ap.parse_args()

    wb, total = Workbook(), {}
    wb.remove(wb.active)
    for spec in args.report:
        folder, _, name = spec.partition("=")
        print(f"{folder}:")
        report = _read_report(folder)
        counts = _counts(report)
        _write_report_sheet(wb, name or folder, report, counts)
        _add_counts(total, counts)
        print(f"  {len(report['nessus'])} findings, models: {', '.join(report['models'])}")
    ws = wb.create_sheet("Totalt")
    names = ", ".join(s.partition("=")[2] or s for s in args.report)
    ws.cell(1, 1, f"Summa av räknetabellerna för {names} (pentestarnas val visas bara per rapport)").font = TITLE
    _write_counts(ws, 3, total)
    ws.column_dimensions["A"].width = 24

    args.out.parent.mkdir(parents=True, exist_ok=True)
    wb.save(args.out)
    print(f"Wrote {args.out}")


if __name__ == "__main__":
    main()
