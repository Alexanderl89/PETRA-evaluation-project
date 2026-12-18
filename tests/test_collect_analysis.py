"""Tests for evaluation/collect_analysis.py: the analysis workbook, built from a fake output folder."""
import importlib.util
import json
import sys
from pathlib import Path

import pytest
from openpyxl import load_workbook

SCRIPT = Path(__file__).resolve().parent.parent / "evaluation" / "collect_analysis.py"
spec = importlib.util.spec_from_file_location("collect_analysis", SCRIPT)
analysis = importlib.util.module_from_spec(spec)
spec.loader.exec_module(analysis)
report_data = sys.modules["report_data"]

NESSUS = [0, 0, 0, 1, 2, 3, 4, 0]  # Nessus severity of T0.V0 … T0.V7
TRIAGE = ["info", "low", "medium", "low", "medium", "high", "critical", "info"]
ENRICHED = {5: "medium", 6: "critical"}  # enrichment overrides triage for these


def vuln(n: int) -> dict:
    """One finding as metadata stores it."""
    return {"id": f"T0.V{n}", "host": "10.0.0.1", "hostname": "", "os": "", "description": "d",
            "plugin_id": str(1000 + n), "plugin_name": f"plugin {n}", "severity": NESSUS[n],
            "instances": [{"port": 443, "protocol": "tcp", "service": "www", "output": ""}], "plugin_outputs": {}}


def make_report(output: Path, name: str) -> None:
    """A report with 8 findings, one ranked model, and P1/P3 selections (T0.V7 has no model severity)."""
    root = output / name
    (root / "metadata").mkdir(parents=True)
    (root / "metadata" / "h.json").write_text(json.dumps({"targetVulns": [vuln(n) for n in range(8)]}))
    (root / "M" / "h").mkdir(parents=True)
    (root / "M" / "priority_list_state.json").write_text(json.dumps({"items": [{"id": f"T0.V{n}"} for n in (6, 5, 2)]}))
    (root / "M" / "h" / "nessus_analysis_state.json").write_text(json.dumps({
        "triage": [{"id": f"T0.V{n}", "severity": TRIAGE[n]} for n in range(7)],
        "enriched": [{"id": f"T0.V{n}", "severity": s} for n, s in ENRICHED.items()]}))
    (root / "p1_x.json").write_text(json.dumps({"ids": ["T0.V5", "T0.V1"]}))
    (root / "p3_x.json").write_text(json.dumps({"ids": [["T0.V6"]]}))


@pytest.fixture
def workbook(tmp_path, monkeypatch):
    """The workbook for two copies of the report, as R1 and R2."""
    output = tmp_path / "output"
    make_report(output, "rep_a")
    make_report(output, "rep_b")
    monkeypatch.setattr(report_data, "OUTPUT", output)
    out = tmp_path / "a.xlsx"
    monkeypatch.setattr(sys, "argv", ["x", "--report", "rep_a=R1", "--report", "rep_b=R2", "--out", str(out)])
    analysis.main()
    return load_workbook(out)


def table(ws, title: str) -> list:
    """The rows under a table title, header first, up to the blank line."""
    rows = [list(r) for r in ws.iter_rows(values_only=True)]
    start = next(i for i, r in enumerate(rows) if r[0] == title) + 1
    end = next((i for i in range(start, len(rows)) if rows[i][0] is None), len(rows))
    return [[v for v in r if v is not None] for r in rows[start:end]]


def test_one_sheet_per_report_and_a_total(workbook):
    assert workbook.sheetnames == ["R1", "R2", "Totalt"]


def test_selected_findings_are_columns_with_ranks_places_and_severities(workbook):
    rows = table(workbook["R1"], analysis.SELECTION_TITLE)
    assert rows == [["Finding-id", "T0.V5", "T0.V1", "T0.V6"],
                    ["P1 plats", 1, 2, "–"],
                    ["P3 plats", "–", "–", 1],
                    ["Nessus severity", "H", "I", "C"],
                    ["M", "2 (M)", "– (L)", "1 (C)"]]


def test_findings_selected_together_share_the_rank(tmp_path, monkeypatch):
    output = tmp_path / "output"
    make_report(output, "rep_a")
    (output / "rep_a" / "p3_x.json").write_text(json.dumps({"ids": [["T0.V6", "T0.V3"], "T0.V2"]}))
    monkeypatch.setattr(report_data, "OUTPUT", output)
    monkeypatch.setattr(sys, "argv", ["x", "--report", "rep_a", "--out", str(tmp_path / "a.xlsx")])
    analysis.main()
    rows = table(load_workbook(tmp_path / "a.xlsx")["rep_a"], analysis.SELECTION_TITLE)
    assert rows[0][1:] == ["T0.V5", "T0.V1", "T0.V6", "T0.V3", "T0.V2"]
    assert rows[2] == ["P3 plats", "–", "–", 1, 1, 2]


def test_above_info_counts_for_all_and_for_unselected_findings(workbook):
    alla = table(workbook["R1"], "Antal findings per severity (alla findings)")
    assert alla[1] == ["Nessus", 1, 1, 1, 1, 4, 4, 8]
    assert alla[2] == ["M", 2, 3, 0, 1, 6, 2, 8]   # T0.V7 has no model severity: Info
    unselected = table(workbook["R1"], "Antal findings per severity (findings som ingen pentestare valt)")
    assert unselected[2] == ["M", 1, 2, 0, 0, 3, 2, 5]


def test_model_against_nessus(workbook):
    same = table(workbook["R1"], "Modellen gav samma severity som Nessus (alla findings)")
    assert same[1] == ["M", 5, 8, 62.5]  # T0.V0, V3, V4, V6 and V7
    info = table(workbook["R1"], "Findings som Nessus satte till Info: severity som modellen gav dem (alla findings)")
    assert info[1] == ["M", 2, 1, 1, 0, 0, 4]


def test_the_total_sums_the_reports(workbook):
    assert table(workbook["Totalt"], "Antal findings per severity (alla findings)")[2] == ["M", 4, 6, 0, 2, 12, 4, 16]


def test_an_unknown_selection_stops(tmp_path, monkeypatch):
    output = tmp_path / "output"
    make_report(output, "rep_a")
    (output / "rep_a" / "p2_x.json").write_text(json.dumps({"ids": ["T0.V99"]}))
    monkeypatch.setattr(report_data, "OUTPUT", output)
    monkeypatch.setattr(sys, "argv", ["x", "--report", "rep_a", "--out", str(tmp_path / "a.xlsx")])
    with pytest.raises(SystemExit):
        analysis.main()


def test_a_model_without_a_ranking_is_left_out(tmp_path, monkeypatch):
    output = tmp_path / "output"
    make_report(output, "rep_a")
    (output / "rep_a" / "Unfinished" / "h").mkdir(parents=True)
    (output / "rep_a" / "Unfinished" / "h" / "nessus_analysis_state.json").write_text(json.dumps({"triage": []}))
    monkeypatch.setattr(report_data, "OUTPUT", output)
    monkeypatch.setattr(sys, "argv", ["x", "--report", "rep_a", "--out", str(tmp_path / "a.xlsx")])
    analysis.main()
    ws = load_workbook(tmp_path / "a.xlsx")["rep_a"]
    assert [r[0] for r in table(ws, "Antal findings per severity (alla findings)")] == ["Källa", "Nessus", "M"]


def test_unselected_tables_leave_out_findings_both_rated_info(workbook):
    title = f"Modellen gav samma severity som Nessus ({analysis.SCOPE_NAMES['ej valda']}{analysis.BOTH_INFO_NOTE})"
    assert table(workbook["R1"], title)[1] == ["M", 2, 3, 66.7]
    info = table(workbook["R1"], analysis.RAISED_TITLE)
    assert info == [["Modell", "Low", "Medium", "High", "Critical", "Summa över Info"], ["M", 0, 1, 0, 0, 1]]
    assert not any(r[0] and str(r[0]).startswith("Mot Nessus") for r in workbook["R1"].iter_rows(values_only=True))
