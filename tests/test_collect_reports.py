"""Tests for evaluation/collect_reports.py: one data file per report, built from a fake output folder."""
import importlib.util
import json
import sys
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parent.parent / "evaluation" / "collect_reports.py"
spec = importlib.util.spec_from_file_location("collect_reports", SCRIPT)
collect = importlib.util.module_from_spec(spec)
spec.loader.exec_module(collect)

MODELS = ["Alpha-Model-7B", "Beta-Model-9B"]


def vuln(n: int, host: str = "10.0.0.1") -> dict:
    """One finding as metadata stores it; findings 12 and up repeat the plugins of 0 and up on another host."""
    return {"id": f"T0.V{n}", "host": host, "hostname": "web", "os": "", "description": f"desc {n}",
            "plugin_id": str(1000 + n % 12), "plugin_name": f"plugin {n % 12}", "severity": 2,
            "instances": [{"port": 443, "protocol": "tcp", "service": "www", "output": ""}] * 2, "plugin_outputs": {}}


def enriched(n: int) -> dict:
    """What a model wrote about finding n in enrichment."""
    return {"id": f"T0.V{n}", "title": f"title {n}", "summary": "s", "severity": "high", "justification": f"why {n}",
            "enrichments": [{"title": "NVD", "ids": ["CVE-1"], "summary": "x", "references": ["https://e.x"]}],
            "poc_links": [], "other": "not collected"}


def make_report(output: Path, name: str = "sectest_r9") -> Path:
    """A report folder with 24 findings, two ranked models, an unranked one, and the pentester files."""
    root = output / name
    (root / "metadata").mkdir(parents=True)
    (root / "metadata" / "10_0_0_1.json").write_text(
        json.dumps({"targetVulns": [vuln(n) for n in range(12)] + [vuln(n, "10.0.0.2") for n in range(12, 24)]}))
    for offset, model in enumerate(MODELS):
        order = [(n + offset) % 24 for n in range(24)]
        (root / model / "10_0_0_1").mkdir(parents=True)
        (root / model / "priority_list_state.json").write_text(json.dumps({"items": [{"id": f"T0.V{n}"} for n in order]}))
        (root / model / "10_0_0_1" / "nessus_analysis_state.json").write_text(
            json.dumps({"enriched": [enriched(n) for n in range(24)]}))
    (root / "unranked-model").mkdir()
    (root / "p1_r9.json").write_text(json.dumps({"ids": ["T0.V20", ["T0.V3", "T0.V15"]]}))
    (root / "p2_r9.json").write_text(json.dumps({"ids": []}))
    return root


@pytest.fixture
def output(tmp_path, monkeypatch):
    """A fake output/ folder with one report, used by the script."""
    out = tmp_path / "output"
    make_report(out)
    monkeypatch.setattr(sys.modules["report_data"], "OUTPUT", out)
    return out


def run(monkeypatch, tmp_path, *reports) -> dict:
    """Run the script's main for the reports and return each written data file by report."""
    args = [a for r in reports for a in ("--report", r)]
    monkeypatch.setattr(sys, "argv", ["collect", *args, "--out", str(tmp_path / "data")])
    collect.main()
    return {r: json.loads((tmp_path / "data" / f"{r}.json").read_text()) for r in reports}


def test_rankings_are_each_models_top_10_in_order(output, tmp_path, monkeypatch):
    data = run(monkeypatch, tmp_path, "sectest_r9")["sectest_r9"]
    assert data["rankings"] == {"Alpha-Model-7B": [f"T0.V{n}" for n in range(10)],
                                "Beta-Model-9B": [f"T0.V{n}" for n in range(1, 11)]}


def test_texts_are_kept_for_the_top_5_only_and_only_the_needed_fields(output, tmp_path, monkeypatch):
    texts = run(monkeypatch, tmp_path, "sectest_r9")["sectest_r9"]["texts"]
    assert list(texts["Alpha-Model-7B"]) == [f"T0.V{n}" for n in range(5)]
    assert texts["Alpha-Model-7B"]["T0.V0"] == {k: v for k, v in enriched(0).items() if k not in ("id", "other")}


def test_pentester_selections_become_lists_of_ids_and_missing_files_are_left_out(output, tmp_path, monkeypatch):
    data = run(monkeypatch, tmp_path, "sectest_r9")["sectest_r9"]
    assert data["pentesters"] == {"P1": [["T0.V20"], ["T0.V3", "T0.V15"]], "P2": []}


def test_only_findings_in_a_list_are_kept_in_id_order(output, tmp_path, monkeypatch):
    findings = run(monkeypatch, tmp_path, "sectest_r9")["sectest_r9"]["findings"]
    assert list(findings) == [f"T0.V{n}" for n in range(11)] + ["T0.V15", "T0.V20"]
    assert findings["T0.V0"] == {"id": "T0.V0", "plugin_id": "1000", "name": "plugin 0", "description": "desc 0",
                                 "host": "10.0.0.1", "hostname": "web", "ports": ["443/tcp (www)"]}


def test_several_reports_are_collected_by_folder_name(output, tmp_path, monkeypatch):
    make_report(output, "sectest_r8")
    assert sorted(run(monkeypatch, tmp_path, "sectest_r9", "sectest_r8")) == ["sectest_r8", "sectest_r9"]


@pytest.mark.parametrize("name", ["nope", "..", "sectest_r9/metadata"])
def test_a_name_that_is_not_a_report_folder_stops(output, tmp_path, monkeypatch, name):
    with pytest.raises(SystemExit):
        run(monkeypatch, tmp_path, name)


@pytest.mark.parametrize("ids", [
    ["T0.V99"],                          # unknown
    [f"T0.V{n}" for n in range(6)],      # more than five selections
    ["T0.V1", ["T0.V2", "T0.V1"]],       # repeated
    [[]],                                # empty selection
])
def test_a_bad_pentester_file_stops(output, tmp_path, monkeypatch, ids):
    (output / "sectest_r9" / "p3_r9.json").write_text(json.dumps({"ids": ids}))
    with pytest.raises(SystemExit):
        run(monkeypatch, tmp_path, "sectest_r9")
    assert not (tmp_path / "data" / "sectest_r9.json").exists()


def test_a_ranked_finding_without_enrichment_stops(output, tmp_path, monkeypatch):
    state = output / "sectest_r9" / "Alpha-Model-7B" / "10_0_0_1" / "nessus_analysis_state.json"
    state.write_text(json.dumps({"enriched": [enriched(n) for n in range(1, 24)]}))
    with pytest.raises(SystemExit):
        run(monkeypatch, tmp_path, "sectest_r9")


def test_a_selection_may_hold_ids_of_different_plugins(output, tmp_path, monkeypatch):
    (output / "sectest_r9" / "p3_r9.json").write_text(json.dumps({"ids": [["T0.V1", "T0.V2"]]}))
    assert run(monkeypatch, tmp_path, "sectest_r9")["sectest_r9"]["pentesters"]["P3"] == [["T0.V1", "T0.V2"]]
