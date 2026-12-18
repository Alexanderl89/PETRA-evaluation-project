"""Tests for evaluation/build_blind_pages.py: one blind page per report, built from collected data."""
import importlib.util
import json
import re
import sys
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parent.parent / "evaluation" / "build_blind_pages.py"
spec = importlib.util.spec_from_file_location("build_blind_pages", SCRIPT)
blind = importlib.util.module_from_spec(spec)
spec.loader.exec_module(blind)

MODELS = ["Alpha-Model-7B", "Beta-Model-9B"]


def finding(n: int) -> dict:
    """One finding as the collected data stores it."""
    return {"id": f"T0.V{n}", "plugin_id": str(1000 + n), "name": f"plugin {n}", "description": f"desc {n}",
            "host": "10.0.0.1", "hostname": "web", "ports": ["443/tcp (www)"]}


def text(n: int) -> dict:
    """What a model wrote about finding n."""
    return {"severity": "high", "title": f"title {n}", "summary": "s", "justification": f"why {n}",
            "enrichments": [], "poc_links": []}


@pytest.fixture
def data_dir(tmp_path):
    """A data folder with one collected report: two models, P1 (the evaluator), P2 with a multi-host pick, empty P3."""
    rankings = {m: [f"T0.V{(n + k) % 12}" for n in range(10)] for k, m in enumerate(MODELS)}
    data = {"report": "sectest_r9", "rankings": rankings,
            "pentesters": {"P1": [["T0.V7"]], "P2": [["T0.V11"], ["T0.V3", "T0.V9"]], "P3": []},
            "texts": {m: {i: text(int(i.split("V")[1])) for i in ids[:5]} for m, ids in rankings.items()},
            "findings": {f"T0.V{n}": finding(n) for n in range(12)}}
    d = tmp_path / "data"
    d.mkdir()
    (d / "sectest_r9.json").write_text(json.dumps(data))
    return d


def build(monkeypatch, data_dir, out, *extra) -> tuple[str, dict]:
    """Run the script's main and return (the page, the key)."""
    monkeypatch.setattr(sys, "argv", ["build", "--report", "sectest_r9", "--name", "R9",
                                      "--data", str(data_dir), "--out", str(out), *extra])
    blind.main()
    return (out / "R9.html").read_text(), json.loads((out / "key_R9.json").read_text())


def page_data(page: str) -> dict:
    """The data built into a page."""
    return json.loads(re.search(r'<script id="eval-data" type="application/json">(.*?)</script>', page, re.S).group(1))


def test_the_page_has_the_models_and_p2_under_letters_only(data_dir, tmp_path, monkeypatch):
    page, key = build(monkeypatch, data_dir, tmp_path / "out")
    assert sorted(key["labels"].values()) == sorted(MODELS + ["P2"])  # P1 is the evaluator, P3 is empty
    assert sorted(key["labels"]) == ["A", "B", "C"]
    assert not any(source in page for source in MODELS + ["P1", "P2", "P3", "sectest_r9"])


def test_model_rows_carry_their_text_and_a_pentester_selection_is_shown_by_its_first_finding(data_dir, tmp_path, monkeypatch):
    page, key = build(monkeypatch, data_dir, tmp_path / "out")
    lists = {key["labels"][l["label"]]: l["rows"] for l in page_data(page)["lists"]}
    assert lists["Alpha-Model-7B"][0] == {"rank": 1, "finding": "T0.V0", **text(0)}
    assert len(lists["Alpha-Model-7B"]) == 5
    assert lists["P2"] == [{"rank": 1, "finding": "T0.V11"}, {"rank": 2, "finding": "T0.V3"}]


def test_only_listed_findings_are_in_the_page(data_dir, tmp_path, monkeypatch):
    page, _ = build(monkeypatch, data_dir, tmp_path / "out")
    assert [f["id"] for f in page_data(page)["findings"]] == [f"T0.V{n}" for n in (0, 1, 2, 3, 4, 5, 11)]


def test_the_same_seed_gives_the_same_letters(data_dir, tmp_path, monkeypatch):
    _, first = build(monkeypatch, data_dir, tmp_path / "a")
    _, again = build(monkeypatch, data_dir, tmp_path / "b")
    assert first["labels"] == again["labels"]


def test_html_in_the_data_cannot_close_the_script_block(data_dir, tmp_path, monkeypatch):
    path = data_dir / "sectest_r9.json"
    data = json.loads(path.read_text())
    data["findings"]["T0.V0"]["description"] = "</script><script>alert(1)</script>"
    path.write_text(json.dumps(data))
    page, _ = build(monkeypatch, data_dir, tmp_path / "out")
    assert "alert(1)</script>" not in page
    assert page_data(page)["findings"][0]["description"] == "</script><script>alert(1)</script>"


def test_a_report_that_is_not_collected_stops(tmp_path, monkeypatch):
    with pytest.raises(SystemExit):
        build(monkeypatch, tmp_path, tmp_path / "out")
