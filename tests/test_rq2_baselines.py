"""Tests for evaluation/rq2_baselines.py: expected values over ties, the checks, and one per plugin."""
import gzip
import hashlib
import importlib.util
import itertools
import json
import math
import sys
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parent.parent / "evaluation" / "rq2_baselines.py"
spec = importlib.util.spec_from_file_location("rq2_baselines", SCRIPT)
rb = importlib.util.module_from_spec(spec)
spec.loader.exec_module(rb)
report_data = sys.modules["report_data"]
rq2 = sys.modules["rq2_recall_ndcg"]

# (plugin, severity, description, cvss3, cvss2, cves) per report item, per host
HOSTS = {
    "h0": [("100", 4, "a", "9.0", None, ["CVE-2000-0001"]),
           ("100", 4, "a", "9.8", None, ["CVE-2000-0002"]),   # the same finding as item 0: T0.V0
           ("200", 4, "b", "9.5", None, []),
           ("300", 2, "c", "5.0", None, ["CVE-2000-0003"]),
           ("400", 0, "d", None, None, []),
           ("500", 3, "e", None, "7.5", ["CVE-2000-0004"])],
    "h1": [("300", 2, "c", "5.0", None, ["CVE-2000-0003"]),   # plugin 300 on another host: T1.V0
           ("600", 1, "f", None, None, [])],
}
CVSS4 = {("h1", 0): "6.0"}  # a CVSS v4 score for T1.V0 only
IDS = {"T0.V0": "100", "T0.V2": "200", "T0.V3": "300", "T0.V4": "400", "T0.V5": "500", "T1.V0": "300", "T1.V1": "600"}
EPSS = {"CVE-2000-0001": 0.1, "CVE-2000-0002": 0.9, "CVE-2000-0003": 0.5, "CVE-2000-0004": 0.05}


def string_item(plugin, severity, description, cvss3, cvss2, cves, cvss4=None) -> str:
    """One fake ReportItem."""
    extra = "".join([f"<cvss3_base_score>{cvss3}</cvss3_base_score>" if cvss3 else "",
                     f"<cvss4_base_score>{cvss4}</cvss4_base_score>" if cvss4 else "",
                     f"<cvss_base_score>{cvss2}</cvss_base_score>" if cvss2 else "",
                     *(f"<cve>{c}</cve>" for c in cves)])
    return (f'<ReportItem port="443" svc_name="https" protocol="tcp" severity="{severity}" pluginID="{plugin}" '
            f'pluginName="p{plugin}"><description>{description}</description>{extra}</ReportItem>')


def make_report(tmp_path: Path, metadata_ids: dict = IDS) -> list:
    """Write a fake .nessus file, output folder, and EPSS snapshot; return the script's arguments."""
    hosts = "".join(f'<ReportHost name="{h}"><HostProperties/>'
                    + "".join(string_item(*item, cvss4=CVSS4.get((h, n))) for n, item in enumerate(items))
                    + "</ReportHost>" for h, items in HOSTS.items())
    nessus = tmp_path / "fake.nessus"
    nessus.write_text(f'<NessusClientData_v2><Report name="r">{hosts}</Report></NessusClientData_v2>')
    report = tmp_path / "output" / "rep"
    (report / "metadata").mkdir(parents=True)
    (report / "report.json").write_text(json.dumps({"file": "fake.nessus",
                                                    "sha256": hashlib.sha256(nessus.read_bytes()).hexdigest()}))
    (report / "metadata" / "all.json").write_text(json.dumps(
        {"targetVulns": [{"id": i, "plugin_id": p} for i, p in metadata_ids.items()]}))
    epss = tmp_path / "epss.csv.gz"
    with gzip.open(epss, "wt") as f:
        f.write("#model_version:v1,score_date:2026-11-24T00:00:00Z\ncve,epss,percentile\n")
        f.writelines(f"{c},{s},0.5\n" for c, s in EPSS.items())
    return ["x", "--report", "rep", "--nessus", str(nessus), "--epss", str(epss), "--rq2", str(tmp_path / "rq2.json"),
            "--out", str(tmp_path / "out.json"), "--details", str(tmp_path / "details.json")]


# T0.V3 and T1.V0 are plugin 300 on two hosts.
RQ2 = {"report": "R9", "reference": "P1",
       "vulnerabilities": {"1": ["T0.V3"]},
       "pentesters": {"P1": {"T0.V3": 1, "T0.V5": 2},
                      "P2": {"T0.V3": 1, "T1.V0": 2},          # repeats plugin 300 at place 2
                      "P3": {"T0.V5": 1}},
       "models": {"M": {"T0.V3": 1, "T1.V0": 2, "T0.V5": 3}}}  # T1.V0 repeats plugin 300


def _run(tmp_path, monkeypatch, rq2_data=RQ2):
    """Run the script on the fake report with the given RQ2 input; return the saved results."""
    monkeypatch.setattr(report_data, "OUTPUT", tmp_path / "output")
    args = make_report(tmp_path)
    (tmp_path / "rq2.json").write_text(json.dumps(rq2_data))
    monkeypatch.setattr(sys, "argv", args)
    rb.main()
    return json.loads((tmp_path / "details.json").read_text())


def test_first_place_probabilities_match_all_orderings():
    for n, m in [(5, 2), (6, 3), (4, 1), (3, 3)]:
        counts = [0] * n
        orders = list(itertools.permutations([1] * m + [0] * (n - m)))
        for order in orders:
            counts[order.index(1)] += 1
        assert rb._first_place_probs(n, m) == pytest.approx([c / len(orders) for c in counts[:n - m + 1]])


def test_a_tied_selection_gets_its_expected_place():
    # one unit at place 1, then five tied units of which "c" is P1's first selection: places 2..6 equally likely
    groups = [(1, (9,), ["x"]), (2, (5,), ["b", "c", "d", "e", "f"])]
    res = rb._expected_metrics(groups, {"c": 1}, {"c": 1})
    assert res["Recall@5"] == pytest.approx((0.8, 1))
    assert res["Recall@10"] == pytest.approx((1.0, 1))
    assert res["nDCG@5"] == pytest.approx(0.2 * sum(1 / math.log2(p + 1) for p in range(2, 6)))


def test_the_whole_tie_group_counts_also_past_place_10():
    # four tied units at places 9..12: the selection is in the top 10 with probability 1/2, not 1
    groups = [(i, (20 - i,), [f"u{i}"]) for i in range(1, 9)] + [(9, (0,), ["a", "b", "c", "s"])]
    assert rb._expected_metrics(groups, {"s": 1}, {"s": 1})["Recall@10"] == pytest.approx((0.5, 1))


def test_without_ties_the_metrics_equal_rq2():
    order = ["x", "b", "a", "y", "c", "z"]
    groups = [(i, (10 - i,), [u]) for i, u in enumerate(order, start=1)]
    ref = {"a": 1, "b": 2, "c": 3}
    mine = rb._expected_metrics(groups, ref, ref)
    lists = {"P1": (ref, False), "M": ({u: i for i, u in enumerate(order, start=1)}, True)}
    theirs = rq2.evaluate("P1", {u: u for u in order}, lists)[2]["M"][0]
    for c in rb.COLS:
        assert mine[c] == pytest.approx(theirs[c])


def test_baselines_models_and_pentesters_on_a_fake_report(tmp_path, monkeypatch, capsys):
    saved = _run(tmp_path, monkeypatch)
    m = saved["metrics"]
    # Nessus: T0.V5 (S2) at 3, plugin 300 (S1) tied at 4-5 with both its findings
    assert m["Nessus"]["nDCG@5"] == round((4 / 2 + 5 / math.log2(5)) / (5 + 4 / math.log2(3)), 2)
    assert m["Nessus"]["Recall@5"] == 2
    # EPSS ranks by EPSS only: T0.V2 (Critical, no CVE) ties with T0.V4 and T1.V1 at the bottom
    assert saved["baselines"]["EPSS"][-1] == {"places": "5–7", "size": 3, "score": {"epss": None},
                                              "units": ["T0.V2", "T0.V4", "T1.V1"], "selections": {}}
    # the model's repeat of plugin 300 is removed, so T0.V5 moves up from 3 to 2
    assert m["M"]["nDCG@5"] == round((5 + 4 / 2) / (5 + 4 / math.log2(3)), 2)
    assert m["M (one per plugin)"]["nDCG@5"] == 1.0
    assert saved["pentester_plugin_repeats"] == {"P2": [[2, "300"]], "P3": []}
    assert saved["epss"]["score_date"] == "2026-11-24T00:00:00Z"
    assert saved["epss"]["model_version"] == "v1"
    out = capsys.readouterr().out
    assert "2.00/2" in out and "P3: no plugin repeats" in out


def test_vulnerabilities_outside_p1_stop(tmp_path, monkeypatch):
    bad = {**RQ2, "vulnerabilities": {"1": ["T0.V3", "T1.V0"]}}
    with pytest.raises(SystemExit, match="disagree"):
        _run(tmp_path, monkeypatch, bad)


def test_a_plugin_in_two_selections_stops(tmp_path, monkeypatch):
    bad = {**RQ2, "pentesters": {**RQ2["pentesters"], "P1": {"T0.V3": 1, "T1.V0": 2}}}
    with pytest.raises(SystemExit, match="more than one of P1's selections"):
        _run(tmp_path, monkeypatch, bad)


def test_a_model_place_with_two_plugins_stops(tmp_path, monkeypatch):
    bad = {**RQ2, "models": {"M": {"T0.V0": 1, "T0.V2": 1}}}
    with pytest.raises(SystemExit, match="more than one plugin"):
        _run(tmp_path, monkeypatch, bad)


def test_paper_format_is_whole_when_exact():
    assert rb.string_paper((2.0, 5)) == "2"
    assert rb.string_paper((1.8333, 5)) == "1.83"
    assert rb.string_value((1.8333, 5)) == "1.83/5"


def test_the_published_file_has_no_ids_plugins_or_scores(tmp_path, monkeypatch):
    details = _run(tmp_path, monkeypatch)
    published = json.loads((tmp_path / "out.json").read_text())
    assert published["metrics"] == details["metrics"]
    assert published["pentester_plugin_repeats"] == {"P2": [2], "P3": []}
    assert published["baselines"]["EPSS"][-1] == {"places": "5–7", "size": 3, "selections": {}}
    assert "file" not in published["epss"]
    text = json.dumps(published)
    assert "T0." not in text and "T1." not in text and '"300"' not in text


def test_a_different_nessus_file_stops(tmp_path, monkeypatch):
    monkeypatch.setattr(report_data, "OUTPUT", tmp_path / "output")
    args = make_report(tmp_path)
    (tmp_path / "rq2.json").write_text(json.dumps(RQ2))
    (tmp_path / "fake.nessus").write_text("<NessusClientData_v2/>")
    monkeypatch.setattr(sys, "argv", args)
    with pytest.raises(SystemExit, match="sha256"):
        rb.main()


def test_ids_that_differ_from_the_metadata_stop(tmp_path, monkeypatch):
    monkeypatch.setattr(report_data, "OUTPUT", tmp_path / "output")
    args = make_report(tmp_path, {**IDS, "T0.V1": "100"})
    (tmp_path / "rq2.json").write_text(json.dumps(RQ2))
    monkeypatch.setattr(sys, "argv", args)
    with pytest.raises(SystemExit, match="differ from the saved metadata"):
        rb.main()
