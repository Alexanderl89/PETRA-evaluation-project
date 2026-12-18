"""RQ2 baselines: the Nessus and EPSS baselines of the paper, with expected values over tied scores.

Nessus  severity, then the highest CVSS v3.1 base score, then CVSS v2; a missing CVSS score is lowest within
        its severity
EPSS    the highest EPSS score of the finding's CVEs (the local snapshot the models used); a finding without
        a CVE or without an EPSS score for its CVEs is lowest

Nothing else breaks ties. Findings with the same scores form a tie group, and every metric is the expected
value over all orderings of each tie group (McSherry & Najork 2008), so recall can be fractional. It is
computed exactly: a selection counts at its first finding, which lies in the earliest tie group holding
one of its findings; with n findings in that group (all of them, also past place 10), m of them from the
selection and the group starting at place a, the first one is at place a+j-1 with probability
C(n-j, m-1) / C(n, m).

Each baseline is also given with only the first finding of each plugin ID ("one per plugin"): the plugin
is the unit, scored by its best finding. The models get the same variant: later findings whose plugin an
earlier place had are removed without refilling, so the list gets shorter.

P1's vulnerabilities are widened to every finding with the same plugin ID, for every list alike. The
script stops if the RQ2 file's vulnerabilities and P1's positions disagree, if a plugin belongs to more
than one of P1's selections, or if a place in a model's list holds more than one plugin. It reports
whether P2's or P3's lists repeat a plugin from an earlier position.

The findings and their ids are read from the report's .nessus file with PETRA's grouping, and checked
against the report's saved metadata, so the ids are the ones the models ranked. The .nessus file is
found by its name in output/<folder>/report.json and checked by its sha256.

Usage:
  python evaluation/rq2_baselines.py --report sectest_r3

Writes two files. --out (published) holds the metrics and, per baseline, the places and sizes of the tie
groups in the top 10 and how many of P1's selections each holds. --details (client data, not published)
also holds the ids, plugin IDs and scores. Recall is printed both as "1.43/5" and as in the paper: a whole
number when exact, two decimals when expected.
"""
import argparse
import gzip
import hashlib
import json
import sys
from math import comb, log2
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(ROOT))
import rq2_recall_ndcg as rq2  # noqa: E402
from report_data import LEVELS, read_findings, read_nessus, report_dir  # noqa: E402
from src.tools.epss import _load_scores  # noqa: E402

TOP = 10
CUTOFFS = (5, 10)
COLS = ["nDCG@5", "nDCG@10", "Recall@5", "Recall@10"]
EPSS_FILE = ROOT / "resources" / "epss" / "epss_scores.csv.gz"
RESULTS = HERE / "results"
DATA = HERE / "data"
BASELINES = {"Nessus": ("severity", "cvss3", "cvss2"), "EPSS": ("epss",)}
PER_PLUGIN = " (one per plugin)"
EPSS_SOURCE = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz (downloaded by setup.sh)"
NAME_WIDTH = 34


def _nessus_file(folder: Path, given) -> Path:
    """The report's .nessus file: the given one, or the one named in report.json, checked against its sha256."""
    info = json.loads((folder / "report.json").read_text())
    path = Path(given) if given else ROOT / info["file"]
    if not path.is_file():
        sys.exit(f"{path} not found; give it with --nessus.")
    if hashlib.sha256(path.read_bytes()).hexdigest() != info["sha256"]:
        sys.exit(f"{path} is not the report of {folder.name} (sha256 differs from report.json).")
    return path


def _check_ids(folder: Path, findings: dict) -> None:
    """Stop unless the findings have exactly the ids and plugin IDs of the report's saved metadata."""
    saved = {fid: f["plugin_id"] for fid, f in read_findings(folder).items()}
    mine = {fid: f["plugin_id"] for fid, f in findings.items()}
    if saved != mine:
        differ = sorted(set(saved) ^ set(mine)) or sorted(i for i in saved if saved[i] != mine[i])
        sys.exit(f"The findings read from the .nessus file differ from the saved metadata, e.g. {differ[:5]}.")


def _add_epss(findings: dict, epss_file: Path) -> str:
    """Give every finding the highest EPSS score of its CVEs (-1 without one); return the snapshot's date."""
    scores, date = _load_scores(epss_file)
    for f in findings.values():
        f["epss"] = max((scores[c][0] for c in f["cves"] if c in scores), default=-1.0)
    return date


def _score(f: dict, fields: tuple) -> tuple:
    """A finding's scores in the given fields."""
    return tuple(f[field] for field in fields)


def _widen_by_plugin(f2v: dict, reference: dict, findings: dict) -> list:
    """Map every finding with the plugin ID of one of P1's vulnerabilities to that vulnerability; return the ids added."""
    label_of_plugin = {}
    for fid in list(reference) + [f for f, v in f2v.items() if v != f]:
        plugin = findings[fid]["plugin_id"]
        if plugin:
            label_of_plugin.setdefault(plugin, f2v.get(fid, fid))
    added = []
    for fid, f in findings.items():
        label = label_of_plugin.get(f["plugin_id"])
        if label is not None and f2v.get(fid, fid) != label:
            f2v[fid] = label
            added.append(fid)
    return added


def _check_reference(path: Path) -> None:
    """Stop unless every finding under "vulnerabilities" is one of P1's, at one position per vulnerability."""
    data = json.loads(path.read_text())
    p1 = data["pentesters"][data.get("reference", "P1")]
    listed = [fid for fids in data.get("vulnerabilities", {}).values() for fid in fids]
    missing = sorted(fid for fid in listed if fid not in p1)
    twice = sorted({fid for fid in listed if listed.count(fid) > 1})
    mixed = sorted(v for v, fids in data.get("vulnerabilities", {}).items() if len({p1.get(f) for f in fids}) > 1)
    if missing or twice or mixed:
        sys.exit(f"{path}: vulnerabilities and P1 disagree. Not in P1: {missing}; in two vulnerabilities: {twice}; "
                 f"vulnerabilities with several of P1's positions: {mixed}")


def _check_plugin_units(f2v: dict, group: dict, findings: dict) -> None:
    """Stop if a plugin belongs to more than one of P1's selections (one selection may hold several plugins)."""
    selections = {}
    for fid, v in f2v.items():
        if v in group:
            selections.setdefault(findings[fid]["plugin_id"] or fid, set()).add(group[v])
    shared = {p: sorted(s) for p, s in selections.items() if len(s) > 1}
    if shared:
        sys.exit(f"Plugins in more than one of P1's selections: {shared}")


def _check_one_plugin_per_place(name: str, positions: dict, findings: dict) -> None:
    """Stop if a place in a model's list holds findings of more than one plugin, which PETRA's ranking cannot give."""
    plugins = {}
    for fid, place in positions.items():
        plugins.setdefault(place, set()).add(findings[fid]["plugin_id"] or fid)
    several = sorted(place for place, p in plugins.items() if len(p) > 1)
    if several:
        sys.exit(f"{name}: places {several} hold more than one plugin; the RQ2 file is read wrongly.")


def _model_one_per_plugin(positions: dict, findings: dict) -> dict:
    """A model's list without the findings whose plugin an earlier place had, renumbered without refilling."""
    seen, kept = set(), {}
    for place in sorted(set(positions.values())):
        fids = [fid for fid, p in positions.items() if p == place]
        plugin = findings[fids[0]]["plugin_id"] or fids[0]
        if plugin not in seen:
            seen.add(plugin)
            kept.update({fid: len(seen) for fid in fids})
    return kept


def _pentester_repeats(positions: dict, findings: dict) -> list:
    """The (place, plugin) pairs of a pentester's list whose plugin an earlier position already had."""
    seen, repeats = set(), []
    for place in sorted(set(positions.values())):
        plugins = {findings[fid]["plugin_id"] or fid for fid, p in positions.items() if p == place}
        repeats += [(place, plugin) for plugin in sorted(plugins & seen)]
        seen |= plugins
    return repeats


def _units(findings: dict, fields: tuple, per_plugin: bool) -> dict:
    """The units a baseline ranks, findings or plugins, with their scores; a plugin gets its best finding's."""
    units = {}
    for fid, f in findings.items():
        unit = (f["plugin_id"] or fid) if per_plugin else fid
        units[unit] = max(units.get(unit, ()), _score(f, fields))
    return units


def _unit_selections(findings: dict, f2v: dict, group: dict, per_plugin: bool) -> dict:
    """The position of P1's selection that each unit belongs to, for the units that belong to one."""
    selections = {}
    for fid, f in findings.items():
        g = group.get(f2v.get(fid, fid))
        if g is not None:
            selections[(f["plugin_id"] or fid) if per_plugin else fid] = g
    return selections


def _tie_groups(units: dict) -> list:
    """The units in groups of equal scores, highest first: [(first place, score, units)]."""
    by_score = {}
    for unit, score in units.items():
        by_score.setdefault(score, []).append(unit)
    groups, place = [], 1
    for score in sorted(by_score, reverse=True):
        groups.append((place, score, sorted(by_score[score])))
        place += len(by_score[score])
    return groups


def _first_place_probs(n: int, m: int) -> list:
    """The probability that the first of m marked units is at offset j (0, 1, ...) in a random order of n units."""
    return [comb(n - j - 1, m - 1) / comb(n, m) for j in range(n - m + 1)]


def _expected_metrics(groups: list, selections: dict, group: dict) -> dict:
    """The expected nDCG@k and recall@k of a ranking in tie groups, over all orderings within each group."""
    first = {}
    for i, (_, _, members) in enumerate(groups):
        for unit in members:
            if unit in selections:
                first.setdefault(selections[unit], i)
    dcg, recall = dict.fromkeys(CUTOFFS, 0.0), dict.fromkeys(CUTOFFS, 0.0)
    for g, i in first.items():
        start, _, members = groups[i]
        m = sum(selections.get(unit) == g for unit in members)
        for j, p in enumerate(_first_place_probs(len(members), m)):
            for k in CUTOFFS:
                if start + j <= k:
                    dcg[k] += p * (6 - g) / log2(start + j + 1)
                    recall[k] += p
    ideal = sorted((6 - g for g in set(group.values())), reverse=True)
    n_sel = len(ideal)
    res = {}
    for k in CUTOFFS:
        res[f"nDCG@{k}"] = dcg[k] / sum(r / log2(i + 2) for i, r in enumerate(ideal[:k]))
        res[f"Recall@{k}"] = (recall[k], n_sel)
    return res


def _baselines(findings: dict, f2v: dict, group: dict) -> dict:
    """Every baseline and its one-per-plugin variant: {name: (fields, tie groups, unit selections)}."""
    out = {}
    for name, fields in BASELINES.items():
        for suffix, per_plugin in (("", False), (PER_PLUGIN, True)):
            out[name + suffix] = (fields, _tie_groups(_units(findings, fields, per_plugin)),
                                  _unit_selections(findings, f2v, group, per_plugin))
    return out


def _score_row(fields: tuple, score: tuple) -> dict:
    """A score tuple by field name, with the severity as a word and a missing score as None."""
    return {f: LEVELS[x] if f == "severity" else (None if x < 0 else x) for f, x in zip(fields, score)}


def _top_groups(groups: list, selections: dict, fields: tuple) -> list:
    """The tie groups that start within the top 10, with their size, scores, units and P1's selections in them."""
    rows = []
    for start, score, members in groups:
        if start > TOP:
            break
        counts = {}
        for unit in members:
            if unit in selections:
                counts[selections[unit]] = counts.get(selections[unit], 0) + 1
        rows.append({"places": f"{start}–{start + len(members) - 1}" if len(members) > 1 else str(start),
                     "size": len(members), "score": _score_row(fields, score), "units": members,
                     "selections": {str(g): counts[g] for g in sorted(counts)}})
    return rows


def _epss_header(path: Path) -> dict:
    """The fields of the EPSS snapshot's header comment, e.g. model_version and score_date."""
    with gzip.open(path, "rt", encoding="utf-8") as f:
        first = f.readline()
    if not first.startswith("#"):
        return {}
    return dict(part.split(":", 1) for part in first.lstrip("#").strip().split(",") if ":" in part)


def string_value(v) -> str:
    """A metric for the terminal: recall as "1.43/5", nDCG with two decimals."""
    return f"{v[0]:.2f}/{v[1]}" if isinstance(v, tuple) else f"{v:.2f}"


def string_paper(v) -> str:
    """A metric as in the paper: recall as a whole number when exact and two decimals when expected."""
    if not isinstance(v, tuple):
        return f"{v:.2f}"
    return str(round(v[0])) if abs(v[0] - round(v[0])) < 1e-9 else f"{v[0]:.2f}"


def string_table(order: list, results: dict, fmt) -> str:
    """The metrics of the lists in the given order, each value written with fmt."""
    lines = [f"{'Ranking':{NAME_WIDTH}}" + "".join(f"{c:>11}" for c in COLS)]
    for name in order:
        res = results[name]
        lines.append(f"{name:{NAME_WIDTH}}" + "".join(f"{fmt(res[c]) if c in res else '–':>11}" for c in COLS))
    return "\n".join(lines)


def string_groups(name: str, rows: list) -> str:
    """One baseline's top 10 as tie groups: places, scores, size and P1's selections in each."""
    unit = "plugins" if name.endswith(PER_PLUGIN) else "findings"
    lines = [f"{name} top {TOP}:"]
    for r in rows:
        score = ", ".join(f"{k} {'none' if v is None else v}" for k, v in r["score"].items())
        sel = ", ".join(f"S{g}×{m}" for g, m in r["selections"].items()) or "–"
        who = r["units"][0] if r["size"] == 1 else f"{r['size']} {unit} tied"
        lines.append(f"  {r['places']:>7}  {who:<20} {score}; P1: {sel}")
    return "\n".join(lines)


def string_repeats(repeats: dict) -> str:
    """Whether P2's and P3's lists repeat a plugin from an earlier position."""
    return "\n".join(f"{name}: " + (", ".join(f"place {p} repeats plugin {pl}" for p, pl in r) if r else
                                    "no plugin repeats an earlier position, so one per plugin changes nothing")
                     for name, r in repeats.items())


def _rounded(res: dict) -> dict:
    """Metrics with two decimals, recall as the expected number of P1's selections."""
    return {c: round(v[0] if isinstance(v, tuple) else v, 2) for c, v in res.items()}


def _published(details: dict) -> dict:
    """The details without ids, plugin IDs and scores: metrics, and per tie group its places, size and selections."""
    return {**details,
            "epss": {k: v for k, v in details["epss"].items() if k != "file"},
            "pentester_plugin_repeats": {p: [place for place, _ in r] for p, r in details["pentester_plugin_repeats"].items()},
            "baselines": {b: [{k: v for k, v in row.items() if k not in ("units", "score")} for row in rows]
                          for b, rows in details["baselines"].items()}}


def main() -> None:
    """Rank the report by each baseline, compute every list's metrics, print them and save them."""
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--report", required=True, help="the report's folder name under output/")
    ap.add_argument("--rq2", type=Path, default=RESULTS / "rq2_r3.json", help="the RQ2 input with P1's selections")
    ap.add_argument("--out", type=Path, default=RESULTS / "rq2_baselines_r3.json", help="the published results")
    ap.add_argument("--details", type=Path, default=DATA / "rq2_baselines_r3.json",
                    help="the results with ids, plugin IDs and scores (client data)")
    ap.add_argument("--nessus", help="the .nessus file, if it is not in the repository root")
    ap.add_argument("--epss", type=Path, default=EPSS_FILE, help="the EPSS snapshot")
    args = ap.parse_args()

    folder = report_dir(args.report)
    findings = read_nessus(_nessus_file(folder, args.nessus))
    _check_ids(folder, findings)
    _add_epss(findings, args.epss)
    _check_reference(args.rq2)
    name, reference, f2v, lists = rq2.read_input(args.rq2)
    unknown = sorted(fid for fid in f2v if fid not in findings)
    if unknown:
        sys.exit(f"{args.rq2} has ids that are not in {args.report}: {unknown[:5]}")
    _check_plugin_units(f2v, rq2.reference_relevance(lists[reference][0], f2v)[1], findings)
    added = _widen_by_plugin(f2v, lists[reference][0], findings)
    _, group = rq2.reference_relevance(lists[reference][0], f2v)

    models = sorted(n for n, (_, is_model) in lists.items() if is_model)
    pentesters = sorted(n for n, (_, is_model) in lists.items() if not is_model and n != reference)
    for m in models:
        _check_one_plugin_per_place(m, lists[m][0], findings)
        lists[m + PER_PLUGIN] = (_model_one_per_plugin(lists[m][0], findings), True)
    repeats = {p: _pentester_repeats(lists[p][0], findings) for p in pentesters}
    results = {n: res for n, (res, _) in rq2.evaluate(reference, f2v, lists)[2].items()}
    tops = _baselines(findings, f2v, group)
    for b, (_, groups, selections) in tops.items():
        results[b] = _expected_metrics(groups, selections, group)
    order = models + [m + PER_PLUGIN for m in models] + list(tops) + pentesters

    epss = {"source": EPSS_SOURCE, "file": args.epss.name, **_epss_header(args.epss)}
    top_rows = {b: _top_groups(groups, sel, fields) for b, (fields, groups, sel) in tops.items()}
    details = {"report": name, "selections": len(set(group.values())), "epss": epss, "widened_by_plugin": len(added),
               "metrics": {n: _rounded(results[n]) for n in order}, "pentester_plugin_repeats": repeats,
               "baselines": top_rows}
    for path, data in ((args.details, details), (args.out, _published(details))):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(data, indent=2, ensure_ascii=False))

    print(f"{name}: {len(findings)} findings, P1 made {len(set(group.values()))} selections; "
          f"EPSS {epss.get('score_date', 'without a date')}")
    print(f"Widened by plugin ID: {len(added)} finding(s) added to P1's vulnerabilities")
    print(string_repeats(repeats))
    for b, rows in top_rows.items():
        print("\n" + string_groups(b, rows))
    print("\n" + string_table(order, results, string_value))
    print("\nAs in the paper (recall whole when exact, two decimals when expected):")
    print(string_table(order, results, string_paper))
    print(f"\nWrote {args.out} (published) and {args.details} (client data)")


if __name__ == "__main__":
    main()
