#!/usr/bin/env python3
"""RQ2 metrics: nDCG@k (scikit-learn) and recall@k against P1's selections.

Input
-----
One JSON file per report:

    {
      "report": "R3",
      "reference": "P1",
      "vulnerabilities": {            # same vulnerability on several hosts
        "1": ["T3.V12", "T7.V40"],
        ...
      },
      "pentesters": {                 # positions 1..5, ties allowed
        "P1": {"T3.V12": 1, "T7.V40": 1, ...},
        "P2": {...},
        "P3": {...}
      },
      "models": {                     # positions 1..10 in the model's top ten;
        "Qwen3.6-35B-A3B": {"T7.V40": 1, "T5.V8": 5, ...}
      }                               # findings outside the top ten are omitted
    }

Findings not listed under "vulnerabilities" are treated as their own
vulnerability.

Rules (as in the paper)
-----------------------
* P1's positions 1..5 give relevance 5..1; everything else is 0.
* Every position of a list is one item: a place in a model's top ten, or one
  (possibly combined) finding in a pentester's list.
* A selection of P1 is matched once, at the first item with a finding from it;
  later items from the same selection are misses that keep their place.
* Each of P1's positions is one selection, which may hold several
  vulnerabilities; a list matches it once, at its first finding from it.
* Recall@k = share of P1's selections matched within the top k.
* Pentester lists get cutoff 5 only; model lists get cutoffs 5 and 10.

Usage
-----
    python evaluation/rq2_recall_ndcg.py evaluation/results/rq2_r3.json [--latex]
"""
import argparse
import json
import sys

import numpy as np
from sklearn.metrics import ndcg_score

MODEL_LEN = 10
PENTESTER_CUTOFFS = (5,)
MODEL_CUTOFFS = (5, 10)


def read_input(path):
    with open(path, encoding="utf-8") as f:
        data = json.load(f)
    f2v = {fid: v for v, fids in data.get("vulnerabilities", {}).items() for fid in fids}
    lists = {}
    for kind, is_model in (("pentesters", False), ("models", True)):
        for name, pos in data.get(kind, {}).items():
            lists[name] = ({fid: int(p) for fid, p in pos.items()}, is_model)
    for pos, _ in lists.values():
        for fid in pos:
            f2v.setdefault(fid, fid)
    return data.get("report", path), data.get("reference", "P1"), f2v, lists


def reference_relevance(ref_pos, f2v):
    """Relevance and selection per vulnerability. Each of P1's positions is one
    selection; every vulnerability in it gets that position's relevance."""
    rel, group = {}, {}
    for fid, p in ref_pos.items():
        v = f2v[fid]
        if 6 - p > rel.get(v, 0):
            rel[v], group[v] = 6 - p, p
    return rel, group


def build_items(positions, f2v, rel, group, is_model, kmax):
    """Return (y_true, y_score, found_at) for one ranked list.

    Every position of a list is one item: a place in a model's top ten, or one
    (possibly combined) finding in a pentester's list. An item matches the
    first of P1's selections that its findings belong to and that no earlier
    item matched; otherwise it is a miss that keeps its place.
    """
    by_pos = {}
    for fid, p in positions.items():
        by_pos.setdefault(p, []).append(fid)
    n_pos = MODEL_LEN if is_model else max(by_pos, default=0)
    y_true, y_score, seen_g, found_at = [], [], set(), {}
    for p in range(1, n_pos + 1):
        if p not in by_pos and not is_model:
            continue                                   # pentester skipped a position
        groups = sorted({group[f2v[f]] for f in by_pos.get(p, []) if f2v[f] in group} - seen_g)
        if groups:
            g = groups[0]                              # highest-priority new selection
            seen_g.add(g); found_at[g] = p
            y_true.append(6 - g)
        else:
            y_true.append(0)                           # miss, duplicate or empty slot
        y_score.append(n_pos + 2 - p)
    y_true += [0] * kmax; y_score += [1] * kmax       # padding for short lists
    for g in set(group.values()) - seen_g:            # selections not in the list
        y_true.append(6 - g); y_score.append(0)
    return np.array([y_true]), np.array([y_score], dtype=float), found_at


def evaluate(reference, f2v, lists):
    rel, group = reference_relevance(lists[reference][0], f2v)
    n_sel = len(set(group.values()))
    results = {}
    for name, (positions, is_model) in lists.items():
        if name == reference:
            continue
        cutoffs = MODEL_CUTOFFS if is_model else PENTESTER_CUTOFFS
        y_true, y_score, found_at = build_items(positions, f2v, rel, group, is_model, max(cutoffs))
        res = {}
        for k in cutoffs:
            res[f"nDCG@{k}"] = float(ndcg_score(y_true, y_score, k=k))
            hits = sum(1 for g in found_at.values() if g <= k)
            res[f"Recall@{k}"] = (hits, n_sel)
        results[name] = (res, is_model)
    return rel, group, results


def fmt(v):
    if v is None:
        return "--"
    return f"{v[0]}/{v[1]}" if isinstance(v, tuple) else f"{v:.2f}"


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("input", help="JSON file for one report")
    ap.add_argument("--latex", action="store_true", help="also print LaTeX table rows")
    a = ap.parse_args()

    report, reference, f2v, lists = read_input(a.input)
    if reference not in lists:
        sys.exit(f"Reference '{reference}' not found under 'pentesters'")
    rel, group, results = evaluate(reference, f2v, lists)

    print(f"{report}: {reference} made {len(set(group.values()))} selections "
          f"({len(rel)} vulnerabilities); relevance "
          + ", ".join(f"{v}={r}" for v, r in sorted(rel.items(), key=lambda x: -x[1])))
    cols = ["nDCG@5", "nDCG@10", "Recall@5", "Recall@10"]
    order = sorted(results, key=lambda n: (not results[n][1], n))   # models first
    print(f"\n{'Ranking':22}" + "".join(f"{c:>11}" for c in cols))
    for name in order:
        res = results[name][0]
        print(f"{name:22}" + "".join(f"{fmt(res.get(c)):>11}" for c in cols))

    if a.latex:
        print()
        for name in order:
            res, is_model = results[name]
            label = name if is_model else f"\\f{{{name}}}'s list"
            print(f"{label:22} & " + " & ".join(fmt(res.get(c)) for c in cols) + r" \\")


if __name__ == "__main__":
    main()