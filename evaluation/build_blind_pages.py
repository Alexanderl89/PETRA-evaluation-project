"""Build the blind-evaluation page for one report from its collected data (evaluation/collect_reports.py).

The page has one list per model, its top five findings with what it wrote about each for step 2,
and one list each for P2 and P3 without any text. A pentester selection that covers several hosts
is shown by its first finding only, so every list has at most five rows. Empty lists and P1 (the evaluator) are left out.

Each list gets a random letter, so the page does not show which model or pentester made it.
The letters are kept in a separate key file, which is never sent with the page.

Usage:
  python evaluation/collect_reports.py --report sectest_r1
  python evaluation/build_blind_pages.py --report sectest_r1 --name R1

Writes evaluation/blind/R1.html (send this to the evaluator) and evaluation/blind/key_R1.json (keep it).
"""
import argparse
import json
import random
import string
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from report_data import finding_order  # noqa: E402

HERE = Path(__file__).resolve().parent
DATA_DIR = HERE / "data"
TEMPLATE = HERE / "blind_eval_template.html"
OUT_DIR = HERE / "blind"
TOP = 5
LISTED_PENTESTERS = ("P2", "P3")  # P1 is the evaluator
DATA_BLOCK = '<script id="eval-data" type="application/json">null</script>'


def _read_data(report: str, data_dir: Path) -> dict:
    """A report's collected data; stops if it has not been collected."""
    path = data_dir / f"{report}.json"
    if not path.is_file():
        sys.exit(f"No collected data at {path}. Run: python evaluation/collect_reports.py --report {report}")
    return json.loads(path.read_text())


def _model_rows(ranking: list, texts: dict) -> list:
    """A model's top TOP findings as list rows, each with what the model wrote about it."""
    return [{"rank": rank, "finding": i, **texts[i]} for rank, i in enumerate(ranking[:TOP], start=1)]


def _pentester_rows(selections: list) -> list:
    """A pentester's selections as list rows without text: one row per selection, shown by its first finding."""
    return [{"rank": rank, "finding": selection[0]} for rank, selection in enumerate(selections, start=1)]


def _gather_lists(data: dict) -> dict:
    """Every non-empty list for the page by its source: the ranked models, then P2 and P3."""
    lists = {model: _model_rows(ids, data["texts"][model]) for model, ids in data["rankings"].items()}
    for name in LISTED_PENTESTERS:
        rows = _pentester_rows(data["pentesters"].get(name, []))
        if rows:
            lists[name] = rows
        else:
            print(f"  note: {name} has no list and is left out")
    if not lists:
        sys.exit(f"{data['report']}: no lists to show.")
    return lists


def _anonymize(lists: dict, seed: str) -> dict:
    """The lists by random letter (the same letters for the same seed): {letter: (source, rows)}."""
    sources = sorted(lists)
    random.Random(seed).shuffle(sources)
    if len(sources) > len(string.ascii_uppercase):
        sys.exit("More lists than letters.")
    return {letter: (source, lists[source]) for letter, source in zip(string.ascii_uppercase, sources)}


def _page_data(name: str, findings: dict, labelled: dict) -> dict:
    """The page's data: the title, the findings that are in a list, and the lists under their letters only."""
    used = {row["finding"] for _, rows in labelled.values() for row in rows}
    return {"title": name,
            "findings": [findings[i] for i in sorted(used, key=finding_order)],
            "lists": [{"label": letter, "rows": rows} for letter, (_, rows) in labelled.items()]}


def _page_html(data: dict) -> str:
    """The template with `data` built in, as the evaluator's page."""
    template = TEMPLATE.read_text()
    if template.count(DATA_BLOCK) != 1:
        sys.exit(f"{TEMPLATE.name} has no empty data block to fill.")
    block = DATA_BLOCK.replace("null", json.dumps(data, ensure_ascii=False).replace("<", "\\u003c"))
    return template.replace(DATA_BLOCK, block)


def main() -> None:
    """Build one report's evaluator page and its key file."""
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--report", required=True, help="the report's name under output/, e.g. sectest_r1")
    ap.add_argument("--name", help="the report's name on the page and in the file names (default: the report)")
    ap.add_argument("--seed", help="seed for the letters (default: the name)")
    ap.add_argument("--data", type=Path, default=DATA_DIR, help=f"folder of the collected data (default: {DATA_DIR})")
    ap.add_argument("--out", type=Path, default=OUT_DIR, help=f"output folder (default: {OUT_DIR})")
    args = ap.parse_args()

    data = _read_data(args.report, args.data)
    name, seed = args.name or args.report, args.seed or args.name or args.report
    labelled = _anonymize(_gather_lists(data), seed)
    page_data = _page_data(name, data["findings"], labelled)

    args.out.mkdir(parents=True, exist_ok=True)
    page, key = args.out / f"{name}.html", args.out / f"key_{name}.json"
    page.write_text(_page_html(page_data))
    key.write_text(json.dumps({"name": name, "report": args.report, "seed": seed, "top": TOP,
                               "labels": {letter: source for letter, (source, _) in labelled.items()}}, indent=2) + "\n")

    for letter, (source, rows) in labelled.items():
        print(f"  {letter}: {source} ({len(rows)} findings)")
    print(f"{len(page_data['findings'])} findings in {len(labelled)} lists.")
    print(f"Page (send this): {page}")
    print(f"Key (keep this):  {key}")


if __name__ == "__main__":
    main()
