"""RQ1 table (Table 2 of the paper): per report, Nessus' and each model's coverage, findings above Info,
High or Critical, and likely overrated findings.

DATA[report][source] = (selected above Info,
                        [(total, Nessus Info and not selected) for Low, Medium, High, Critical])
SELECTED[report] = the number of findings selected by any pentester.
The numbers are taken from the analysis workbook (see README.md, step 5).

Cov.    selected findings rated above Info, of all selected findings
>Info   findings rated above Info
H/C     findings rated High or Critical
Over.   findings rated High or Critical that Nessus rated Info and no pentester selected (not for Nessus)

Usage:
  python evaluation/rq1_table.py [--latex]
"""
import argparse

SELECTED = {"R1": 8, "R2": 11, "R3": 23}
FINDINGS = {"R1": 44, "R2": 627, "R3": 8526}
# Source name in the data -> short name in the paper, in the paper's row order.
ROWS = {"Nessus": "Nessus", "Gemma-4-26B-A4B": "Gemma-4-26B", "Gemma-4-31B": "Gemma-4-31B",
        "GLM-4.7-Flash": "GLM", "Granite-4.2-30B": "Granite", "Muse-Glimmer-30B": "Muse",
        "Qwen3.6-35B-A3B": "Qwen3.6", "Qwen3.8-27B": "Qwen3.8"}
DATA = {
    "R1": {"Nessus": (1, [(0, 0), (1, 0), (0, 0), (0, 0)]),
           "GLM-4.7-Flash": (5, [(9, 9), (5, 2), (3, 2), (3, 2)]),
           "Muse-Glimmer-30B": (4, [(3, 1), (2, 0), (1, 1), (1, 1)]),
           "Qwen3.6-35B-A3B": (3, [(4, 1), (0, 0), (0, 0), (0, 0)]),
           "Qwen3.8-27B": (5, [(4, 1), (5, 3), (0, 0), (0, 0)]),
           "Gemma-4-26B-A4B": (7, [(5, 1), (2, 0), (1, 0), (0, 0)]),
           "Gemma-4-31B": (5, [(5, 1), (0, 0), (1, 1), (1, 0)]),
           "Granite-4.2-30B": (5, [(1, 0), (6, 2), (1, 1), (0, 0)])},
    "R2": {"Nessus": (3, [(0, 0), (6, 0), (2, 0), (0, 0)]),
           "GLM-4.7-Flash": (9, [(17, 12), (19, 14), (3, 2), (0, 0)]),
           "Muse-Glimmer-30B": (6, [(7, 1), (12, 8), (2, 1), (0, 0)]),
           "Qwen3.6-35B-A3B": (6, [(16, 9), (2, 1), (0, 0), (0, 0)]),
           "Qwen3.8-27B": (6, [(25, 16), (3, 2), (0, 0), (0, 0)]),
           "Gemma-4-26B-A4B": (7, [(14, 6), (8, 6), (0, 0), (0, 0)]),
           "Gemma-4-31B": (7, [(13, 8), (5, 3), (1, 1), (0, 0)]),
           "Granite-4.2-30B": (5, [(3, 0), (10, 3), (1, 1), (1, 1)])},
    "R3": {"Nessus": (23, [(209, 0), (693, 0), (119, 0), (24, 0)]),
           "Qwen3.6-35B-A3B": (23, [(871, 476), (674, 338), (47, 8), (24, 7)]),
           "Qwen3.8-27B": (23, [(1813, 1011), (277, 138), (21, 11), (8, 3)]),
           "Gemma-4-26B-A4B": (23, [(1032, 658), (839, 341), (61, 6), (33, 6)])},
}
for _rep, _src in DATA.items():
    assert not set(_src) - set(ROWS), f"{_rep}: unknown source name(s) {set(_src) - set(ROWS)}"


def _cells(report: str, source: str) -> list:
    """One report's four values for one source: coverage, above Info, High or Critical, likely overrated (None for Nessus)."""
    covered, levels = DATA[report][source]
    high = levels[2:]
    over = None if source == "Nessus" else sum(s for _, s in high)
    return [f"{covered}/{SELECTED[report]}", sum(n for n, _ in levels), sum(n for n, _ in high), over]


def string_cell(value, latex: bool) -> str:
    """A value as in the paper: thousands with a comma, 0 as a dot, and a dash where it does not apply."""
    if value is None:
        return "--" if latex else "–"
    if isinstance(value, str):
        return value
    return ("$\\cdot$" if latex else "·") if value == 0 else f"{value:,}"


def string_row(source: str, latex: bool) -> str:
    """One source's row over all reports, "not run" where it was not run."""
    parts = []
    for report in DATA:
        if source in DATA[report]:
            parts += [string_cell(v, latex) for v in _cells(report, source)]
        else:
            parts.append("\\multicolumn{4}{c}{not run}" if latex else "not run")
    if latex:
        return f"{ROWS[source]} & " + " & ".join(parts) + r" \\"
    return f"{ROWS[source]:<12}" + "".join(f"{p:>9}" if p != "not run" else f"{p:>36}" for p in parts)


def string_header() -> str:
    """The terminal header: report names with their number of findings, then the four columns per report."""
    reports = "".join(f"{f'{r} ({FINDINGS[r]:,})':>36}" for r in DATA)
    columns = "".join(f"{c:>9}" for _ in DATA for c in ("Cov.", ">Info", "H/C", "Over."))
    return f"{'':12}{reports}\n{'':12}{columns}"


def main() -> None:
    """Print Table 2, and its LaTeX rows with --latex."""
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--latex", action="store_true", help="also print LaTeX table rows")
    latex = ap.parse_args().latex
    print(string_header())
    for source in ROWS:
        print(string_row(source, False))
    if latex:
        print()
        for source in ROWS:
            print(string_row(source, True))


if __name__ == "__main__":
    main()
