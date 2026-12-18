"""Tests for evaluation/rq1_table.py: the rows match Table 2 of the paper."""
import importlib.util
from pathlib import Path

SCRIPT = Path(__file__).resolve().parent.parent / "evaluation" / "rq1_table.py"
spec = importlib.util.spec_from_file_location("rq1_table", SCRIPT)
rq1 = importlib.util.module_from_spec(spec)
spec.loader.exec_module(rq1)


def test_rows_match_table_2():
    assert rq1.string_row("Nessus", True) == (
        r"Nessus & 1/8 & 1 & $\cdot$ & -- & 3/11 & 8 & 2 & -- & 23/23 & 1,045 & 143 & -- \\")
    assert rq1.string_row("GLM-4.7-Flash", True) == (
        r"GLM & 5/8 & 20 & 6 & 4 & 9/11 & 39 & 3 & 2 & \multicolumn{4}{c}{not run} \\")
    assert rq1.string_row("Gemma-4-26B-A4B", True) == (
        r"Gemma-4-26B & 7/8 & 8 & 1 & $\cdot$ & 7/11 & 22 & $\cdot$ & $\cdot$ & 23/23 & 1,965 & 94 & 12 \\")
