from functools import lru_cache
from langchain.tools import tool
from pathlib import Path
from typing import Dict, Tuple
import csv
import gzip
import json
import os

from .cve_lookup_common import normalize_cve

# One daily snapshot downloaded by setup.sh, so every model in a run sees the same scores.
EPSS_PATH = Path(os.getenv("EPSS_PATH", "resources/epss/epss_scores.csv.gz"))


@lru_cache(maxsize=1)
def _load_scores(path: Path) -> Tuple[Dict[str, Tuple[float, float]], str]:
    """{cve: (epss, percentile)} and the score date from the file's header comment."""
    scores: Dict[str, Tuple[float, float]] = {}
    score_date = ""
    with gzip.open(path, "rt", encoding="utf-8") as f:
        first = f.readline()
        if first.startswith("#"):  # e.g. "#model_version:v2025.03.14,score_date:2026-11-24T00:00:00Z"
            for part in first.lstrip("#").strip().split(","):
                if part.startswith("score_date:"):
                    score_date = part.split(":", 1)[1]
        else:
            f.seek(0)
        for row in csv.DictReader(f):
            try:
                scores[row["cve"].upper()] = (float(row["epss"]), float(row["percentile"]))
            except (KeyError, ValueError):
                continue
    return scores, score_date


@tool
def epss_by_cve(cve_id: str) -> str:
    """
    Get the EPSS score of a CVE: the estimated probability that it is exploited
    in the next 30 days, and its percentile among all scored CVEs.

    Use this to judge how likely exploitation is in practice.

    Args:
        cve_id (str):
            The CVE identifier, e.g. "CVE-2021-44228" (case-insensitive).

    Returns:
        A JSON string:
        {
            "epss":       float,  # Probability 0-1 of exploitation in the next 30 days
            "percentile": float,  # Share 0-1 of scored CVEs with a lower score
            "score_date": str,    # Date of the EPSS snapshot used
            "found":      bool,   # Whether EPSS has a score for the CVE
            "cve_id":     str,
            "error":      str     # Present only on failure: invalid id or no EPSS data
        }
    """
    cve = normalize_cve(cve_id)
    if not cve:
        return json.dumps({"found": False, "error": "Invalid CVE ID format"})
    if not EPSS_PATH.is_file():
        return json.dumps({"found": False, "error": f"EPSS data not found at {EPSS_PATH}. Run ./setup.sh."})

    scores, score_date = _load_scores(EPSS_PATH)
    if cve not in scores:
        return json.dumps({"found": False, "cve_id": cve, "score_date": score_date})
    epss, percentile = scores[cve]
    return json.dumps({"epss": epss, "percentile": percentile, "score_date": score_date,
                       "found": True, "cve_id": cve})
