from langchain.tools import tool
import json
import os

from .cve_lookup_common import get_json, normalize_cve, trim

NVD_DICT_URL = os.getenv("NVD_DICT_URL", "http://localhost:8671").rstrip("/")


@tool
def nvd_by_cve(cve_id: str) -> str:
    """
    Look up the official NVD record for a CVE (description, CVSS scores and
    vectors, CWE, references, publish dates) from the local NVD mirror.

    Use this to get the authoritative description and CVSS score of a CVE.

    Args:
        cve_id (str):
            The CVE identifier, e.g. "CVE-2021-44228" (case-insensitive).

    Returns:
        A JSON string:
        {
            "result": dict,   # The NVD data for the CVE; empty if NVD has no record
            "found":  bool,   # Whether NVD has a record (only on success)
            "cve_id": str,    # The normalized CVE id (only on success)
            "error":  str     # Present only on failure: invalid id or the mirror is unreachable
        }
        CPE match lists are left out to keep the answer short.
    """
    cve = normalize_cve(cve_id)
    if not cve:
        return json.dumps({"result": {}, "error": "Invalid CVE ID format"})

    data, error = get_json(f"{NVD_DICT_URL}/cves/{cve}", "NVD mirror")
    if error:
        return json.dumps(error)

    result = trim(data or {}, drop_keys=("cpe", "configuration"))
    return json.dumps({"result": result, "found": bool(result), "cve_id": cve}, ensure_ascii=False)
