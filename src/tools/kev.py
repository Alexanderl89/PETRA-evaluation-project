from langchain.tools import tool
import json
import os

from .cve_lookup_common import get_json, normalize_cve, trim

KEV_API_URL = os.getenv("KEV_API_URL", "http://localhost:8672").rstrip("/")


@tool
def kev_by_cve(cve_id: str) -> str:
    """
    Check whether a CVE is in CISA's Known Exploited Vulnerabilities (KEV)
    catalog, i.e. confirmed as exploited in the wild, from the local KEV mirror.

    Use this to tell whether a vulnerability is actively exploited, including
    known ransomware use.

    Args:
        cve_id (str):
            The CVE identifier, e.g. "CVE-2021-44228" (case-insensitive).

    Returns:
        A JSON string:
        {
            "in_kev": bool,   # True if the CVE is in the KEV catalog (only on success)
            "result": list,   # KEV entries: vendorProject, product, vulnerabilityName,
                              # dateAdded, shortDescription, requiredAction, dueDate,
                              # knownRansomwareCampaignUse, notes
            "cve_id": str,    # The normalized CVE id (only on success)
            "error":  str     # Present only on failure: invalid id or the mirror is unreachable
        }
    """
    cve = normalize_cve(cve_id)
    if not cve:
        return json.dumps({"result": [], "error": "Invalid CVE ID format"})

    data, error = get_json(f"{KEV_API_URL}/cves/{cve}", "KEV mirror")
    if error:
        return json.dumps(error)

    entries = trim((data or {}).get("cisa") or [])
    return json.dumps({"in_kev": bool(entries), "result": entries, "cve_id": cve}, ensure_ascii=False)
