from langchain.tools import tool
import json
import os

from src.redaction import register_secret
from .cve_lookup_common import get_json, normalize_cve, trim

CIRCL_API_URL = os.getenv("CIRCL_API_URL", "https://vulnerability.circl.lu/api").rstrip("/")


def _metrics(container: dict) -> list:
    """CVSS metrics of one CVE 5 container, only the score fields."""
    out = []
    for metric in container.get("metrics") or []:
        for kind, data in metric.items():
            if kind.lower().startswith("cvss") and isinstance(data, dict):
                out.append({"type": kind, "baseScore": data.get("baseScore"),
                            "baseSeverity": data.get("baseSeverity"), "vector": data.get("vectorString")})
    return out


def _summarize(record: dict) -> dict:
    """The parts of a CVE 5 record that matter for assessing a finding."""
    meta = record.get("cveMetadata") or {}
    containers = record.get("containers") or {}
    cna = containers.get("cna") or {}
    adp = containers.get("adp") or []
    return trim({
        "title": cna.get("title"),
        "description": next((d.get("value") for d in cna.get("descriptions") or [] if d.get("lang", "").startswith("en")), None),
        "published": meta.get("datePublished"),
        "updated": meta.get("dateUpdated"),
        "assigner": meta.get("assignerShortName"),
        "cwe": [d.get("cweId") or d.get("description") for p in cna.get("problemTypes") or []
                for d in p.get("descriptions") or []],
        "cvss": _metrics(cna) + [dict(m, source=(a.get("providerMetadata") or {}).get("shortName"))
                                 for a in adp for m in _metrics(a)],
        "affected": [{"vendor": a.get("vendor"), "product": a.get("product"),
                      "versions": [{k: v for k, v in ver.items() if k in ("version", "status", "lessThan", "lessThanOrEqual")}
                                   for ver in a.get("versions") or []]}
                     for a in cna.get("affected") or []],
        "references": [r.get("url") for r in cna.get("references") or []],
    })


@tool
def circl_by_cve(cve_id: str) -> str:
    """
    Look up a CVE in CIRCL Vulnerability-Lookup, which combines the CVE
    program's record with data added by CISA and others (description, CWE,
    CVSS from several sources, affected products and versions, references).

    Use this as a second source next to NVD, e.g. for recent CVEs or for
    affected version ranges.

    Args:
        cve_id (str):
            The CVE identifier, e.g. "CVE-2021-44228" (case-insensitive).

    Returns:
        A JSON string:
        {
            "result": dict,   # title, description, published, updated, assigner, cwe,
                              # cvss (list of {type, baseScore, baseSeverity, vector, source}),
                              # affected (vendor, product, versions), references (urls)
            "found":  bool,   # Whether CIRCL has a record (only on success)
            "cve_id": str,    # The normalized CVE id (only on success)
            "error":  str     # Present only on failure: invalid id, rate limit or connection error
        }
    """
    cve = normalize_cve(cve_id)
    if not cve:
        return json.dumps({"result": {}, "error": "Invalid CVE ID format"})

    headers = {"Accept": "application/json"}
    if key := os.getenv("CIRCL_API_KEY"):
        register_secret(key)
        headers["X-API-KEY"] = key
    data, error = get_json(f"{CIRCL_API_URL}/vulnerability/{cve}", "CIRCL Vulnerability-Lookup", headers=headers)
    if error:
        return json.dumps(error)

    result = _summarize(data) if data else {}
    return json.dumps({"result": result, "found": bool(result), "cve_id": cve}, ensure_ascii=False)
