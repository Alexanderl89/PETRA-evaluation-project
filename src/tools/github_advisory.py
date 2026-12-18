from langchain.tools import tool
import json
import os
import requests

GITHUB_ADVISORY_API = "https://api.github.com/advisories"
VALID_TYPES = {"reviewed", "unreviewed", "malware"}
VALID_SEVERITIES = {"unknown", "low", "medium", "high", "critical"}
VALID_ECOSYSTEMS = {"rubygems", "npm", "pip", "maven", "nuget", "composer",
    "go", "rust", "erlang", "actions", "pub", "other", "swift"}

POC_HOST_HINTS = ("exploit-db.com", "packetstormsecurity.com", "0day.today",
    "seclists.org", "rapid7.com/db", "metasploit", "vulners.com")

def _extract_poc_references(references) -> list:
    """Scan a GHSA `references` list for likely PoC/exploit links.

    Heuristic, not authoritative: flags known exploit feeds and code-bearing
    GitHub/GitLab URLs, while skipping advisory pages and fix commits/PRs.
    A hit means "worth looking here first," not "confirmed exploit."
    """
    poc = []
    for ref in references or []:
        url = ref if isinstance(ref, str) else (ref.get("url", "") if isinstance(ref, dict) else "")
        if not url:
            continue
        low = url.lower()
        kind = None
        if any(h in low for h in POC_HOST_HINTS):
            kind = "exploit_feed"
        elif "github.com" in low or "gitlab.com" in low:
            if "/advisories/" in low or "/security/advisories" in low:
                kind = None  # the advisory itself, not a PoC
            elif any(seg in low for seg in ("/blob/", "/tree/", "/releases", "/raw/")):
                kind = "code_repo"
            elif low.rstrip("/").count("/") == 4:  # bare repo root: host/owner/repo
                kind = "code_repo"
            # /commit/, /pull/, /issues/ fall through as None (usually fixes/noise)
        if kind:
            poc.append({"url": url, "kind": kind})
    return poc

def _trim_vulnerabilities(vulns) -> list:
    """Reduce each GHSA vulnerability entry to the fields that decide whether
    a scanned host/version is actually affected. Full objects remain in
    `raw` when include_raw=True."""
    trimmed = []
    for v in vulns or []:
        if not isinstance(v, dict):
            continue
        pkg = v.get("package") or {}
        fpv = v.get("first_patched_version")
        if isinstance(fpv, dict):  # older schema: {"identifier": "x"}
            fpv = fpv.get("identifier", "")
        trimmed.append({
            "ecosystem": pkg.get("ecosystem", ""),
            "package": pkg.get("name", ""),
            "vulnerable_version_range": v.get("vulnerable_version_range", ""),
            "first_patched_version": fpv or "",
        })
    return trimmed

def _github_advisory_request(params: dict, include_raw: bool = False) -> str:
    headers = {
        "X-GitHub-Api-Version": "2026-03-10",
        "Accept": "application/vnd.github+json",
    }
    if token := os.getenv("GITHUB_TOKEN"):
        headers["Authorization"] = f"Bearer {token}"

    clean_params = {k: v for k, v in params.items() if v not in ("", None)}

    try:
        response = requests.get(
            GITHUB_ADVISORY_API,
            headers=headers,
            params=clean_params,
            timeout=60,
        )

        if response.status_code != 200:
            return json.dumps({
                "result": [],
                "error": f"GitHub API returned {response.status_code}",
                "url": response.url,
                "body": response.text[:1000],
            })

    except requests.RequestException as e:
        return json.dumps({
            "result": [],
            "error": f"Connection failure to GitHub API: {str(e)}",
        })

    result = []

    for item in response.json():
        cvss = item.get("cvss_severities") or {}  # can be null, not just missing
        entry = {
            "ghsa_id": item.get("ghsa_id", ""),
            "cve_id": item.get("cve_id") or "",  # often null (no assigned CVE)
            "summary": item.get("summary", ""),
            "description": item.get("description", ""),
            "type": item.get("type", ""),
            "severity": item.get("severity", ""),
            "published_at": item.get("published_at", ""),
            "updated_at": item.get("updated_at", ""),
            "withdrawn_at": item.get("withdrawn_at") or "",  # null unless withdrawn
            "url": item.get("url", ""),
            "html_url": item.get("html_url", ""),
            "cvss_v3_score": (cvss.get("cvss_v3") or {}).get("score", ""),
            "cvss_v4_score": (cvss.get("cvss_v4") or {}).get("score", ""),
            "epss": item.get("epss", {}),
            "cwes": item.get("cwes", []),
            "references": item.get("references", []),
            "vulnerabilities": _trim_vulnerabilities(item.get("vulnerabilities", [])),
            "poc_candidates": _extract_poc_references(item.get("references", [])),
        }
        if include_raw:
            entry["raw"] = item  # full unprojected GHSA object
        result.append(entry)

    return json.dumps({
        "result": result,
        "count": len(result),
        "url": response.url,
    })


@tool
def advisory_by_cve(cve_id: str, advisory_type: str = "reviewed",
                    include_raw: bool = False) -> str:
    """
    Exact lookup of a GitHub Security Advisory by CVE ID.

    Use this to verify whether a CVE actually exists in the GitHub Advisory Database.

    Args:
        cve_id (str):
            The CVE identifier to look up, e.g. "CVE-2021-44228".
            Must start with "CVE-" (case-insensitive; will be upper-cased).

        advisory_type (str, optional):
            One of "reviewed" (default), "unreviewed", "malware". GitHub's
            `type` takes a single value (there is no "all"), so to catch
            host/service CVEs GitHub has ingested but not curated, make a
            deliberate second call with advisory_type="unreviewed" when the
            reviewed lookup is empty.

        include_raw (bool, optional):
            When True, each result also carries "raw" — the full unprojected
            GHSA object. Default False to keep payloads lean; set True only
            when an agent needs a field the curated view omits.

    Returns:
        A JSON string with the following keys:
        {
            "result": list,   # Advisory dicts (see below), empty on error/no match
            "count":   int,    # Number of advisories returned (only on success)
            "url":     str,    # Request URL sent to the GitHub API (on success/HTTP error)
            "error":   str,    # Present only on failure: invalid CVE format,
                                # invalid advisory_type, non-200 GitHub response,
                                # or a connection failure
            "body":    str,    # Truncated response body, present only on non-200 HTTP errors
            "valid_types": list  # Present only when "advisory_type" was invalid
        }

        Each entry in "result" is a dict:
        {
            "ghsa_id":        str,
            "cve_id":         str,   # "" when the advisory has no assigned CVE
            "summary":        str,
            "description":    str,
            "type":           str,   # "reviewed" | "unreviewed" | "malware"
            "severity":       str,   # "unknown" | "low" | "medium" | "high" | "critical"
            "published_at":   str,   # ISO 8601 timestamp
            "updated_at":     str,   # ISO 8601 timestamp
            "withdrawn_at":   str,   # ISO 8601 timestamp, "" unless withdrawn
            "url":            str,   # GitHub API URL for the advisory
            "html_url":       str,   # Human-readable GitHub advisory page
            "cvss_v3_score":  float | str,  # "" if not available
            "cvss_v4_score":  float | str,  # "" if not available
            "epss":           dict,  # EPSS scoring info, empty dict if unavailable
            "cwes":           list,  # Related CWE identifiers
            "references":     list,  # Reference URLs
            "vulnerabilities": list, # Trimmed affected-package entries:
                                        #   {ecosystem, package,
                                        #    vulnerable_version_range, first_patched_version}
            "poc_candidates": list,  # Heuristic PoC/exploit links mined from
                                        #   references: {url, kind}
                                        #   kind = "exploit_feed" | "code_repo"
            "raw":            dict   # Full GHSA object; present only when include_raw=True
        }
    """
    cve_id = cve_id.strip().upper()
    if not cve_id.startswith("CVE-"):
        return json.dumps({
            "result": [],
            "error": "Invalid CVE ID format",
        })

    advisory_type = advisory_type.strip().lower()
    if advisory_type not in VALID_TYPES:
        return json.dumps({
            "result": [],
            "error": f"Invalid advisory type '{advisory_type}'",
            "valid_types": sorted(VALID_TYPES),
        })

    return _github_advisory_request({
        "cve_id": cve_id,
        "type": advisory_type,
        "per_page": 10,
    }, include_raw=include_raw)

@tool
def advisory_by_ghsa(ghsa_id: str, advisory_type: str = "reviewed",
                        include_raw: bool = False) -> str:
    """
    Exact lookup of a GitHub Security Advisory by GHSA ID.

    Args:
        ghsa_id (str):
            The GitHub Security Advisory identifier to look up,
            e.g. "GHSA-jfh8-c2jp-5v3q". Must start with "GHSA-".

        advisory_type (str, optional):
            One of "reviewed" (default), "unreviewed", "malware".

        include_raw (bool, optional):
            When True, each result also carries "raw" — the full unprojected
            GHSA object. Default False to keep payloads lean.

    Returns:
        A JSON string with the same shape as ``advisory_by_cve`` (plus
        "valid_types" when advisory_type is invalid). See ``advisory_by_cve``
        for the per-advisory dict schema.
    """
    ghsa_id = ghsa_id.strip()
    if not ghsa_id.startswith("GHSA-"):
        return json.dumps({
            "result": [],
            "error": "Invalid GHSA ID format",
        })

    advisory_type = advisory_type.strip().lower()
    if advisory_type not in VALID_TYPES:
        return json.dumps({
            "result": [],
            "error": f"Invalid advisory type '{advisory_type}'",
            "valid_types": sorted(VALID_TYPES),
        })

    return _github_advisory_request({
        "ghsa_id": ghsa_id,
        "type": advisory_type,
        "per_page": 10,
    }, include_raw=include_raw)

@tool
def advisory_by_package(
    package: str,
    ecosystem: str = "",
    severity: str = "",
    version: str = "",
    per_page: int = 10,
    include_raw: bool = False,
) -> str:
    """
    Looks up GitHub Security Advisories affecting a specific package.

    Best for package ecosystems like npm, pip, composer, maven, go, rust, etc.

    Examples:
        advisory_by_package(package="django", ecosystem="pip")
        advisory_by_package(package="lodash", ecosystem="npm")
        advisory_by_package(package="symfony/http-foundation", ecosystem="composer")
        advisory_by_package(package="django", ecosystem="pip", version="4.2.0")

    Notes:
        - Uses GitHub's `affects` parameter.
        - If version is supplied, sends package@version.
        - Prefer exact package names over generic terms like "nginx" or "apache".

    Args:
        package (str):
            Package name to look up, e.g. "django", "lodash".
            Required; an empty/blank value returns an error.

        ecosystem (str, optional):
            Package ecosystem to scope the search. One of:
            "rubygems", "npm", "pip", "maven", "nuget", "composer",
            "go", "rust", "erlang", "actions", "pub", "other", "swift".
            Omit to search across all ecosystems.

        severity (str, optional):
            Filter by severity. One of:
            "unknown", "low", "medium", "high", "critical".

        version (str, optional):
            Specific package version to check, e.g. "4.2.0".
            Sent as "package@version" to GitHub's `affects` filter.

        per_page (int, optional):
            Number of results to request, clamped to [1, 100]. Default 10.

        include_raw (bool, optional):
            When True, each result also carries "raw" — the full unprojected
            GHSA object. Default False to keep payloads lean.

    Returns:
        A JSON string with the same shape as ``advisory_by_cve``:
        {
            "result": list,   # Advisory dicts, empty on error/no match
            "count":   int,    # Number of advisories returned (only on success)
            "url":     str,    # Request URL sent to the GitHub API (on success/HTTP error)
            "error":   str,    # Present only on failure: missing package name,
                                # invalid ecosystem/severity, non-200 GitHub response,
                                # or a connection failure
            "body":    str,    # Truncated response body, present only on non-200 HTTP errors
            "valid_ecosystems": list,  # Present only when "ecosystem" was invalid
            "valid_severities": list   # Present only when "severity" was invalid
        }
        See ``advisory_by_cve`` for the per-advisory dict schema.
    """
    package = package.strip()
    ecosystem = ecosystem.strip().lower()
    severity = severity.strip().lower()

    if not package:
        return json.dumps({
            "result": [],
            "error": "Package name is required",
        })

    if ecosystem and ecosystem not in VALID_ECOSYSTEMS:
        return json.dumps({
            "result": [],
            "error": f"Invalid ecosystem '{ecosystem}'",
            "valid_ecosystems": sorted(VALID_ECOSYSTEMS),
        })

    if severity and severity not in VALID_SEVERITIES:
        return json.dumps({
            "result": [],
            "error": f"Invalid severity '{severity}'",
            "valid_severities": sorted(VALID_SEVERITIES),
        })

    if not isinstance(per_page, int):
        per_page = 10

    per_page = max(1, min(per_page, 100))

    affects = f"{package}@{version.strip()}" if version.strip() else package

    params = {
        "type": "reviewed",
        "affects": affects,
        "ecosystem": ecosystem,
        "severity": severity,
        "direction": "desc",
        "sort": "published",
        "per_page": per_page,
    }

    return _github_advisory_request(params, include_raw=include_raw)

