"""Small helpers shared by the CVE lookup tools (NVD, KEV, CIRCL)."""
from typing import Any, Optional, Tuple

import requests

MAX_LIST_ITEMS = 15     # longer lists (references, affected versions) are cut to this
MAX_TEXT_CHARS = 2000   # longer strings are cut to this


def normalize_cve(cve_id: str) -> Optional[str]:
    """Upper-cased CVE id, or None if it is not a CVE id."""
    cve_id = (cve_id or "").strip().upper()
    return cve_id if cve_id.startswith("CVE-") else None


def get_json(url: str, source: str, headers: Optional[dict] = None,
             params: Optional[dict] = None, timeout: int = 20) -> Tuple[Any, Optional[dict]]:
    """GET a JSON document. Returns (data, None), or (None, error dict) on failure.
    A 404 returns ({}, None): the source simply has no record."""
    try:
        response = requests.get(url, headers=headers, params=params, timeout=timeout)
    except requests.RequestException as exc:
        return None, {"result": [], "error": f"Connection failure to {source}: {exc}"}
    if response.status_code == 404:
        return {}, None
    if response.status_code != 200:
        return None, {"result": [], "error": f"{source} returned {response.status_code}", "url": response.url}
    try:
        return response.json(), None
    except ValueError:
        return None, {"result": [], "error": f"{source} returned invalid JSON", "url": response.url}


def trim(value: Any, drop_keys: Tuple[str, ...] = ()) -> Any:
    """Shrink a JSON value for the model: drop keys containing any of `drop_keys`
    (case-insensitive), cut long lists and strings, and remove empty values."""
    if isinstance(value, dict):
        out = {}
        for key, item in value.items():
            if any(d in key.lower() for d in drop_keys):
                continue
            item = trim(item, drop_keys)
            if item not in (None, "", [], {}):
                out[key] = item
        return out
    if isinstance(value, list):
        items = [trim(v, drop_keys) for v in value[:MAX_LIST_ITEMS]]
        items = [v for v in items if v not in (None, "", [], {})]
        if len(value) > MAX_LIST_ITEMS:
            items.append(f"... {len(value) - MAX_LIST_ITEMS} more")
        return items
    if isinstance(value, str) and len(value) > MAX_TEXT_CHARS:
        return value[:MAX_TEXT_CHARS] + " ..."
    return value
