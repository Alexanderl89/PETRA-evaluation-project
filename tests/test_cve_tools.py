"""Offline tests for the CVE lookup tools (NVD, KEV, EPSS, CIRCL) and loading the MCP tools."""
import asyncio
import gzip
import json
from types import SimpleNamespace

import pytest
import requests

import src.tools as tools
from src.tools import circl, cve_lookup_common, epss, kev, nvd


def fake_get(monkeypatch, status=200, body=None, seen=None):
    def get(url, headers=None, params=None, timeout=None):
        if seen is not None:
            seen.update(url=url, headers=headers or {}, params=params or {})
        return SimpleNamespace(status_code=status, url=url, json=lambda: body)
    monkeypatch.setattr(cve_lookup_common.requests, "get", get)


def call(tool, **args) -> dict:
    return json.loads(tool.invoke(args))


@pytest.mark.parametrize("tool", [nvd.nvd_by_cve, kev.kev_by_cve, epss.epss_by_cve, circl.circl_by_cve])
def test_cve_tools_reject_a_non_cve_id(tool):
    assert "Invalid CVE ID" in call(tool, cve_id="GHSA-1234")["error"]


@pytest.mark.parametrize("tool,source", [(nvd.nvd_by_cve, "NVD mirror"), (kev.kev_by_cve, "KEV mirror"),
                                         (circl.circl_by_cve, "CIRCL")])
def test_unreachable_source_is_reported_as_an_error(monkeypatch, tool, source):
    def refused(*args, **kwargs):
        raise requests.ConnectionError("refused")
    monkeypatch.setattr(cve_lookup_common.requests, "get", refused)
    assert source in call(tool, cve_id="CVE-2021-44228")["error"]


def test_server_error_is_reported_with_its_status(monkeypatch):
    fake_get(monkeypatch, status=503)
    assert "returned 503" in call(nvd.nvd_by_cve, cve_id="CVE-2021-44228")["error"]


def test_nvd_drops_cpe_lists_and_cuts_long_lists(monkeypatch):
    body = {"CveID": "CVE-2021-44228",
            "Nvds": [{"Descriptions": [{"Lang": "en", "Value": "Log4Shell"}],
                      "Cpes": [{"URI": "cpe:/a:x"}] * 50,
                      "References": [{"Link": f"https://e/{i}"} for i in range(40)]}]}
    seen = {}
    fake_get(monkeypatch, body=body, seen=seen)
    out = call(nvd.nvd_by_cve, cve_id="cve-2021-44228")
    assert seen["url"].endswith("/cves/CVE-2021-44228")
    entry = out["result"]["Nvds"][0]
    assert out["found"] and "Cpes" not in entry
    assert len(entry["References"]) == cve_lookup_common.MAX_LIST_ITEMS + 1
    assert entry["References"][-1] == "... 25 more"


def test_nvd_without_a_record_is_not_found(monkeypatch):
    fake_get(monkeypatch, status=404)
    assert call(nvd.nvd_by_cve, cve_id="CVE-2099-0001") == {"result": {}, "found": False, "cve_id": "CVE-2099-0001"}


@pytest.mark.parametrize("body,in_kev", [
    ({"cisa": [{"cveID": "CVE-2021-44228", "knownRansomwareCampaignUse": "Known"}], "vulncheck": []}, True),
    ({"cisa": [], "vulncheck": []}, False),
])
def test_kev_reports_whether_the_cve_is_listed(monkeypatch, body, in_kev):
    fake_get(monkeypatch, body=body)
    out = call(kev.kev_by_cve, cve_id="CVE-2021-44228")
    assert out["in_kev"] is in_kev and len(out["result"]) == int(in_kev)


@pytest.fixture
def epss_file(tmp_path, monkeypatch):
    path = tmp_path / "epss_scores.csv.gz"
    with gzip.open(path, "wt") as f:
        f.write("#model_version:v2025.03.14,score_date:2026-11-24T00:00:00Z\n"
                "cve,epss,percentile\nCVE-2021-44228,0.94358,0.99957\n")
    monkeypatch.setattr(epss, "EPSS_PATH", path)
    epss._load_scores.cache_clear()
    yield path
    epss._load_scores.cache_clear()


def test_epss_returns_score_percentile_and_snapshot_date(epss_file):
    out = call(epss.epss_by_cve, cve_id="cve-2021-44228")
    assert out == {"epss": 0.94358, "percentile": 0.99957, "score_date": "2026-11-24T00:00:00Z",
                   "found": True, "cve_id": "CVE-2021-44228"}


def test_epss_unknown_cve_is_not_found(epss_file):
    out = call(epss.epss_by_cve, cve_id="CVE-2099-0001")
    assert out["found"] is False and out["score_date"] == "2026-11-24T00:00:00Z"


def test_epss_without_data_points_to_setup(tmp_path, monkeypatch):
    monkeypatch.setattr(epss, "EPSS_PATH", tmp_path / "missing.csv.gz")
    assert "setup.sh" in call(epss.epss_by_cve, cve_id="CVE-2021-44228")["error"]


CVE5 = {
    "cveMetadata": {"cveId": "CVE-2021-44228", "datePublished": "2021-12-10", "assignerShortName": "apache"},
    "containers": {
        "cna": {"title": "Log4Shell",
                "descriptions": [{"lang": "en", "value": "JNDI features do not protect against ..."}],
                "problemTypes": [{"descriptions": [{"type": "CWE", "cweId": "CWE-502", "description": "CWE-502 ..."}]}],
                "affected": [{"vendor": "Apache", "product": "Log4j2", "defaultStatus": "unaffected",
                              "versions": [{"version": "2.0-beta9", "status": "affected", "lessThan": "2.15.0",
                                            "changes": [{"at": "2.3.1", "status": "unaffected"}]}]}],
                "references": [{"url": "https://logging.apache.org/log4j/2.x/security.html"}],
                "metrics": [{"other": {"type": "unknown"}}]},
        "adp": [{"providerMetadata": {"shortName": "CISA-ADP"},
                 "metrics": [{"cvssV3_1": {"baseScore": 10, "baseSeverity": "CRITICAL",
                                           "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"}}]}],
    },
}


def test_circl_summarizes_the_cve_record(monkeypatch):
    monkeypatch.delenv("CIRCL_API_KEY", raising=False)
    seen = {}
    fake_get(monkeypatch, body=CVE5, seen=seen)
    out = call(circl.circl_by_cve, cve_id="CVE-2021-44228")
    assert seen["url"].endswith("/vulnerability/CVE-2021-44228") and "X-API-KEY" not in seen["headers"]
    result = out["result"]
    assert out["found"] and result["title"] == "Log4Shell" and result["cwe"] == ["CWE-502"]
    assert result["cvss"] == [{"type": "cvssV3_1", "baseScore": 10, "baseSeverity": "CRITICAL",
                               "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", "source": "CISA-ADP"}]
    assert result["affected"] == [{"vendor": "Apache", "product": "Log4j2",
                                   "versions": [{"version": "2.0-beta9", "status": "affected", "lessThan": "2.15.0"}]}]


def test_circl_sends_the_api_key_when_set(monkeypatch):
    monkeypatch.setenv("CIRCL_API_KEY", "test-key")
    seen = {}
    fake_get(monkeypatch, body=CVE5, seen=seen)
    call(circl.circl_by_cve, cve_id="CVE-2021-44228")
    assert seen["headers"]["X-API-KEY"] == "test-key"


MCP_TOOLS = {tools.ToolName.TAVILY_SEARCH, tools.ToolName.SEARXNG_WEB_SEARCH,
             tools.ToolName.SEARXNG_SUGGESTIONS, tools.ToolName.WEB_URL_READ}


def test_every_tool_name_resolves_to_a_local_tool_except_the_mcp_ones():
    names = [t for t in tools.ToolName if t not in MCP_TOOLS]
    assert [t.name for t in tools.resolve_tools(names)] == [t.value for t in names]


def test_a_server_that_is_down_does_not_drop_the_other_servers_tools(monkeypatch):
    class FakeClient:
        """Tavily is down; mcp-searxng answers with its four tools."""
        def __init__(self, servers):
            assert set(servers) == {"tavily", "searxng"}

        async def get_tools(self, server_name):
            if server_name == "tavily":
                raise ConnectionError("down")
            return [SimpleNamespace(name=n) for n in
                    ("searxng_web_search", "searxng_search_suggestions", "searxng_instance_info", "web_url_read")]

    monkeypatch.setattr(tools, "MultiServerMCPClient", FakeClient)
    monkeypatch.setattr(tools.ToolRegistry, "_TOOLS", dict(tools.ToolRegistry._TOOLS))
    asyncio.run(tools.load_tools())
    loaded = [t.name for t in tools.resolve_tools(list(MCP_TOOLS))]
    assert sorted(loaded) == ["searxng_search_suggestions", "searxng_web_search", "web_url_read"]
