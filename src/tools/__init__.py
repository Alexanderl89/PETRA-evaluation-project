from enum import Enum
from typing import Any, Dict, List
import os
import logging

import requests
from dotenv import load_dotenv
from langchain_mcp_adapters.client import MultiServerMCPClient

from src.redaction import redact, register_secret
from .hacktricks import HACKTRICKS_PATH, hacktricks_search
from .exploit_db import EXPLOITDB_API_URL, exploit_by_cve
from .github_advisory import advisory_by_cve, advisory_by_ghsa, advisory_by_package
from .nvd import NVD_DICT_URL, nvd_by_cve
from .kev import KEV_API_URL, kev_by_cve
from .epss import EPSS_PATH, epss_by_cve
from .circl import circl_by_cve

load_dotenv()
logger = logging.getLogger("APP")

SEARXNG_URL = os.getenv("SEARXNG_URL", "http://localhost:8673").rstrip("/")
SEARXNG_MCP_URL = os.getenv("SEARXNG_MCP_URL", "http://localhost:8674").rstrip("/")


class ToolName(str, Enum):
    ADVISORY_CVE = "advisory_by_cve"
    ADVISORY_GHSA = "advisory_by_ghsa"
    ADVISORY_PACKAGE = "advisory_by_package"
    EXPLOIT_BY_CVE = "exploit_by_cve"
    HACKTRICKS_SEARCH = "hacktricks_search"
    TAVILY_SEARCH = "tavily_search"
    NVD_BY_CVE = "nvd_by_cve"
    KEV_BY_CVE = "kev_by_cve"
    EPSS_BY_CVE = "epss_by_cve"
    CIRCL_BY_CVE = "circl_by_cve"
    SEARXNG_WEB_SEARCH = "searxng_web_search"
    SEARXNG_SUGGESTIONS = "searxng_search_suggestions"
    WEB_URL_READ = "web_url_read"


class ToolRegistry:
    # The one table: ToolName -> tool object. Local tools now; MCP tools added by load().
    _TOOLS = {
        ToolName.ADVISORY_CVE: advisory_by_cve,
        ToolName.ADVISORY_GHSA: advisory_by_ghsa,
        ToolName.ADVISORY_PACKAGE: advisory_by_package,
        ToolName.EXPLOIT_BY_CVE: exploit_by_cve,
        ToolName.HACKTRICKS_SEARCH: hacktricks_search,
        ToolName.NVD_BY_CVE: nvd_by_cve,
        ToolName.KEV_BY_CVE: kev_by_cve,
        ToolName.EPSS_BY_CVE: epss_by_cve,
        ToolName.CIRCL_BY_CVE: circl_by_cve,
    }

    @classmethod
    async def load(cls):
        """Fetch MCP-server tools once at startup and add them to the table.
        Add another MCP server as another entry in `servers`."""
        register_secret(os.getenv("TAVILY_API_KEY", ""))  # the key is part of the URL below
        register_secret(os.getenv("GITHUB_TOKEN", ""))
        register_secret(os.getenv("CIRCL_API_KEY", ""))
        servers: Dict[str, Any] = {
            "tavily": {"transport": "streamable_http",
                       "url": f"https://mcp.tavily.com/mcp/?tavilyApiKey={os.getenv('TAVILY_API_KEY', '')}"},
            "searxng": {"transport": "streamable_http", "url": f"{SEARXNG_MCP_URL}/mcp"},
        }
        names = {t.value for t in ToolName}
        client = MultiServerMCPClient(servers)
        for server in servers:  # one at a time, so a server that is down does not take the others' tools with it
            try:
                for t in await client.get_tools(server_name=server):
                    if t.name in names:
                        cls._TOOLS[ToolName(t.name)] = t
            except Exception as exc:
                logger.warning(f"Could not load MCP tools from {server}: {redact(str(exc))}", extra={"markup": False})

    @classmethod
    def resolve(cls, tools: List[ToolName]) -> list:
        return [cls._TOOLS[t] for t in tools if t in cls._TOOLS]


async def load_tools():
    """Load MCP-server tools into the registry. Call once at startup."""
    await ToolRegistry.load()


def resolve_tools(tools: List[ToolName] = []) -> list:
    return ToolRegistry.resolve(tools)


def _reachable(url: str) -> bool:
    try:
        return requests.get(url, timeout=3).status_code < 500
    except requests.RequestException:
        return False


def tool_problems() -> List[str]:
    """Tool backends that are missing. A run continues, but those tools return errors.
    CIRCL is an online API and is not checked here."""
    problems = []
    if not HACKTRICKS_PATH.is_dir():
        problems.append(f"HackTricks data not found at {HACKTRICKS_PATH}. Run ./setup.sh.")
    if not EPSS_PATH.is_file():
        problems.append(f"EPSS data not found at {EPSS_PATH}. Run ./setup.sh.")
    # name -> (base URL, path that answers when the service is up)
    local_services = {
        "exploit-db": (EXPLOITDB_API_URL, "/cves/CVE-2021-44228"),
        "NVD mirror": (NVD_DICT_URL, "/cves/CVE-2021-44228"),
        "KEV mirror": (KEV_API_URL, "/cves/CVE-2021-44228"),
        "SearXNG": (SEARXNG_URL, "/healthz"),
        "mcp-searxng": (SEARXNG_MCP_URL, "/health"),
    }
    for name, (base, path) in local_services.items():
        if not _reachable(base + path):
            problems.append(f"{name} is not reachable at {base}. Run ./setup.sh.")
    if not os.getenv("GITHUB_TOKEN"):
        problems.append("GITHUB_TOKEN is not set, so GitHub may rate-limit advisory lookups.")
    return problems
