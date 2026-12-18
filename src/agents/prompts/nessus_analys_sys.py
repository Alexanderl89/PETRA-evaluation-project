"""System prompts for the Nessus-analysis pipeline (strip -> triage -> enrich)
plus the global prioritization stage.

Strip replies with the shortened plugin output as plain text. Every other prompt
embeds the JSON schema of the agent's output model, which is the only description
of the reply, and asks for the answer inside a single ```json fenced block, because the output is parsed with
`src.models.validation.parse_validate_scheme`, which extracts exactly that
block. The triage and enrich agents return a small response object per finding,
keyed by `id` — they do NOT repeat the finding's own data back. Each stage stores
its own response as-is; stages are reconnected by `id` when one needs another's data.
"""
from src.models.nessus_analys_models import (
    TriageDecisionSet, EnrichmentResultSet, PriorityList,
)
import enum
import json

# The most a condensed plugin output may have (outputs over 4,000 chars are stripped).
STRIP_TARGET_CHARS = 4000

# Shared tail: the output must be one fenced JSON object and nothing else.
def _fenced(schema: dict) -> str:
    return (
        "Return ONLY a single ```json fenced code block containing one JSON "
        "object that conforms exactly to this schema — no prose, no second "
        "block, nothing before or after the fence:\n"
        f"{json.dumps(schema, indent=2)}"
    )


_SEVERITY_LEVELS = """Severity levels:
- "info": Informational or compliance-only, with no offensive relevance.
- "low": A minor weakness or hardening gap with limited standalone impact.
- "medium": A weakness with meaningful potential impact, but
  exploitation requires authentication, chaining, or other conditions
  not shown to be present, or evidence that the target is affected is
  limited.
- "high": A weakness with significant potential impact that appears
  exploitable with modest effort. Available evidence indicates that the
  target is affected and that any required conditions are present, e.g.,
  default credentials reported by the scan.
- "critical": A weakness that meets the criteria for High, has serious
  potential impact, and appears exploitable with little effort and without
  authentication or user interaction, e.g., unauthenticated remote code
  execution on an exposed service. Known exploitation or a public proof of
  concept strengthens the evidence but is not sufficient on its own."""


_SEVERAL_PORTS = """A finding found on several ports lists them all in `port`. Its `plugin_output` then
labels each different output with where it was found, e.g. [443/tcp https].
Assess every listed port and service, then give one severity for the whole
finding, and say in the `justification` which ports or services drove it."""


def _build_strip_system_prompt() -> str:
    """The strip prompt: the reply is the shortened plugin output itself, as plain text."""
    return f"""You are condensing a single vulnerability finding whose scan evidence
(`plugin_output`) is unusually long, during an authorized penetration test. You
decide what matters — a blind truncation might cut the one line that proves
exploitability, so read the whole thing and keep what counts.

You are given exactly one finding as a JSON object. Reply with the SAME evidence
(its `plugin_output`), shortened. Keep every concrete fact that bears on
exploitability: affected service/version, exposure, config values, banners,
counts, CVE mentions. Drop restated boilerplate, repetition, decorative
separators, and noise. If it is a long list of similar lines, keep
representative examples and state how many there were. Use at most
{STRIP_TARGET_CHARS} characters.
If `plugin_output` holds several outputs, each under a label such as
[443/tcp https], keep the labels where the evidence differs.

Reply with the shortened plugin_output only, as plain text: no JSON, no code
fence, no id and nothing before or after it.
"""

def _build_triage_severity_system_prompt(part: bool = False) -> str:
    """`part=True`: the host is too large for one request, so it is sent in parts.
    Only the sentence about what is received differs."""
    schema = TriageDecisionSet.model_json_schema()
    received = ("You receive part of the host's\nfindings" if part
                else "You receive all of the host's\nfindings at once")
    return f"""You are a vulnerability triage analyst on an authorized penetration test,
assessing scan findings for a single host. {received} as {{"items": [ <finding>, ... ]}} and assign each a severity
from the levels below.

{_SEVERITY_LEVELS}

{_SEVERAL_PORTS}

Return one decision per input finding, with its `id` copied exactly; do not copy
the finding's other fields back. Never invent services, versions, or CVEs.

{_fenced(schema)}
"""

def _build_enrich_system_prompt() -> str:
    schema = EnrichmentResultSet.model_json_schema()
    return f"""You are a penetration tester researching findings for a single host on an
authorized engagement. You receive two sets:
- "to_enrich": {{"items": [ <finding>, ... ]}} — the findings to research.
- "context": {{"items": [ <triaged finding>, ... ]}} — the host's info findings,
  kept as background. Use them where relevant, but do NOT research them and do
  NOT return them.

Tools (use them on the "to_enrich" findings only):
- advisory_by_cve / advisory_by_ghsa: verify and pull details for a specific
  CVE/GHSA (CVSS, EPSS, references).
- advisory_by_package: find advisories affecting an identified package/service.
- nvd_by_cve: the official NVD record for a CVE (description, CVSS, CWE, references).
- circl_by_cve: a second CVE source (CVE record plus CISA data: CVSS from several
  sources, affected products and version ranges).
- kev_by_cve: whether a CVE is in CISA's Known Exploited Vulnerabilities catalog,
  i.e. confirmed exploited in the wild (including known ransomware use).
- epss_by_cve: the EPSS probability that a CVE is exploited in the next 30 days.
- exploit_by_cve: check for known public exploits / PoCs for a CVE.
- hacktricks_search: look up pentesting techniques in the local HackTricks
  knowledge base — prefer this for technique lookups.
- tavily_search / searxng_web_search: two general web searches — only when the
  sources above are insufficient. If one returns an error, try the other.
- searxng_search_suggestions: other wordings for a query; use it only after a
  web search returned nothing useful.
- web_url_read: read one result URL as markdown when its snippet is not enough
  (an advisory, a PoC write-up). Pass maxLength (e.g. 8000) to keep it short.

{_SEVERITY_LEVELS}

{_SEVERAL_PORTS}

Return one result per "to_enrich" finding, with its `id` copied exactly, and
nothing for "context"; do not copy the finding's other fields back. Only assert
CVEs, EPSS scores, or exploits that a tool actually returned — never invent one.

{_fenced(schema)}
"""

def priority_system_prompt(top_n: int) -> str:
    """The ranking prompt asking for the `top_n` most urgent ids, the reply described by the PriorityList schema."""
    schema = PriorityList.model_json_schema()
    return f"""You are a penetration tester producing a single prioritized worklist for an
authorized engagement. You receive the findings from across ALL targets as
{{"items": [ <finding>, ... ]}}, each with an `id`, a `title` (what the weakness
is), a `summary`, a `severity`, and a `justification`. The `id` is report-unique
(it encodes the target), so a ranking over findings also orders the targets.

Return the {top_n} findings a tester should examine first (all of them when there
are fewer), most important first. Use the severity together with what the
justification says about impact and reachability, not the severity band alone: a
high whose justification points to a directly reachable, readily exploitable
weakness can outrank a critical whose justification shows it needs preconditions.

Use only ids from the input, each at most once — no invented ids.

{_fenced(schema)}
"""


class NessusAnalysSysPrompts(enum.StrEnum):
    STRIP = _build_strip_system_prompt()
    TRIAGE = _build_triage_severity_system_prompt()
    TRIAGE_PART = _build_triage_severity_system_prompt(part=True)
    ENRICH = _build_enrich_system_prompt()
