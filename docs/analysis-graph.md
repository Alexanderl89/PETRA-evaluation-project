# The per-target analysis graph

How one target (host) is analysed by one model: strip, triage, enrich (Section 4.2 of the paper).

Code: `src/graphs/analyse_graph.py` (the graph), `src/agents/validated_agent.py` (the retry loop), `src/context_budget/split.py` (splitting), `src/agents/middlewares/` (summarizer and tool-output control) and `start_nessus_analysis` in `src/cli/commands/nessus_analys.py` (running targets).

## Overview

```
resume ─► strip_agent ─► triage_agent ─► enrich_agent ─► completed_graph
   │            │               │                │
   └ ends when complete,        └ any stage ends the run for this target when it fails;
     or has no findings           the target is saved as failed and resumes there next time
```

- **One graph per target.** `start_nessus_analysis` runs every target that isn't complete, as many at a time as the model has parallel slots (`ModelRegistry().parallel_slots()`).
- **Per model.** Each model has its own folder, `<project>/<model>/<host>/`, with `nessus_analysis_state.json`, `nessus_analysis.log` and `nessus_analysis_trace.jsonl`.
- **Saved after every step.** `_save` writes the state and refreshes the report page, so the report updates live.

## State (`NessusAnalysState`)

| Field | Set by | Holds |
|---|---|---|
| `findings` | start | The target's findings from `to_finding` (see `parsing-and-grouping.md`). Never changed. |
| `stripped_findings` | strip | The same findings, with long `plugin_output`s shortened. |
| `triage` | triage | One `TriageDecision` per finding: `id`, `title`, `summary`, `severity`, `justification`. |
| `enriched` | enrich | One `EnrichmentResult` per finding rated above info: the triage fields plus `enrichments` and `poc_links`. |
| `next_node` | every stage | Where to continue: `strip_agent`, `triage_agent`, `enrich_agent`, `completed_graph` or `complete`. |
| `failed_stage`, `failed_error` | on failure | Where and why it stopped. Cleared when the target starts again. |

`load_or_init` loads the saved state, or starts a new one at strip. With `--force`, the saved state is ignored.

## Budgets

All budgets are shares of the current model's context (`context_share`). Tokens are estimated at 1.7 characters per token.

| Constant | Value | Use |
|---|---|---|
| `MAX_STRIP_CHARS` | 4,000 chars | Strip shortens `plugin_output` above this. |
| `STRIP_SHARE` | 25% | A strip request above this is shortened by the summarizer first. |
| `WHOLE_SHARE` | 45% | Triage or enrich sends everything in one request when it fits this. |
| `TRIAGE_PART_SHARE` | 45% | Size of one triage part. |
| `ENRICH_PART_SHARE` | 25% | Size of one enrich part, leaving room for tool output. |
| `MAX_PART_FINDINGS` | 150 | The most findings in one triage, enrich or ranking request. |

## resume

- No host: ends.
- No findings: saved as `complete`.
- Already `complete`: ends.
- Otherwise: clears `failed_stage` and `failed_error`, saves, and goes to `next_node`.

## strip_agent

**Purpose:** shorten each `plugin_output` over `MAX_STRIP_CHARS`, one finding at a time, so triage and enrich get compact evidence.

1. Findings already in `stripped_findings` are kept, so a restart only strips the rest. Findings at or under 4,000 characters pass through unchanged.
2. **One request per long finding** (`_strip_output`), with the `STRIP` system prompt and the whole finding as indented JSON. The reply is plain text, at most 4,000 characters. One surrounding code fence is removed (`_string_plain_reply`). The text replaces `plugin_output`, and the id and every other field stay the same.
3. **Retries:** an empty reply, or one cut off by the output limit (`finish_reason == "length"`), is retried, up to `STRIP_TRIES` (3) tries in all. Each retry sends the finding again plus a note. When the note repeats, `vary_repeated_feedback` adds "This is retry N…".
4. **Summarizer:** each strip request has a summarizer with `question_share=STRIP_SHARE`. It is created once per finding, so retries reuse its result. See [Summarizer](#summarizer).
5. **Saved after each finding,** with `next_node` still at strip, so a partial list never reaches triage.
6. **Failure:** after 3 tries without a usable reply, `StripFailed` is raised and the target fails at strip. The original output is still in `findings`.

## triage_agent

**Purpose:** give every finding a severity (critical, high, medium, low or info), with a title, summary and justification.

1. Only findings without a decision are sent (`remaining`).
2. **One request or parts:**
   - All of `remaining` goes in one request when it has at most 150 findings **and** fits `WHOLE_SHARE`. When that's every finding of the host, the `TRIAGE` prompt is used.
   - Otherwise `_parts` sorts the findings by their lowest port (`_port_key`) and splits them with `split_by_budget`: at most `TRIAGE_PART_SHARE` and 150 findings per part. These use the `TRIAGE_PART` prompt, which says the model sees part of the host. The log, and the terminal when there are several parts, shows e.g. `Triage on host: 383/383 findings left in 3 parts: 150 + 150 + 83`.
3. **Each request** goes through `invoke_until_valid` with the schema `TriageDecisionSet`.
4. **Several parts:** the decisions are saved after each part, so a restart only sends what's left.
5. **Failure:** if a part can't be completed, the target stops at triage and resumes there next time.

## enrich_agent

**Purpose:** research the findings triage rated above info with tools, and adjust their severity with what was found.

1. **Split by triage severity:**
   - `info`: context only, not researched. Each one is sent with `CONTEXT_FIELDS` only (`id`, `port`, `protocol`, `svc_name`, `title`, `summary`, `severity`, `justification`), about 400 tokens each.
   - Everything else is enriched with the full stripped finding.
   - Nothing above info: saves an empty `enriched` list and completes.
2. **One request or parts:**
   - One request with all the context when the remaining findings are at most 150 and the whole payload fits `WHOLE_SHARE`.
   - Otherwise `_parts` splits by `ENRICH_PART_SHARE` and 150 findings, sorted by port. Each part gets only the context findings that share one of its ports, and each context finding's cost is counted once per part.
3. **Payload:** `{"context": {"items": [...]}, "to_enrich": {"items": [...]}}`, with the `ENRICH` prompt and the schema `EnrichmentResultSet`.
4. **Tools:** CVE and GHSA advisories, package advisories, NVD, CIRCL, CISA KEV, EPSS, exploits by CVE, HackTricks search, Tavily search, and through mcp-searxng (a container next to SearXNG): web search, query suggestions and reading a URL as markdown (`web_url_read`, which blocks private addresses).
5. **Middleware, in order:**
   - the summarizer
   - `tool_ctx_control`, which summarizes tool output when the conversation passes 40% of the context
   - `tool_trace`, which is innermost so it records raw tool output before it's summarized, and turns a failing tool into a reply instead of a crash
6. **Several parts:** saved after each part. **Failure:** stops at enrich and resumes there.

## completed_graph

Sets `next_node` to `complete` and saves.

## The retry loop: `invoke_until_valid`

Used by triage and enrich (ranking has its own loop; see `ranking.md`).

1. Send the payload, and parse the reply with `check_partial_reply`. JSON that was cut off still yields its complete items.
2. Valid items for pending ids are accepted. The loop then asks again only for the ids still missing, with feedback on what was wrong (schema errors, unknown or duplicate ids, missing ids). It reuses the original payload plus that feedback.
3. It returns when every id has a valid item, in input order.
4. It counts retries in a row without a new accepted item, and gives up after `STALL_LIMIT` (3). A retry that accepts something resets the count.
5. Repeated feedback gets the "This is retry N…" line, so no request is sent twice word for word.

## Summarizer

`CustomSummaryMiddleware` (`src/agents/middlewares/summary_mw.py`), created with `CustomMW.summarization`. It runs before every model call of an agent and does two jobs.

**A first message that's too large** (over `question_share` of the context: 45% by default, 25% for strip):
- It splits the text into parts. Each part is at most half of `max_question_tokens`, and leaves room for an equally large reply.
- It shortens each part once with its own request. That request uses the agent's prompt as a guide but asks for plain text.
- It repeats in rounds until the text fits.
- An empty or cut-off part reply is never used: the part is split in two and both halves are shortened. Below 200 tokens it raises.
- A round that doesn't get shorter raises. The target then fails with the real cause, instead of sending a request that can't fit.
- The result is cached in the middleware, so retries reuse it.

**A long conversation** (over 70% of the context, e.g. many tool calls in enrich): older messages are summarized into the first message, and the newest turn is kept.

## Failures and resuming

- **A stage gives up:** the graph ends, and `_mark_failed` saves `failed_stage` and `failed_error`. The report shows the target as failed. The next run resumes at that stage with everything already saved.
- **Lost connection to the server:** `with_reconnect` checks every 30 s for up to 5 minutes, then resends. If the server stays gone, the whole run stops, and a rerun resumes it.
- **Request timeout:** 1 hour (`REQUEST_TIMEOUT_S`). It fails the target.

## Known limits

- **Strip can loop.** On long, repetitive outputs, such as an open-port list of several hundred ports (see `parsing-and-grouping.md`), some models repeat the list in their reasoning until the context is full, since reasoning has no limit.
- **One finding too large for one request.** If a single finding is still over 45% of the context after strip, the summarizer shortens the whole request, and ids can be lost. The retry loop then asks for them again.
- **A missing item costs a whole request.** Models sometimes leave out one id (e.g. 29 of 30). The retry asks only for that one, but it repeats the whole payload.
