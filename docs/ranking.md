# The ranking

How one model ranks the enriched findings of all targets into one priority list (Section 4.3 of the paper).

Code: `src/ranking.py`, called from `run_models` in `src/cli/commands/nessus_analys.py`. The prompt is `priority_system_prompt` in `src/agents/prompts/nessus_analys_sys.py`, and the reply check is `check_top_reply` in `src/models/validation/validation.py`.

## When it runs

It runs once per model, after that model's targets, and only when:
- `-p` is given and no ranking is saved yet, or `--rerank` or `--force` is given (`ranking_due`), **and**
- every target of that model is `complete`. Otherwise it's skipped with "Skipping ranking: N target(s) did not finish."

With `-p` and a ranking already saved, it isn't redone ("use --rerank to rank again"). `--rerank` and `--force` delete the old ranking log and trace first.

## Input

- Every finding in `enriched` with a severity other than info, from all targets of the model.
- Each one is reduced to its triage view (`TriageDecision`): `id`, `title`, `summary`, `severity`, `justification`. Enrichments and PoC links are left out, to keep requests small.
- Nothing above info: nothing is ranked and nothing is saved.

## How it ranks: `_top_findings`

The ranking is the top `TOP_N` (10) findings. Changing `TOP_N` in `src/ranking.py` also changes how many the prompt asks for. When everything doesn't fit in one request, it works in rounds.

1. **Split:** `split_by_budget` cuts the findings, in their current order, into groups of at most `WHOLE_SHARE` (45%) of the context and at most 150 findings (`MAX_PART_FINDINGS`).
2. **Rank each group:** one request per group (`_rank`) returns the group's top 10 ids in priority order (all of them when the group has 10 or fewer).
3. **Done?** When the kept findings are 10 or fewer, there was only one group, so this is the result.
4. **Otherwise, combine and repeat:** the kept findings go into the next round **in their original order** (report and target order), not group by group. If the first group's findings always came first, a model that repeats its input order would favour them.
5. **Guard:** if there are several groups but none has more than 10 findings, every group would keep everything and the rounds would never end. It stops with a warning, and no ranking is saved.

When everything fits one request, it's simply one request.

**Example** (`TOP_N` 10, room for 150 per request): 1,616 findings → round 1: 11 groups (10 × 150 + 116) → keep 11 × 10 = 110 → round 2: one group of 110 → its top 10 is the ranking.

When there are several groups, the terminal and the log show e.g. `Ranking round 1: 1616 findings in 11 groups: 150 + 150 + … + 116`.

## One request: `_rank`

- **System prompt** `priority_system_prompt(TOP_N)`: the task, "Return the 10 findings a tester should examine first (all of them when there are fewer), most important first", "only ids from the input, each at most once", and the `PriorityList` JSON schema. The reply is `{"items": [{"id": ...}, ...]}`, most important first.
- **Input:** the group as a `TriageDecisionSet` (indented JSON).
- **Check** (`check_top_reply`): ids that aren't in the input and repeats of an id are dropped (logged at debug level). The reply is accepted when at least `min(TOP_N, group size)` ids are left. Those first ids, in the reply's order, are kept, and any extra ids are ignored.
- **Retries:** up to `RETRY_LIMIT` (5). Each retry sends the group again with feedback: how many usable ids the reply had and how many are needed, which ids weren't in the input or were repeated, and "Return exactly N different ids from the input, most important first." The earlier reply isn't sent, so the model writes a new top list. Repeated feedback gets "This is retry N…".
- **Summarizer:** created once per group, so retries reuse a shortened request (only when the group is over 45% of the context).

## Result

- **Saved only when every group of every round succeeds:** `<project>/<model>/priority_list_state.json` (`SavedRanking`), with `items` (the ranked ids) and `ranked_from` (how many findings it chose from).
- **If any group fails,** nothing is saved, and an older ranking stays as it was.
- **Log and trace:** `priority_list.log` and `priority_list_trace.jsonl` in the model folder.
- **The report** shows the ranking on the model page as "top 10 of N", or "N ranked" when it holds every finding. A warning appears when the ranking is missing findings that are now rated above info, for example because it was made before every target finished.

## Known limits

- **A failed group fails the ranking.** A group that gives no reply with enough usable ids in 6 tries fails, and with it the whole ranking.
- **Groups see only their own findings.** A finding just outside a group's top 10 is dropped, even if it would rank higher than the top of another group. This only matters when a round has several groups.
- **The ranking isn't updated by itself.** A ranking made before targets were rerun stays until `--rerank`.
