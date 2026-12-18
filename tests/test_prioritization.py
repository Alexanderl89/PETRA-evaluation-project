"""Tests for the cross-target prioritization stage.

Prioritization is no longer a graph; it is ``run_prioritization`` in
src/ranking.py. It gathers the non-'info' enriched findings
across every analysed target and asks the agent for its TOP_N most urgent ids
(``{"items": [{"id": ...}, ...]}``, most important first — the list position is
the rank). Ids not in the input and repeats are dropped; the reply is accepted when
TOP_N usable ids (or every id of a smaller group) remain, in the agent's order.
Findings that do not fit in one request are ranked in groups; their tops are combined
and ranked again until TOP_N or fewer are left. On failure it retries, wiping the
message box each time, and gives up after ``RETRY_LIMIT`` retries. ``invoke_agent`` is mocked.
"""
import json
import logging
from types import SimpleNamespace

import pytest

from src.models.nessus_analys_models import (
    NessusAnalysState, EnrichmentResult, PriorityList, TriageDecision,
)
import src.ranking as ranking
from src.agents.prompts import priority_system_prompt
from src.context_budget import payload_tokens
from src.trace_sink import trace_fields

logger = logging.getLogger("TEST-PRIORITIZATION")
logger.setLevel(logging.DEBUG)


def _ranking_reply(ids):
    """Shape an invoke_agent return carrying a PriorityList reply: the ids in order."""
    content = json.dumps({"items": [{"id": fid} for fid in ids]})
    return {"messages": [SimpleNamespace(content=content)]}


class FakeAgent:
    """Stand-in for invoke_agent: returns canned replies in order (repeating the
    last one once exhausted) and records how many times it was called."""

    def __init__(self, *replies):
        self.replies = list(replies)
        self.calls = 0

    async def __call__(self, *args, **kwargs):
        reply = self.replies[min(self.calls, len(self.replies) - 1)]
        self.calls += 1
        return reply


@pytest.fixture
def targets(app_config, tmp_path):
    """Two analysed targets: one info finding (dropped), one high, one critical."""
    app_config()
    t1 = NessusAnalysState(host="10.0.0.1", enriched=[
        EnrichmentResult(id="0", severity="info", justification="j", title="t0", summary="s0"),
        EnrichmentResult(id="1", severity="high", justification="j", title="t1", summary="s1"),
    ])
    t2 = NessusAnalysState(host="10.0.0.2", enriched=[
        EnrichmentResult(id="2", severity="critical", justification="j", title="t2", summary="s2"),
    ])
    return [t1, t2]


async def test_ranks_non_info_findings_across_targets(targets, tmp_path, monkeypatch):
    # The agent orders "2" ahead of "1"; that order must be preserved as the ranking.
    fake = FakeAgent(_ranking_reply(["2", "1"]))
    monkeypatch.setattr(ranking, "invoke_agent", fake)

    result = await ranking.run_prioritization(targets)

    assert fake.calls == 1
    assert isinstance(result, PriorityList)
    # info finding "0" dropped; the agent's order is kept (position = rank).
    assert [e.id for e in result.items] == ["2", "1"]
    # the priority order is persisted as a run-level artifact for the report.
    assert (tmp_path / "output" / "priority_list_state.json").exists()


async def test_returns_none_when_everything_is_info(app_config, tmp_path, monkeypatch):
    app_config()
    state = NessusAnalysState(host="10.0.0.1", enriched=[
        EnrichmentResult(id="0", severity="info", justification="j", title="t0", summary="s0"),
    ])
    fake = FakeAgent(_ranking_reply([]))
    monkeypatch.setattr(ranking, "invoke_agent", fake)

    result = await ranking.run_prioritization([state])

    assert result is None
    assert fake.calls == 0        # nothing to prioritize -> the agent is never called


async def test_gives_up_after_retry_limit(targets, monkeypatch):
    # A reply missing id "2" fails id-completeness every time.
    fake = FakeAgent(_ranking_reply(["1"]))
    monkeypatch.setattr(ranking, "invoke_agent", fake)

    result = await ranking.run_prioritization(targets)

    assert result is None
    # one initial attempt plus RETRY_LIMIT retries before giving up.
    assert fake.calls == ranking.RETRY_LIMIT + 1


async def test_retries_then_succeeds(targets, monkeypatch):
    bad = _ranking_reply(["1"])          # missing "2"
    good = _ranking_reply(["1", "2"])
    fake = FakeAgent(bad, good)
    monkeypatch.setattr(ranking, "invoke_agent", fake)

    result = await ranking.run_prioritization(targets)

    assert isinstance(result, PriorityList)
    assert fake.calls == 2
    assert [e.id for e in result.items] == ["1", "2"]


ONE_OF_2 = "Your reply had 1 usable ids; 2 are needed.\n"
ASK_AGAIN = "Return exactly 2 different ids from the input, most important first."


@pytest.mark.parametrize("reply, feedback", [
    ("not json", "Your reply must be a single JSON object with a list under `items`."),
    ('{"title": "PriorityList"}', "Your reply must be a JSON object with a list under `items`."),
    ('{"items": [{"id": "1"}]}', ONE_OF_2 + ASK_AGAIN),
    ('{"items": [{"id": "1"}, {"id": 2}]}',
     '# Schema errors\n{\n  "2": "id: Input should be a valid string"\n}\n\n' + ONE_OF_2 + ASK_AGAIN),
    ('{"items": [{"id": "1"}, {"id": "1"}, {"id": "9"}]}',
     ONE_OF_2 + "These ids are not in the input: 9.\nThese ids appeared more than once: 1.\n" + ASK_AGAIN),
])
async def test_first_retry_sends_the_input_and_the_feedback(targets, monkeypatch, reply, feedback):
    sent = []

    async def ranking_agent(messages, **_):
        sent.append([m.content for m in messages])
        return {"messages": [SimpleNamespace(content=reply)]} if len(sent) == 1 else _ranking_reply(["2", "1"])

    monkeypatch.setattr(ranking, "invoke_agent", ranking_agent)
    result = await ranking.run_prioritization(targets)
    assert [e.id for e in result.items] == ["2", "1"]
    assert sent[1] == [*sent[0], feedback]


# ---------------------------------------------------------------------------
# Groups, combining them and the top 50
# ---------------------------------------------------------------------------

@pytest.fixture(autouse=True)
def top_50(monkeypatch):
    """These tests use a top 50, so their numbers stay the same when the real TOP_N changes."""
    monkeypatch.setattr(ranking, "TOP_N", 50)


def finding(number: int, severity: str = "high") -> EnrichmentResult:
    """A finding whose size does not depend on its number."""
    return EnrichmentResult(id=f"V{number:04}", severity=severity, justification="j", title="t", summary="s")


def importance(finding_id: str) -> int:
    """A fixed made-up importance of a finding, unrelated to its place in the report."""
    return int(finding_id[1:]) * 7919 % 10007


COST = payload_tokens({"items": [TriageDecision.model_validate(finding(0).model_dump()).model_dump()]})


class ConsistentRanker:
    """Ranks every request by `importance` and records the ids it was sent."""

    def __init__(self):
        self.requests = []

    async def __call__(self, messages, **_):
        ids = [i["id"] for i in json.loads(messages[0].content)["items"]]
        self.requests.append(ids)
        return _ranking_reply(sorted(ids, key=importance))


async def rank(monkeypatch, count: int, budget: int):
    """Rank `count` findings with a consistent ranker and `budget` tokens per request: (result, requests, all ids)."""
    state = NessusAnalysState(host="10.0.0.1", enriched=[finding(n) for n in range(count)])
    ranker = ConsistentRanker()
    monkeypatch.setattr(ranking, "invoke_agent", ranker)
    monkeypatch.setattr(ranking, "context_share", lambda share: budget)
    return await ranking.run_prioritization([state]), ranker.requests, [f.id for f in state.enriched]


@pytest.mark.parametrize("count", [49, 50, 51, 150])
async def test_findings_that_fit_are_sent_in_one_request_and_cut_to_the_top_50(app_config, monkeypatch, count):
    app_config()
    result, requests, ids = await rank(monkeypatch, count, budget=1_000_000)
    assert requests == [ids]  # every finding, however many
    assert [e.id for e in result.items] == sorted(ids, key=importance)[:50]
    assert result.ranked_from == count


@pytest.mark.parametrize("count, fit, rounds", [
    (383, 383, [[150, 150, 83], [150]]),                     # all fit by size, but at most 150 per group
    (383, 266, [[150, 150, 83], [150]]),
    (383, 120, [[120, 120, 120, 23], [120, 53], [100]]),     # a group of at most 50 keeps all its findings
    (383, 101, [[101, 101, 101, 80], [101, 99], [100]]),
    (130, 60, [[60, 60, 10], [60, 50], [60, 40], [60, 30], [60, 20], [60, 10], [60]]),
])
async def test_groups_are_ranked_cut_and_combined_until_one_top_50_is_left(
        app_config, tmp_path, monkeypatch, caplog, count, fit, rounds):
    app_config()
    result, requests, ids = await rank(monkeypatch, count, budget=fit * COST)
    assert [e.id for e in result.items] == sorted(ids, key=importance)[:50]  # exact for a consistent ranker
    assert result.ranked_from == count
    assert [len(request) for request in requests] == [size for sizes in rounds for size in sizes]

    pool, sent = ids, iter(requests)
    for sizes in rounds:
        groups = [next(sent) for _ in sizes]
        assert [i for group in groups for i in group] == pool  # all that is left, in report order
        kept = {i for group in groups for i in sorted(group, key=importance)[:50]}
        pool = [i for i in pool if i in kept]

    # Only rounds with several groups show their sizes, once in the terminal (APP) and once in the log file.
    lines = [f"Ranking round {number}: {sum(sizes)} findings in {len(sizes)} groups: {' + '.join(map(str, sizes))}"
             for number, sizes in enumerate(rounds, start=1) if len(sizes) > 1]
    shown = [r.getMessage() for r in caplog.records if r.name == "APP" and "Ranking round" in r.getMessage()]
    log = (tmp_path / "output" / "priority_list.log").read_text()
    assert shown == lines and log.count("Ranking round") == len(lines) and all(line in log for line in lines)


async def test_ranking_groups_have_at_most_150_findings(app_config, monkeypatch):
    app_config()
    result, requests, ids = await rank(monkeypatch, 450, budget=1_000_000)  # 450 would fit by size
    assert [len(r) for r in requests] == [150, 150, 150, 150]  # three groups, then their 150 together
    assert [e.id for e in result.items] == sorted(ids, key=importance)[:50]


async def test_fifty_or_fewer_findings_that_fit_are_ranked_once_and_all_kept(app_config, monkeypatch):
    app_config()
    result, requests, ids = await rank(monkeypatch, 50, budget=50 * COST)
    assert requests == [ids] and len(result.items) == 50


async def test_severity_does_not_decide_the_groups(app_config, monkeypatch):
    app_config()
    levels = ["low", "critical", "medium", "high"] * 30
    state = NessusAnalysState(host="10.0.0.1", enriched=[finding(n, level) for n, level in enumerate(levels)])
    ranker = ConsistentRanker()
    monkeypatch.setattr(ranking, "invoke_agent", ranker)
    monkeypatch.setattr(ranking, "context_share", lambda share: 110 * COST)
    result = await ranking.run_prioritization([state])
    severity = {f.id: f.severity for f in state.enriched}
    assert all(len({severity[i] for i in request}) == 4 for request in ranker.requests)
    assert [e.id for e in result.items] == sorted(severity, key=importance)[:50]


@pytest.mark.parametrize("count, fit", [(110, 50), (40, 30)])  # (40, 30): never several lists joined as one ranking
async def test_ranking_stops_without_a_result_when_no_round_can_remove_a_finding(
        app_config, tmp_path, monkeypatch, caplog, count, fit):
    app_config()
    result, requests, _ = await rank(monkeypatch, count, budget=fit * COST)
    assert result is None and requests == []  # stopped before any request
    assert "no group of more than 50 findings fits" in caplog.text
    assert not (tmp_path / "output" / "priority_list_state.json").exists()


async def rank_60(monkeypatch, *replies):
    """Rank 60 findings (one request) with canned replies: (the ranked ids, agent calls)."""
    fake = FakeAgent(*(_ranking_reply(ids) for ids in replies))
    monkeypatch.setattr(ranking, "invoke_agent", fake)
    result = await ranking.run_prioritization(
        [NessusAnalysState(host="10.0.0.1", enriched=[finding(n) for n in range(60)])])
    return [e.id for e in result.items], fake.calls


async def test_a_reply_with_the_top_50_is_enough_and_longer_replies_are_cut(app_config, monkeypatch):
    app_config()
    ids = [finding(n).id for n in range(60)]
    assert await rank_60(monkeypatch, ids[::-1][:50]) == (ids[::-1][:50], 1)
    assert await rank_60(monkeypatch, ids[::-1]) == (ids[::-1][:50], 1)


async def test_invented_and_repeated_ids_are_dropped_when_enough_ids_are_left(app_config, monkeypatch):
    app_config()
    ids = [finding(n).id for n in range(60)]
    assert await rank_60(monkeypatch, ["X1", ids[0], ids[0], *ids[1:51]]) == (ids[:50], 1)


async def test_a_reply_with_too_few_usable_ids_is_retried(app_config, monkeypatch):
    app_config()
    ids = [finding(n).id for n in range(60)]
    assert await rank_60(monkeypatch, ["X1", *ids[:49], ids[0]], ids[:50]) == (ids[:50], 2)


async def test_a_failed_later_round_saves_nothing_and_keeps_the_older_ranking(app_config, tmp_path, monkeypatch):
    app_config()
    saved = tmp_path / "output" / "priority_list_state.json"
    await rank(monkeypatch, 3, budget=1_000_000)
    before = saved.read_text()
    consistent = ConsistentRanker()

    async def fails_in_round_2(messages, **kwargs):
        reply = await consistent(messages, **kwargs)
        return reply if len(consistent.requests) <= 2 else _ranking_reply([])

    monkeypatch.setattr(ranking, "invoke_agent", fails_in_round_2)
    monkeypatch.setattr(ranking, "context_share", lambda share: 110 * COST)
    result = await ranking.run_prioritization(
        [NessusAnalysState(host="10.0.0.1", enriched=[finding(n) for n in range(200)])])
    assert result is None
    assert len(consistent.requests) == 2 + ranking.RETRY_LIMIT + 1
    assert saved.read_text() == before


async def test_retry_numbers_start_at_0_for_each_group_in_each_round(app_config, monkeypatch):
    app_config()
    attempts, consistent = [], ConsistentRanker()

    async def first_try_fails(messages, **kwargs):
        attempts.append(trace_fields()["attempt"])
        return await consistent(messages, **kwargs) if len(messages) > 1 else _ranking_reply([])

    monkeypatch.setattr(ranking, "invoke_agent", first_try_fails)
    monkeypatch.setattr(ranking, "context_share", lambda share: 110 * COST)
    assert await ranking.run_prioritization(
        [NessusAnalysState(host="10.0.0.1", enriched=[finding(n) for n in range(200)])])
    assert attempts == [0, 1] * 3  # two groups in round 1, one in round 2


@pytest.mark.parametrize("replies", [
    ["not json"] * 6,
    ['{"title": "PriorityList", "type": "object"}'] * 6,  # the schema instead of a ranking
    ["not json", '{"items": []}'] * 3,                    # the same feedback again, but not twice in a row
])
async def test_a_ranking_request_is_never_repeated(targets, monkeypatch, replies):
    sent = []

    async def ranking_agent(messages, **_):
        sent.append(tuple(m.content for m in messages))
        return {"messages": [SimpleNamespace(content=replies[len(sent) - 1])]}

    monkeypatch.setattr(ranking, "invoke_agent", ranking_agent)
    assert await ranking.run_prioritization(targets) is None
    assert len(sent) == len(set(sent)) == ranking.RETRY_LIMIT + 1
    assert sent[-1][-1].endswith("This is retry 5. An earlier reply failed for the same reason.")


def test_the_ranking_prompt_asks_for_the_top_n_it_is_given():
    assert "Return the 7 findings" in priority_system_prompt(7)
    assert "Return the 12 findings" in priority_system_prompt(12)


async def test_the_ranking_sends_the_prompt_for_its_top_n(targets, monkeypatch):
    prompts = []

    async def ranking_agent(messages, system_prompt, **_):
        prompts.append(system_prompt)
        return _ranking_reply(["2", "1"])

    monkeypatch.setattr(ranking, "invoke_agent", ranking_agent)
    await ranking.run_prioritization(targets)
    assert prompts == [priority_system_prompt(50)]  # the TOP_N these tests use


def test_the_ranking_prompt_describes_its_reply_only_by_the_schema():
    prompt = priority_system_prompt(ranking.TOP_N)
    assert '"$defs"' in prompt and "<most important id>" not in prompt and "Each entry is just" not in prompt
