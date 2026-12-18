"""End-to-end tests for the `nessus-analysis` command: the same finding ids in every
model, parts for large hosts, strip, retries and failure marking, and ranking rules.

The real CLI, graph, client and logging run against a fake local router (see
fake_llm_server.py) in temporary folders, with no real model or external network.
"""
import asyncio
import hashlib
import json
import re
import shutil
from pathlib import Path
from types import SimpleNamespace

import pytest
from typer.testing import CliRunner

import fake_llm_server
from fake_llm_server import FakeRouter
from src import config as config_module
from src.llm_clients.registry import ModelRegistry
from src.llm_clients import reconnect
from src.agents.prompts import NessusAnalysSysPrompts as Prompts
from src.cli.app import app
import src.cli.commands.nessus_analys as cmd
import src.graphs.analyse_graph as analyse_graph
from src.agents import validated_agent
from src.agents.validated_agent import STALL_LIMIT
from src.html_printing.report import pages
from src.html_printing.report import data as report_data
from src.ranking import RETRY_LIMIT, TOP_N, priority_system_prompt

MODELS = ["model-a", "org/model-b", "model-c:q4"]
HOSTS = ["10.0.0.1", "10.0.0.2"]
TARGET_DIRS = ["10_0_0_1", "10_0_0_2"]


def write_report(path: Path) -> Path:
    body = "".join(
        f'<ReportHost name="{host}"><HostProperties><tag name="host-fqdn">h{i}</tag></HostProperties>'
        f'<ReportItem port="22" protocol="tcp" svc_name="ssh" pluginID="{i}" pluginName="p" severity="2">'
        f"<description>d</description><solution>fix</solution><plugin_output>o</plugin_output>"
        f"</ReportItem></ReportHost>"
        for i, host in enumerate(HOSTS)
    )
    path.write_text(f'<NessusClientData_v2><Report name="r">{body}</Report></NessusClientData_v2>')
    return path


@pytest.fixture
def env(tmp_path, monkeypatch):
    router = FakeRouter(MODELS).start()
    config = tmp_path / "model_config.json"
    config.write_text(json.dumps({"default_model": MODELS[0], "base_url": router.base_url, "api_key_env": None}))
    monkeypatch.setenv("MODEL_CONFIG_PATH", str(config))
    monkeypatch.setenv("NO_PROXY", "127.0.0.1")
    monkeypatch.setenv("no_proxy", "127.0.0.1")
    monkeypatch.chdir(tmp_path)

    async def no_tools():
        return None
    monkeypatch.setattr(cmd, "load_tools", no_tools)
    monkeypatch.setattr(cmd, "tool_problems", lambda: [])
    monkeypatch.setattr(reconnect, "RECONNECT_CHECK_S", 0.01)  # a drop is waited out in test time
    monkeypatch.setattr(reconnect, "RECONNECT_WAIT_S", 0.2)

    report = write_report(tmp_path / "scan.nessus")

    def run(*args, force=False, with_report=True):
        config_module.AppConfig._instance = None
        ModelRegistry._instance = None
        pages._INDEX_LOCK = asyncio.Lock()  # a real run has one event loop per process
        prefix = ["-f"] if force else []
        report_args = ["-r", str(report)] if with_report else []
        return CliRunner().invoke(app, [*prefix, "nessus-analysis", *report_args, *args])

    def list_models():
        ModelRegistry._instance = None
        return CliRunner().invoke(app, ["list-models"])

    yield SimpleNamespace(router=router, run=run, list_models=list_models, report=report,
                          project=tmp_path / "output" / "proj", tmp=tmp_path)
    router.stop()
    config_module.AppConfig._instance = None
    ModelRegistry._instance = None


def next_node(env, folder: str, target: str = TARGET_DIRS[0]):
    path = env.project / folder / target / "nessus_analysis_state.json"
    return json.loads(path.read_text())["next_node"] if path.exists() else None


def page_data(path: Path) -> dict:
    """The data a report page carries (the JSON the browser draws the page from)."""
    match = re.search(r'<script type="application/json" id="report-data">(.*?)</script>', path.read_text(), re.S)
    return json.loads(match.group(1))


def main_data(env) -> dict:
    """The main report page's data."""
    return page_data(env.project / "Targetanalysis.html")


def model_data(data: dict, name: str) -> dict:
    """One model's entry in the main page's data."""
    return next(m for m in data["models"] if m["name"] == name)


def statuses(model: dict) -> dict:
    """Each target's status in a model's entry, by host."""
    return {host: r["status"] for host, r in model["results"].items()}


# ---------------------------------------------------------------------------
# Retry, failure marking and ranking rules
# ---------------------------------------------------------------------------

def state(env, folder: str = "model-a", target: str = TARGET_DIRS[0]) -> dict:
    return json.loads((env.project / folder / target / "nessus_analysis_state.json").read_text())


def ranking_calls(env) -> int:
    return sum(1 for r in env.router.completions
               if any(m["role"] == "system" and m["content"] == priority_system_prompt(TOP_N) for m in r["messages"]))


def test_dropped_connection_is_resent_and_the_target_finishes_in_one_run(env):
    env.router.drop_next = 1  # the first stage request's connection breaks, the server is back at once
    result = env.run("--project", "proj", "-p")
    assert result.exit_code == 0
    assert "Connection to the model server restored" in " ".join(result.output.split())  # on the console
    assert len(env.router.dropped) == 1
    assert env.router.completions[0]["messages"] == env.router.dropped[0]["messages"]  # the same request again
    assert next_node(env, "model-a") == "complete" and state(env)["failed_stage"] is None
    assert ranking_calls(env) == 1
    trace = (env.project / "model-a" / TARGET_DIRS[0] / "nessus_analysis_trace.jsonl").read_text()
    assert '"connection_lost"' in trace and '"connection_restored"' in trace
    log = (env.project / "model-a" / TARGET_DIRS[0] / "nessus_analysis.log").read_text()
    assert "Connection to the model server lost" in log and "Connection to the model server restored" in log
    assert '"graph_error"' not in trace


def test_server_that_stays_gone_stops_the_whole_run(env):
    env.router.drop_next = 1
    env.router.down_after_drop = 10_000  # never answers again within the wait
    result = env.run("--project", "proj", "--all-models")
    output = " ".join(result.output.split())
    assert result.exit_code == 1
    assert "Model server unreachable, stopping the run" in output
    assert "model-a: stopped: server unreachable" in output
    assert "org/model-b: not run" in output and "model-c:q4: not run" in output
    assert len(env.router.completions) == 0  # nothing else was sent: no second target, no other model
    saved = state(env)
    assert saved["failed_stage"] == "triage_agent" and "ServerUnreachableError" in saved["failed_error"]
    assert next_node(env, "model-a", TARGET_DIRS[1]) in (None, "strip_agent")  # never started
    assert not (env.project / "org__model-b").exists()


def test_start_check_against_a_dead_server_stops_instead_of_skipping_models(env):
    env.router.drop_checks = 1
    env.router.down_after_drop = 10_000
    result = env.run("--project", "proj", "--all-models")
    output = " ".join(result.output.split())
    assert result.exit_code == 1
    assert "model-a: stopped: server unreachable" in output and "org/model-b: not run" in output
    assert "did not load" not in output
    assert env.router.completions == []


def test_target_that_fails_is_marked_failed_and_ranking_is_skipped(env):
    env.router.failing_models = {"model-a"}
    result = env.run("--project", "proj", "-p")
    assert result.exit_code == 1
    saved = state(env)
    assert saved["failed_stage"] == "triage_agent" and "failure for model-a" in saved["failed_error"]
    model = model_data(main_data(env), "model-a")
    assert set(statuses(model).values()) == {"failed"}
    assert {r["failed_stage"] for r in model["results"].values()} == {"triage"}
    assert "Skipping ranking: 2 target(s) did not finish." in " ".join(result.output.split())
    assert ranking_calls(env) == 0 and model["ranking"] == []


def test_failure_mark_is_cleared_when_the_target_later_completes(env):
    env.router.failing_models = {"model-a"}
    env.run("--project", "proj")
    env.router.failing_models = set()
    assert env.run("--project", "proj").exit_code == 0
    assert state(env)["failed_stage"] is None and state(env)["failed_error"] is None
    assert set(statuses(model_data(main_data(env), "model-a")).values()) == {"done"}


def test_existing_ranking_is_not_redone_without_rerank(env):
    assert env.run("--project", "proj", "-p").exit_code == 0
    env.router.completions.clear()
    assert env.run("--project", "proj", "-p").exit_code == 0
    assert env.router.completions == []


def test_rerank_ranks_again_without_rerunning_targets(env):
    assert env.run("--project", "proj", "-p").exit_code == 0
    env.router.completions.clear()
    assert env.run("--project", "proj", "--rerank").exit_code == 0
    assert len(env.router.completions) == ranking_calls(env) == 1


def test_failed_ranking_saves_nothing_and_is_retried_on_the_next_run(env):
    assert env.run("--project", "proj").exit_code == 0
    env.router.scripted_messages = [{"role": "assistant", "content": "not json"}] * (RETRY_LIMIT + 1)
    env.run("--project", "proj", "-p")
    assert not (env.project / "model-a" / "priority_list_state.json").exists()
    assert model_data(main_data(env), "model-a")["ranking"] == []
    env.router.completions.clear()
    assert env.run("--project", "proj", "-p").exit_code == 0
    assert ranking_calls(env) == 1


@pytest.mark.parametrize("size,stripped", [(4000, False), (4001, True)])
def test_only_plugin_output_over_4000_chars_is_stripped(env, size, stripped):
    env.report.write_text(env.report.read_text().replace(
        "<plugin_output>o</plugin_output>", f"<plugin_output>{'x' * size}</plugin_output>"))
    assert env.run("--project", "proj", "--target", "10.0.0.1").exit_code == 0
    strip_calls = [r for r in env.router.completions
                   if any(m["role"] == "system" and m["content"] == Prompts.STRIP.value for m in r["messages"])]
    assert bool(strip_calls) is stripped
    output = state(env)["stripped_findings"][0]["plugin_output"]
    assert output == ("condensed" if stripped else "x" * size)


def test_failed_strip_stops_the_target_before_triage(env):
    env.report.write_text(env.report.read_text().replace(
        "<plugin_output>o</plugin_output>", f"<plugin_output>{'x' * 5000}</plugin_output>"))
    # Every strip reply is empty.
    env.router.scripted_messages = [{"role": "assistant", "content": ""}] * analyse_graph.STRIP_TRIES
    assert env.run("--project", "proj", "--target", "10.0.0.1").exit_code == 1
    saved = state(env)
    assert saved["failed_stage"] == "strip_agent" and "Could not condense" in saved["failed_error"]
    assert saved["stripped_findings"] == [] and saved["triage"] == []
    assert not any(m["role"] == "system" and m["content"] == Prompts.TRIAGE.value
                   for r in env.router.completions for m in r["messages"])


# ---------------------------------------------------------------------------
# One report per project, so a finding has the same id in every model
# ---------------------------------------------------------------------------

def saved_findings(env, folder: str) -> dict:
    """Each target's saved findings for one model folder, by target folder."""
    return {target: state(env, folder, target)["findings"] for target in TARGET_DIRS}


def metadata(env) -> dict:
    return {p.name: p.read_bytes() for p in sorted((env.project / "metadata").iterdir())}


def test_models_run_at_different_times_get_the_same_finding_ids(env):
    assert env.run("--project", "proj", "-m", "model-a").exit_code == 0
    assert env.run("--project", "proj", "-m", "org/model-b").exit_code == 0  # resumes the project later
    assert saved_findings(env, "model-a") == saved_findings(env, "org__model-b")


@pytest.mark.parametrize("change", ["reordered", "other report", "old format"])
def test_a_project_is_never_continued_with_another_report(env, change):
    assert env.run("--project", "proj", "-m", "model-a").exit_code == 0
    before, states = metadata(env), saved_findings(env, "model-a")
    if change == "reordered":  # the same findings, so other ids
        hosts = re.findall(r"<ReportHost.*?</ReportHost>", env.report.read_text(), re.S)
        env.report.write_text(f'<NessusClientData_v2><Report name="r">{"".join(reversed(hosts))}</Report></NessusClientData_v2>')
    elif change == "other report":
        write_report(env.report)
        env.report.write_text(env.report.read_text().replace('name="10.0.0.1"', 'name="10.0.0.9"'))
    else:  # saved by an older version: results, but no report.json
        (env.project / "report.json").unlink()
    env.router.completions.clear()
    for force in (False, True):
        result = env.run("--project", "proj", "-m", "org/model-b", force=force)
        assert result.exit_code == 1
        assert "Use a new project folder" in " ".join(result.output.split())
    assert metadata(env) == before and saved_findings(env, "model-a") == states  # nothing written
    assert env.router.completions == [] and not (env.project / "org__model-b").exists()


def test_a_first_run_that_saved_only_some_host_files_can_continue(env):
    assert env.run("--project", "proj", "-m", "model-a").exit_code == 0
    # Interrupted before any model ran: only some host files, no results and no report.json (saved last).
    interrupted = env.project.parent / "interrupted"
    (interrupted / "metadata").mkdir(parents=True)
    shutil.copy(env.project / "metadata" / "10_0_0_1.json", interrupted / "metadata")
    assert env.run("--project", "interrupted", "-m", "model-a").exit_code == 0
    assert (interrupted / "metadata" / "10_0_0_2.json").exists() and (interrupted / "report.json").exists()


def test_the_first_run_saves_which_report_the_metadata_came_from(env):
    assert env.run("--project", "proj", "-m", "model-a").exit_code == 0
    info = json.loads((env.project / "report.json").read_text())
    content = env.report.read_bytes()
    assert info == {"format": cmd.METADATA_FORMAT, "sha256": hashlib.sha256(content).hexdigest(), "file": "scan.nessus",
                    "hosts": HOSTS}


@pytest.mark.parametrize("with_report", [True, False])
def test_later_runs_use_the_saved_metadata_without_reading_the_report(env, monkeypatch, with_report):
    assert env.run("--project", "proj", "-m", "model-a").exit_code == 0
    monkeypatch.setattr(cmd, "parse_nessus", lambda path: pytest.fail("the report was read again"))
    result = env.run("--project", "proj", "-m", "org/model-b", with_report=with_report)
    assert result.exit_code == 0
    assert "the report is not read again" in " ".join(result.output.split())
    assert saved_findings(env, "model-a") == saved_findings(env, "org__model-b")  # the same ids


def test_the_saved_metadata_also_works_when_the_report_file_is_gone(env):
    assert env.run("--project", "proj", "-m", "model-a").exit_code == 0
    env.report.unlink()
    assert env.run("--project", "proj", "-m", "org/model-b", with_report=False).exit_code == 0


@pytest.mark.parametrize("damage, message", [
    ("format", "made by another version of this program"),
    ("unreadable", "has results but no report.json"),  # it cannot be trusted, and the project already has results
    ("host file", "incomplete or damaged"),
])
def test_damaged_or_old_report_metadata_stops_before_anything_runs(env, damage, message):
    assert env.run("--project", "proj", "-m", "model-a").exit_code == 0
    path = env.project / "report.json"
    if damage == "format":
        path.write_text(json.dumps({**json.loads(path.read_text()), "format": 0}))
    elif damage == "unreadable":
        path.write_text("{not json")
    else:
        (env.project / "metadata" / "10_0_0_2.json").unlink()
    env.router.completions.clear()
    for with_report in (True, False):
        result = env.run("--project", "proj", "-m", "org/model-b", with_report=with_report)
        assert result.exit_code == 1 and message in " ".join(result.output.split())
    assert env.router.completions == [] and not (env.project / "org__model-b").exists()


def test_without_a_report_or_a_project_nothing_is_created(env):
    assert "--report" in env.run(with_report=False).output  # no options at all: the help, as before
    result = env.run("-m", "model-a", with_report=False)
    assert result.exit_code == 1 and "Give a report with -r <report>" in " ".join(result.output.split())
    assert not (env.tmp / "output").exists()


@pytest.mark.parametrize("left", ["nothing", "host files only"])
def test_without_a_report_or_saved_report_data_the_run_explains_what_to_do(env, left):
    if left == "host files only":  # an interrupted first run or an older version
        assert env.run("--project", "proj", "-m", "model-a").exit_code == 0
        (env.project / "report.json").unlink()
    result = env.run("--project", "proj", "-m", "org/model-b", with_report=False)
    output = " ".join(result.output.split())
    expected = "has results but no report.json" if left == "host files only" else "No report given and no saved report data"
    assert result.exit_code == 1 and expected in output
    assert not (env.project / "org__model-b").exists()


def test_a_report_with_findings_on_hundreds_of_ports_runs_within_the_context(env):
    from src.llm_clients import context_share
    from src.context_budget.tokens import token_counter
    from langchain.messages import HumanMessage
    ports = range(1000, 1300)
    many = "".join(  # one weakness on 300 ports, each with its own output, and an info finding on the same ports
        f'<ReportItem port="{p}" protocol="tcp" svc_name="www" pluginID="7" pluginName="weak" severity="3">'
        f"<description>weak</description><plugin_output>banner {p}</plugin_output></ReportItem>"
        f'<ReportItem port="{p}" protocol="tcp" svc_name="www" pluginID="8" pluginName="open" severity="0">'
        f"<description>open port</description><plugin_output>open</plugin_output></ReportItem>" for p in ports)
    others = "".join(f'<ReportItem port="{2000 + k}" protocol="tcp" svc_name="s" pluginID="{100 + k}" pluginName="p" '
                     f'severity="2"><description>d{k}</description><plugin_output>{"x" * 150}</plugin_output></ReportItem>'
                     for k in range(40))
    env.report.write_text('<NessusClientData_v2><Report name="r"><ReportHost name="10.0.0.1"><HostProperties/>'
                          f"{many}{others}</ReportHost></Report></NessusClientData_v2>")
    env.router.launch_args = ["--ctx-size", "32768", "--parallel", "1"]
    assert env.run("--project", "proj").exit_code == 0
    saved = state(env)
    assert len(saved["findings"]) == 42 and len(saved["triage"]) == 42  # 600 + 40 report items, combined
    weak = next(f for f in saved["findings"] if f["description"] == "weak")
    assert weak["port"] == ", ".join(str(p) for p in ports)
    assert all(f"[{p}/tcp www]\nbanner {p}" in weak["plugin_output"] for p in ports)  # nothing lost before strip
    context = context_share(1.0)
    for request in env.router.completions:  # every request fits, with room for a reply
        assert token_counter([HumanMessage(content=m["content"]) for m in request["messages"]]) < context


def test_a_report_with_the_same_host_twice_stops_before_anything_is_written(env):
    text = env.report.read_text()
    host = re.search(r'<ReportHost name="10.0.0.1">.*?</ReportHost>', text, re.S).group(0)
    env.report.write_text(text.replace("</Report>", host + "</Report>"))
    result = env.run("--project", "proj")
    assert result.exit_code == 1 and "the same host more than once (10.0.0.1)" in " ".join(result.output.split())
    assert not (env.project / "metadata").exists() and not (env.project / "report.json").exists()


def test_a_report_that_does_not_exist_stops_the_run(env):
    env.report.unlink()
    result = env.run("--project", "proj")
    assert result.exit_code == 1 and "Report not found" in " ".join(result.output.split())


def test_the_same_vulnerability_on_several_ports_is_analysed_as_one_finding(env):
    env.report.write_text(env.report.read_text().replace("</ReportHost>",
        '<ReportItem port="2222" protocol="tcp" svc_name="ssh" pluginID="0" pluginName="p" severity="2">'
        "<description>d</description><plugin_output>other</plugin_output></ReportItem></ReportHost>", 1))
    result = env.run("--project", "proj", "--target", "10.0.0.1")
    assert result.exit_code == 0
    line = "Report: 2 target(s), 3 report item(s) combined into 2 finding(s)"
    assert line in " ".join(result.output.split())  # also on a later run, from the saved data
    assert line in " ".join(env.run("--project", "proj", "--target", "10.0.0.1", with_report=False).output.split())
    saved = json.loads((env.project / "metadata" / "10_0_0_1.json").read_text())
    finding, = saved["targetVulns"]
    assert finding["id"] == "T0.V0" and [i["port"] for i in finding["instances"]] == [22, 2222]
    triage = calls_with_prompt(env, Prompts.TRIAGE)
    sent, = items_of(triage[0])
    assert (sent["id"], sent["port"], sent["plugin_output"]) == ("T0.V0", "22, 2222", "[22/tcp ssh]\no\n\n[2222/tcp ssh]\nother")
    vuln = main_data(env)["targets"][0]["vulns"][0]
    assert (vuln["port"], vuln["ports"], vuln["where"]) == ("22, 2222", ["22", "2222"], ["22/tcp ssh", "2222/tcp ssh"])


def test_the_report_shows_where_a_finding_was_found_also_for_port_0_and_older_projects():
    old = report_data._where({"port": "443", "protocol": "tcp", "svc_name": "https"})  # saved before findings were combined
    assert old == {"port": "443", "place": "443/tcp https", "ports": ["443"], "where": []}
    many = report_data._where({"instances": [{"port": p, "protocol": "tcp", "service": "x"} for p in range(5)]})
    assert (many["port"], many["ports"][:2], many["where"][0]) == ("0, 1, 2 +2 more", ["0", "1"], "0/tcp x")


def test_the_report_sorts_places_by_port_number_and_keeps_its_labels_short():
    ports = [13568, 767, 6650, "dns", 80, 767]  # 767 twice: the same place with two outputs
    found = report_data._where({"instances": [{"port": p, "protocol": "tcp", "service": f"s{p}?"} for p in ports]})
    assert found["ports"] == ["80", "767", "6650", "13568", "dns"]
    assert found["port"] == "80, 767, 6650 +2 more"
    assert found["place"] == "80/tcp s80?, 767/tcp s767?, 6650/tcp s6650? +2 more"
    assert found["where"] == ["80/tcp s80?", "767/tcp s767?", "6650/tcp s6650?", "13568/tcp s13568?", "dns/tcp sdns?"]


# ---------------------------------------------------------------------------
# Analysis retries: what each one sends
# ---------------------------------------------------------------------------

NOT_JSON = "Your reply must be a single JSON object with a list under `items`."
NO_ITEMS = "Your reply must be a JSON object with a list under `items`."


def triage_reply(*ids: str) -> str:
    return json.dumps({"items": [{"id": i, "title": "t", "summary": "s", "severity": "low", "justification": "j"}
                                 for i in ids]})


async def ask_for_a_and_b(monkeypatch, replies: list[str]):
    """Run invoke_until_valid for the findings a and b with these replies: (the result, the messages of each request)."""
    sent = []

    async def agent(messages, **_):
        sent.append([m.content for m in messages])
        return {"messages": [SimpleNamespace(content=replies[len(sent) - 1])]}

    monkeypatch.setattr(validated_agent, "invoke_agent", agent)
    result = await validated_agent.invoke_until_valid(
        system_prompt="system", payload="PAYLOAD", scheme=analyse_graph.TriageDecisionSet, stage="triage_agent",
        input_items=[analyse_graph.Finding(id=i, host="10.0.0.1") for i in "ab"])
    return result, sent


async def test_each_retry_sends_the_input_and_the_new_feedback_and_keeps_valid_items(app_config, monkeypatch):
    app_config()
    result, sent = await ask_for_a_and_b(monkeypatch, ["not json", triage_reply("b"), triage_reply("a")])
    assert sent == [
        ["PAYLOAD"],
        ["PAYLOAD", NOT_JSON],
        ["PAYLOAD", "# Missing or duplicated items\nYour replies so far are missing these items: a. Produce them now, "
                    "following the original task.\n\nReturn ONLY these ids: a. "
                    "Do not repeat items that were already accepted."],
    ]
    assert [item.id for item in result.items] == ["a", "b"]  # b was kept; in the order of the input


async def test_feedback_names_schema_errors_and_repeated_ids(app_config, monkeypatch):
    app_config()
    item = json.loads(triage_reply("a"))["items"][0]
    reply = json.dumps({"items": [item, item, {"id": "b", "title": "t"}, {**item, "id": "z"}]})  # z is unknown
    result, sent = await ask_for_a_and_b(monkeypatch, [reply, "not json", "not json"])
    assert result is None
    assert sent[1][1] == (
        '# Schema errors\n{\n  "b": "summary: Field required; severity: Field required; justification: Field required"\n}\n\n'
        "# Missing or duplicated items\nThese ids appeared more than once in your reply: a. If the copies differ, "
        "reconsider the finding based on its own data and return the single most appropriate result. "
        "Return exactly one item per id.\n\nReturn ONLY these ids: a, b. Do not repeat items that were already accepted.")


async def test_analysis_stops_after_the_stall_limit_without_progress(app_config, monkeypatch):
    app_config()
    result, sent = await ask_for_a_and_b(monkeypatch, ["not json"] * 10)
    assert result is None and len(sent) == STALL_LIMIT == 3
    assert sent[:2] == [["PAYLOAD"], ["PAYLOAD", NOT_JSON]]


@pytest.mark.parametrize("replies, feedback", [
    (["not json"] * 3, [NOT_JSON, NOT_JSON]),  # A, A
    (["not json", "{}", triage_reply("a"), "not json", "{}", "not json"],
     [NOT_JSON, NO_ITEMS, None, NOT_JSON, NO_ITEMS]),  # A, B, new, A, B
])
async def test_an_analysis_request_is_never_repeated(app_config, monkeypatch, replies, feedback):
    app_config()
    result, sent = await ask_for_a_and_b(monkeypatch, replies)
    assert result is None and len(sent) == len(replies)
    assert len({tuple(messages) for messages in sent}) == len(sent)
    seen = []
    for retry, expected in enumerate(feedback, start=1):
        if expected is not None:  # None: that feedback is new and pinned above
            repeated = f"\n\nThis is retry {retry}. An earlier reply failed for the same reason."
            assert sent[retry][1] == expected + (repeated if expected in seen else "")
        seen.append(expected)


async def test_progress_resets_the_stall_count(app_config, monkeypatch):
    app_config()
    result, sent = await ask_for_a_and_b(monkeypatch, ["not json", "not json", triage_reply("a")] + ["not json"] * 10)
    assert result is None and len(sent) == 3 + STALL_LIMIT


# ---------------------------------------------------------------------------
# Large hosts: sent in parts when they do not fit in one request
# ---------------------------------------------------------------------------

SMALL_CONTEXT = ["--ctx-size", "4096", "--parallel", "1"]  # 45 % = ~1,840 tokens per request


def write_big_report(path: Path, count: int, ports=("22", "80", "443", "8080")) -> None:
    """Host 10.0.0.1 with `count` findings spread over `ports`."""
    items = "".join(
        f'<ReportItem port="{ports[k % len(ports)]}" protocol="tcp" svc_name="svc" pluginID="{k}" '
        f'pluginName="p{k}" severity="2"><description>finding {k}</description><solution>fix</solution>'
        f"<plugin_output>evidence {k} {'x' * 150}</plugin_output></ReportItem>"
        for k in range(count))
    path.write_text('<NessusClientData_v2><Report name="r"><ReportHost name="10.0.0.1"><HostProperties>'
                    f'</HostProperties>{items}</ReportHost></Report></NessusClientData_v2>')


def calls_with_prompt(env, prompt) -> list:
    return [r for r in env.router.completions
            if any(m["role"] == "system" and m["content"] == prompt.value for m in r["messages"])]


def items_of(request) -> list:
    payload = json.loads(next(m["content"] for m in request["messages"] if m["role"] == "user"))
    return payload["items"] if "items" in payload else payload["to_enrich"]["items"]


def test_small_host_is_triaged_in_one_request_with_the_usual_prompt(env):
    result = env.run("--project", "proj", "--target", "10.0.0.1")
    assert result.exit_code == 0
    assert len(calls_with_prompt(env, Prompts.TRIAGE)) == 1
    assert calls_with_prompt(env, Prompts.TRIAGE_PART) == []
    assert "findings left" not in result.output  # not split, so no sizes


def test_large_host_is_triaged_and_enriched_in_parts_by_port(env):
    write_big_report(env.report, 60)
    env.router.launch_args = SMALL_CONTEXT
    assert env.run("--project", "proj").exit_code == 0
    assert next_node(env, "model-a") == "complete"

    triage = calls_with_prompt(env, Prompts.TRIAGE_PART)
    assert len(triage) > 1 and calls_with_prompt(env, Prompts.TRIAGE) == []
    sent = [i["id"] for r in triage for i in items_of(r)]
    assert sorted(sent) == sorted(f"T0.V{k}" for k in range(60))          # every finding once
    sent_ports = [int(i["port"]) for r in triage for i in items_of(r)]
    assert sent_ports == sorted(sent_ports)  # sorted by port across the parts

    enrich = calls_with_prompt(env, Prompts.ENRICH)
    assert len(enrich) > len(triage)  # smaller parts
    assert sorted(i["id"] for r in enrich for i in items_of(r)) == sorted(sent)
    saved = state(env)
    assert len(saved["triage"]) == 60 and len(saved["enriched"]) == 60


def test_split_sizes_are_shown_in_the_terminal_and_the_target_log(env):
    write_big_report(env.report, 60)
    env.router.launch_args = SMALL_CONTEXT
    result = env.run("--project", "proj")
    assert result.exit_code == 0
    terminal = " ".join(result.output.split())  # the console wraps long lines
    log = (env.project / "model-a" / TARGET_DIRS[0] / "nessus_analysis.log").read_text()
    for stage, prompt in (("Triage", Prompts.TRIAGE_PART), ("Enrichment", Prompts.ENRICH)):
        sizes = [len(items_of(request)) for request in calls_with_prompt(env, prompt)]  # what was really sent
        line = (f"{stage} on 10.0.0.1: 60/60 findings left in {len(sizes)} parts: "
                f"{' + '.join(map(str, sizes))}")
        assert len(sizes) > 1 and terminal.count(line) == 1 and log.count(line) == 1


def test_triage_and_enrich_send_at_most_150_findings_per_request(env):
    write_big_report(env.report, 450)
    env.router.launch_args = ["--ctx-size", "1000000", "--parallel", "1"]  # 450 findings would fit by size
    assert env.run("--project", "proj", "--target", "10.0.0.1").exit_code == 0
    for prompt in (Prompts.TRIAGE_PART, Prompts.ENRICH):
        assert [len(items_of(r)) for r in calls_with_prompt(env, prompt)] == [150, 150, 150]
    assert calls_with_prompt(env, Prompts.TRIAGE) == []  # not the whole host in one request


def test_enrich_context_is_the_triage_view_of_each_info_finding(env, monkeypatch):
    original = fake_llm_server._triage_item
    monkeypatch.setattr(fake_llm_server, "_triage_item",  # the even findings are info: they become context
                        lambda item: {**original(item), "severity": "info" if int(item["id"].split("V")[1]) % 2 == 0 else "high"})
    write_big_report(env.report, 8)
    assert env.run("--project", "proj", "--target", "10.0.0.1").exit_code == 0
    request, = calls_with_prompt(env, Prompts.ENRICH)
    payload = json.loads(next(m["content"] for m in request["messages"] if m["role"] == "user"))
    context = payload["context"]["items"]
    assert len(context) == 4 and all(set(c) == set(analyse_graph.CONTEXT_FIELDS) for c in context)
    assert {c["severity"] for c in context} == {"info"} and all(c["port"] for c in context)


def test_a_restart_only_triages_the_findings_without_a_decision(env):
    write_big_report(env.report, 60)
    env.router.launch_args = SMALL_CONTEXT
    env.router.fail_calls = {2}  # the second triage part fails, once
    assert env.run("--project", "proj").exit_code == 1
    assert env.run("--project", "proj").exit_code == 0  # the restart finishes it
    triage = calls_with_prompt(env, Prompts.TRIAGE_PART)
    ids = [i["id"] for r in triage for i in items_of(r)]
    first_part = {i["id"] for i in items_of(triage[0])}
    assert ids.count(next(iter(first_part))) == 1     # the saved first part is not sent again
    assert len(state(env)["triage"]) == 60


def test_a_resumed_host_sends_only_what_is_left_in_one_request_with_the_part_prompt(env):
    write_big_report(env.report, 60)
    env.router.launch_args = SMALL_CONTEXT
    env.router.fail_calls = {2}  # the second triage part fails: the host is part-way through triage
    assert env.run("--project", "proj").exit_code == 1
    done = len(state(env)["triage"])
    assert 0 < done < 60

    env.router.launch_args = ["--ctx-size", "65536", "--parallel", "1"]  # now everything left fits
    env.router.fail_calls = set()
    env.router.completions.clear()
    resumed = env.run("--project", "proj")
    assert resumed.exit_code == 0
    triage = calls_with_prompt(env, Prompts.TRIAGE_PART)
    assert len(triage) == 1 and len(items_of(triage[0])) == 60 - done  # only the rest, in one request
    log = (env.project / "model-a" / TARGET_DIRS[0] / "nessus_analysis.log").read_text()
    one_part = f"Triage on 10.0.0.1: {60 - done}/60 findings left in 1 part: {60 - done}"
    assert one_part in log and one_part not in " ".join(resumed.output.split())  # one part: only in the log
    assert calls_with_prompt(env, Prompts.TRIAGE) == []  # it is not the whole host
    assert len(state(env)["triage"]) == 60


# Port, protocol and output size: named and numeric ports, two protocols on one port, one large finding (j).
PORT_FINDINGS = {"a": ("443", "tcp", 1), "b": ("22", "tcp", 1), "c": ("dns", "udp", 1), "d": ("80", "udp", 1),
                 "e": ("80", "tcp", 1), "f": ("80", "tcp", 1), "g": ("8080", "tcp", 1), "h": ("22", "tcp", 1),
                 "i": ("dns", "tcp", 1), "j": ("443", "tcp", 600)}  # ~142 tokens each, j 495


@pytest.mark.parametrize("budget, parts", [
    (10_000, ["bhefdajgic"]),                                           # all fit: only sorted by port
    (500, ["bhe", "fda", "j", "gic"]),                                  # several ports in a part, port 80 in two
    (400, ["bh", "ef", "da", "j", "gi", "c"]),                          # j is over the budget: a part of its own
    (1, list("bhefdajgic")),                                            # nothing fits: one finding per part
])
def test_parts_are_sorted_by_port_and_filled_up_to_the_budget(budget, parts):
    result = analyse_graph._parts(port_findings(), budget)
    assert ["".join(f.id for f in part) for part in result] == parts


def port_findings():
    return [analyse_graph.Finding(id=i, host="10.0.0.1", port=port, protocol=protocol, plugin_output="x" * size)
            for i, (port, protocol, size) in PORT_FINDINGS.items()]


def old_parts(findings, budget, extra):
    """How the parts were split before findings could have several ports: `extra` per port, once per part."""
    parts, current, size, ports = [], [], 0, set()
    for finding in sorted(findings, key=analyse_graph._port_key):
        own = analyse_graph.payload_tokens({"items": [finding.model_dump()]})
        cost = own + (extra.get(finding.port, 0) if finding.port not in ports else 0)
        if current and size + cost > budget:
            parts.append(current)
            current, size, ports = [], 0, set()
            cost = own + extra.get(finding.port, 0)
        current.append(finding)
        size += cost
        ports.add(finding.port)
    return parts + ([current] if current else [])


@pytest.mark.parametrize("budget", [300, 500, 700, 900, 2_000])
def test_with_one_port_per_finding_context_costs_the_same_as_before(budget):
    context = [{"id": f"x{k}", "port": port, "plugin_output": "y" * (40 * k)} for k, port in
               enumerate(["80", "22", "80", "dns", "443", "9999"])]
    extra = {}
    for item in context:
        extra[item["port"]] = extra.get(item["port"], 0) + analyse_graph.payload_tokens({"context": {"items": [item]}})
    new = analyse_graph._parts(port_findings(), budget, context=context)
    assert [[f.id for f in p] for p in new] == [[f.id for f in p] for p in old_parts(port_findings(), budget, extra)]


def test_a_finding_on_several_ports_is_sorted_by_its_lowest_port():
    findings = [analyse_graph.Finding(id=i, host="h", port=port) for i, port in
                [("a", "443"), ("b", "8443, 22"), ("c", "dns, 80"), ("d", "dns")]]
    assert [f.id for f in sorted(findings, key=analyse_graph._port_key)] == ["b", "c", "a", "d"]


def test_a_context_finding_on_many_ports_is_counted_once_per_part():
    big = {"id": "scan", "port": ", ".join(str(p) for p in range(1, 901)), "plugin_output": "open"}  # 900 ports
    findings = [analyse_graph.Finding(id=f"f{p}", host="h", port=str(p), plugin_output="x" * 200) for p in range(1, 31)]
    own = analyse_graph.payload_tokens({"items": [findings[0].model_dump()]})
    context_cost = analyse_graph.payload_tokens({"context": {"items": [big]}})
    parts = analyse_graph._parts(findings, context_cost + 10 * own + 50, context=[big])
    assert len(parts) == 3  # ten findings per part: the context finding is counted once, not once per port


def test_no_findings_give_no_parts():
    assert analyse_graph._parts([], 100) == []


# ---------------------------------------------------------------------------
# Strip: one plain agent call per finding, with up to three tries
# ---------------------------------------------------------------------------

async def strip_with(monkeypatch, replies):
    """Run _strip_output for one long finding with these (content, finish_reason) replies: (result, requests)."""
    from langchain.messages import AIMessage
    requests = []

    async def agent(messages, **kwargs):
        requests.append(SimpleNamespace(messages=[m.content for m in messages], **kwargs))
        content, finish = replies[len(requests) - 1]
        return {"messages": [AIMessage(content=content, response_metadata={"finish_reason": finish})]}

    monkeypatch.setattr(analyse_graph, "invoke_agent", agent)
    monkeypatch.setattr(analyse_graph, "CustomMW", SimpleNamespace(  # no model registry needed
        summarization=lambda **kwargs: ("summarize", kwargs.get("question_share")),
        tool_ctx_control=lambda **_: "tools", tool_trace=lambda: "trace"))
    finding = analyse_graph.Finding(id="T0.V7", host="10.0.0.1", port="443", plugin_output="x" * 5000)
    return await analyse_graph._strip_output(finding, "10.0.0.1"), requests, finding


async def test_strip_sends_the_whole_finding_and_uses_the_plain_reply(monkeypatch):
    result, requests, finding = await strip_with(monkeypatch, [("short evidence", "stop")])
    assert result == "short evidence" and len(requests) == 1
    assert requests[0].messages == [json.dumps(finding.model_dump(), indent=2)]  # the finding itself, no "items"
    assert requests[0].system_prompt == Prompts.STRIP.value
    assert requests[0].middleware == [("summarize", analyse_graph.STRIP_SHARE)] and analyse_graph.STRIP_SHARE == 0.25
    assert "plain text" in Prompts.STRIP.value and '"id"' not in Prompts.STRIP.value  # no schema to follow


async def test_a_reply_in_a_code_fence_is_unwrapped(monkeypatch):
    result, _, _ = await strip_with(monkeypatch, [("```text\nshort evidence\n```", "stop")])
    assert result == "short evidence"


async def test_empty_and_cut_off_strip_replies_are_tried_again_with_the_same_middleware(monkeypatch):
    result, requests, _ = await strip_with(monkeypatch, [("", "stop"), ("half an ans", "length"), ("good", "stop")])
    assert result == "good" and len(requests) == 3
    assert "empty" in requests[1].messages[1] and "cut off" in requests[2].messages[1]
    assert len({id(r.middleware) for r in requests}) == 1  # one middleware list, so a summary is reused


async def test_strip_gives_up_after_three_tries_without_repeating_a_request(monkeypatch):
    result, requests, _ = await strip_with(monkeypatch, [("", "stop")] * 3)
    assert result is None and len(requests) == analyse_graph.STRIP_TRIES == 3
    assert len({tuple(r.messages) for r in requests}) == 3


