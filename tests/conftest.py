import json
import sys
import logging

import pytest

from src.llm_clients.registry import ModelRegistry
from src.models.nessus_analys_models import Finding
from src import config as config_module

# Configure the root stderr handler once, at collection time, so individual
# test files don't each repeat `import sys`, `import logging`,
# `logging.basicConfig(stream=sys.stderr)`. Each test file still defines its
# own named logger (`logger = logging.getLogger("TEST-...")` /
# `logger.setLevel(logging.DEBUG)`), since those differ per file.
logging.basicConfig(stream=sys.stderr)


@pytest.fixture(autouse=True)
def _offline_model_config(tmp_path_factory, monkeypatch):
    """The registry reads its model list when created, so point every test at a
    closed local port by default. No test can reach the real model server."""
    config = tmp_path_factory.mktemp("offline_config") / "model_config.json"
    config.write_text(json.dumps({"base_url": "http://127.0.0.1:9/v1", "default_model": "offline-model"}))
    monkeypatch.setenv("MODEL_CONFIG_PATH", str(config))
    monkeypatch.setenv("NO_PROXY", "127.0.0.1")
    monkeypatch.setenv("no_proxy", "127.0.0.1")
    ModelRegistry._instance = None
    yield
    ModelRegistry._instance = None


@pytest.fixture
def findings():
    """A small, ordered list of normalized Findings, as the evaluation graph
    receives them off VulnerabilityState.findings.

    ids are the stringified list index ("0", "1", ...) because
    the pipeline's investigate_agent indexes triage decisions by
    ``int(finding.id)`` — the same id scheme normalize_nessus_to_findings
    produces from a Nessus report.
    """
    return [
        Finding(
            id="0", host="10.0.0.5", port="445", protocol="tcp", svc_name="smb",
            description="SMB signing is not enforced.",
            plugin_output="Detected on port 445.",
        ),
        Finding(
            id="1", host="10.0.0.5", port="22", protocol="tcp", svc_name="ssh",
            description="Outdated OpenSSH version detected.",
            plugin_output="OpenSSH 7.2 banner.",
        ),
    ]


@pytest.fixture
def app_config(tmp_path):
    """Init/reset the AppConfig singleton for the duration of one test, then
    tear it back down so we don't leak state into other test modules."""
    config_module.AppConfig._instance = None

    def _make(force: bool = False):
        return config_module.init_config(project_path=str(tmp_path / "output"), force=force)

    yield _make
    config_module.AppConfig._instance = None
