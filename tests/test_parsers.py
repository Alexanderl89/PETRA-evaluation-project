import logging
import pytest
from src.cli.cli_input import parse_comma_separated, parse_input_file, parse_nessus, to_finding
from src.models.nessus_analys_models import Finding

logger = logging.getLogger("TEST-PARSERS")
logger.setLevel(logging.DEBUG)


# ============================================
# parse_comma_separated
# ============================================

def test_parse_comma_separated_strips_whitespace_and_empties():
    """Whitespace around values is stripped and empty entries (from double commas)
    are dropped."""
    assert parse_comma_separated(" example.com ,, test.com ") == ["example.com", "test.com"]
    assert parse_comma_separated("a.com, ,b.com") == ["a.com", "b.com"]
    assert parse_comma_separated("") == [] and parse_comma_separated(None) == []


def test_parse_input_file_accepts_a_path_or_a_string(tmp_path):
    """Path and str give the same lines; comments and empty lines are skipped."""
    file = tmp_path / "targets.txt"
    file.write_text("10.0.0.1\n\n# comment\n 10.0.0.2 \n")
    assert parse_input_file(file) == parse_input_file(str(file)) == ["10.0.0.1", "10.0.0.2"]
    assert parse_input_file(None) == []


# ============================================
# parse_nessus
# ============================================

NESSUS_XML_TEMPLATE = """<?xml version="1.0"?>
<NessusClientData_v2>
  <Report>
    <ReportHost name="10.0.0.5">
      <HostProperties>
        <tag name="host-fqdn">host1.example.local</tag>
        <tag name="operating-system">Linux Kernel 5.x</tag>
      </HostProperties>
      <ReportItem pluginID="12345" pluginName="Missing SMB Signing" severity="2" port="445" protocol="tcp" svc_name="smb">
        <description>SMB signing is not enforced.</description>
        <solution>Enable SMB signing.</solution>
        <plugin_output>Detected on port 445.</plugin_output>
        <cve>CVE-2020-0001</cve>
      </ReportItem>
      <ReportItem pluginID="67890" pluginName="Informational Finding" severity="0" port="0" protocol="tcp" svc_name="general">
        <description>Informational only.</description>
        <solution>N/A</solution>
      </ReportItem>
    </ReportHost>
    <ReportHost name="10.0.0.6">
      <ReportItem pluginID="11111" pluginName="Outdated OpenSSH" severity="3" port="22" protocol="tcp" svc_name="ssh">
        <description>Outdated OpenSSH version detected.</description>
        <solution>Upgrade OpenSSH.</solution>
      </ReportItem>
    </ReportHost>
  </Report>
</NessusClientData_v2>
"""


@pytest.fixture
def nessus_file(tmp_path):
    # parse_nessus() only reads the file; it needs no config and creates no folders.
    file_path = tmp_path / "scan.nessus"
    file_path.write_text(NESSUS_XML_TEMPLATE)
    return file_path


def test_parse_nessus_returns_one_target_per_report_host(nessus_file):
    """parse_nessus produces one target per <ReportHost> in the .nessus file."""
    targets = parse_nessus(str(nessus_file))
    assert len(targets) == 2
    assert {t.host for t in targets} == {"10.0.0.5", "10.0.0.6"}


def test_parse_nessus_extracts_host_properties(nessus_file):
    """Host-level tags (host-fqdn, operating-system) are extracted into hostname/os."""
    targets = parse_nessus(str(nessus_file))
    host1 = next(t for t in targets if t.host == "10.0.0.5")

    assert host1.hostname == "host1.example.local"
    assert host1.os == "Linux Kernel 5.x"


def test_parse_nessus_extracts_finding_fields(nessus_file):
    """Each <ReportItem> becomes a finding with its plugin/port/protocol/description/
    plugin_output fields correctly extracted; <solution> and CVEs are not read."""
    targets = parse_nessus(str(nessus_file))
    host1 = next(t for t in targets if t.host == "10.0.0.5")

    assert len(host1.targetVulns) == 2
    smb_finding = next(f for f in host1.targetVulns if f.plugin_id == "12345")

    assert smb_finding.id == "T0.V0" and smb_finding.plugin_name == "Missing SMB Signing"
    assert [(i.port, i.protocol, i.service, i.output) for i in smb_finding.instances] == [(445, "tcp", "smb", "o1")]
    assert smb_finding.description == "SMB signing is not enforced."
    assert smb_finding.plugin_outputs == {"o1": "Detected on port 445."}
    assert not hasattr(smb_finding, "cve") and not hasattr(smb_finding, "solution")


# ============================================
# Combining: one finding per vulnerability on a host, with the first item's id
# ============================================

def items(*rows):
    """Report items as (pluginID, severity, description, port, protocol, svc_name, plugin_output)."""
    return "".join(
        f'<ReportItem pluginID="{pid}" pluginName="name {pid}" severity="{sev}" port="{port}" protocol="{proto}" '
        f'svc_name="{svc}"><description>{desc}</description>'
        + (f"<plugin_output>{out}</plugin_output>" if out is not None else "") + "</ReportItem>"
        for pid, sev, desc, port, proto, svc, out in rows)


def grouped(tmp_path, *hosts):
    """Parse a report with these (host, items): each host's combined findings, {host: [findings]}."""
    body = "".join(f'<ReportHost name="{h}"><HostProperties/>{rows}</ReportHost>' for h, rows in hosts)
    path = tmp_path / "scan.nessus"
    path.write_text(f'<NessusClientData_v2><Report name="r">{body}</Report></NessusClientData_v2>')
    return {t.host: t.targetVulns for t in parse_nessus(str(path))}


def instances(finding):
    return [(i.port, i.protocol, i.service, i.output) for i in finding.instances]


def test_the_same_vulnerability_on_several_ports_is_one_finding_with_each_output_once(tmp_path):
    findings = grouped(tmp_path, ("10.0.0.1", items(
        ("100", 2, "TLS", 443, "tcp", "https", "cert A"),
        ("200", 3, "SSH", 22, "tcp", "ssh", "banner"),
        ("100", 2, "TLS", 8443, "tcp", "https", "cert A"),
        ("100", 2, "TLS", 9443, "tcp", "https", "cert B"),
    )))["10.0.0.1"]
    tls, ssh = findings
    assert (tls.id, ssh.id) == ("T0.V0", "T0.V1")  # the first item's id, in report order
    assert instances(tls) == [(443, "tcp", "https", "o1"), (8443, "tcp", "https", "o1"), (9443, "tcp", "https", "o2")]
    assert tls.plugin_outputs == {"o1": "cert A", "o2": "cert B"}
    assert (tls.plugin_id, tls.plugin_name, tls.severity, tls.description) == ("100", "name 100", 2, "TLS")
    assert instances(ssh) == [(22, "tcp", "ssh", "o1")] and ssh.plugin_outputs == {"o1": "banner"}


def test_different_severity_or_description_and_items_without_a_plugin_id_stay_separate(tmp_path):
    findings = grouped(tmp_path, ("10.0.0.1", items(
        ("100", 2, "TLS", 443, "tcp", "https", "x"),
        ("100", 3, "TLS", 8443, "tcp", "https", "x"),     # another Nessus severity
        ("100", 2, "TLS v2", 9443, "tcp", "https", "x"),  # another description
        ("", 1, "manual", 80, "tcp", "www", "x"),
        ("", 1, "manual", 80, "tcp", "www", "x"),         # no plugin id: never grouped
    )))["10.0.0.1"]
    assert [f.id for f in findings] == ["T0.V0", "T0.V1", "T0.V2", "T0.V3", "T0.V4"]


def test_findings_on_different_hosts_are_never_grouped(tmp_path):
    rows = items(("100", 2, "TLS", 443, "tcp", "https", "x"))
    by_host = grouped(tmp_path, ("10.0.0.1", rows), ("10.0.0.2", rows))
    assert [[f.id for f in fs] for fs in by_host.values()] == [["T0.V0"], ["T1.V0"]]


def test_exact_duplicates_are_kept_once_and_one_port_can_have_two_outputs(tmp_path):
    finding, = grouped(tmp_path, ("10.0.0.1", items(
        ("100", 2, "TLS", 443, "tcp", "https", "a"),
        ("100", 2, "TLS", 443, "tcp", "https", "a"),  # an exact duplicate
        ("100", 2, "TLS", 443, "tcp", "https", "b"),  # the same port, other evidence
        ("100", 2, "TLS", 443, "udp", "https", "a"),
    )))["10.0.0.1"]
    assert instances(finding) == [(443, "tcp", "https", "o1"), (443, "tcp", "https", "o2"), (443, "udp", "https", "o1")]


def test_ports_are_numbers_and_an_instance_without_output_has_none(tmp_path):
    findings = grouped(tmp_path, ("10.0.0.1", items(
        ("100", 0, "host", 0, "tcp", "general", None),
        ("200", 1, "named", "dns", "udp", "dns", ""),
    )))["10.0.0.1"]
    assert [instances(f) for f in findings] == [[(0, "tcp", "general", "")], [("dns", "udp", "dns", "")]]
    assert [f.plugin_outputs for f in findings] == [{}, {}]


def test_the_same_report_always_gives_the_same_findings_and_ids(tmp_path):
    raw = [(str(100 + k % 7), k % 3, f"d{k % 7}", 1000 + k, "tcp", "s", f"out {k % 4}") for k in range(60)]
    rows = items(*raw)
    first = grouped(tmp_path, ("10.0.0.1", rows), ("10.0.0.2", rows))
    again = grouped(tmp_path, ("10.0.0.1", rows), ("10.0.0.2", rows))
    assert {h: [f.model_dump() for f in fs] for h, fs in first.items()} == \
           {h: [f.model_dump() for f in fs] for h, fs in again.items()}
    assert len(first["10.0.0.1"]) < 60  # grouped
    # Nothing is lost: each report item is one instance of the finding with its plugin, with its own output.
    for host, findings in first.items():
        found = [(f.plugin_id, f.severity, f.description, i.port, i.protocol, i.service, f.plugin_outputs.get(i.output, ""))
                 for f in findings for i in f.instances]
        assert sorted(found) == sorted((pid, sev, desc, port, proto, svc, out) for pid, sev, desc, port, proto, svc, out in raw)


# ============================================
# to_finding: today's format for the analysis
# ============================================

def test_a_finding_with_one_instance_becomes_exactly_todays_finding(tmp_path):
    finding, = grouped(tmp_path, ("10.0.0.1", items(("100", 2, "TLS", 443, "tcp", "https", "cert"))))["10.0.0.1"]
    assert to_finding(finding) == Finding(id="T0.V0", host="10.0.0.1", description="TLS", port="443", protocol="tcp",
                                          svc_name="https", plugin_output="cert")


def test_the_same_output_on_several_ports_is_given_once(tmp_path):
    finding, = grouped(tmp_path, ("10.0.0.1", items(
        ("100", 2, "TLS", 443, "tcp", "https", "cert"), ("100", 2, "TLS", 8443, "tcp", "https", "cert"))))["10.0.0.1"]
    analysed = to_finding(finding)
    assert (analysed.port, analysed.protocol, analysed.svc_name, analysed.plugin_output) == ("443, 8443", "tcp", "https", "cert")


def test_different_outputs_are_labelled_with_every_place_that_gave_them(tmp_path):
    finding, = grouped(tmp_path, ("10.0.0.1", items(
        ("100", 2, "TLS", 443, "tcp", "https", "A"),
        ("100", 2, "TLS", 53, "udp", "", "B"),
        ("100", 2, "TLS", 8443, "tcp", "https", "A"),
        ("100", 2, "TLS", 9443, "tcp", "https", None),  # no output: listed in port, under no label
    )))["10.0.0.1"]
    analysed = to_finding(finding)
    assert (analysed.port, analysed.protocol, analysed.svc_name) == ("443, 53, 8443, 9443", "tcp, udp", "https")
    assert analysed.plugin_output == "[443/tcp https, 8443/tcp https]\nA\n\n[53/udp]\nB"
