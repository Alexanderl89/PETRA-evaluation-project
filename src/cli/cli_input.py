"""Read the command-line inputs: target lists, target files and the Nessus report."""
import logging
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Dict, List, Optional, Set, Union
from pydantic import BaseModel, ConfigDict, Field

from src.models.nessus_analys_models import Finding

logger = logging.getLogger("APP")


# ---------------------------------------------------------------------------
# Read in from command line
# ---------------------------------------------------------------------------
def parse_comma_separated(input_str: Optional[str]) -> List[str]:
    """The trimmed items of a comma-separated string, e.g. "a.com,b.com" -> ["a.com", "b.com"]."""
    if not input_str:
        return []
    
    items = [item.strip() for item in input_str.split(',') if item.strip()]
    
    logger.debug(f"Parsed {len(items)} items from comma-separated input")
    return items

# ---------------------------------------------------------------------------
# Read in from input file
# ---------------------------------------------------------------------------
def parse_input_file(file_path: Optional[Path | str]) -> List[str]:
    """The trimmed lines of a text file (one host per line), without empty lines and # comments."""

    if not file_path:
        return []
    path = Path(file_path)

    if not path.exists() or not path.is_file():
        logger.warning(f"File not found or path is not a valid file: {file_path}")
        return []
    
    logger.debug(f"Reading input from file: {file_path}")
    
    with path.open('r', encoding='utf-8') as f:
        lines = [line.strip() for line in f.readlines()]
    
    # Filter out empty lines and comments
    items_list = [line for line in lines if line and not line.startswith('#')]
    
    logger.debug(f"Parsed {len(items_list)} items from file: {file_path}")
    return items_list

# ---------------------------------------------------------------------------
# Read in a nessus cve report
# ---------------------------------------------------------------------------
class nessusVuln(BaseModel):
    """One report item as the report gives it, without an id; items of one vulnerability are combined later."""
    model_config = ConfigDict(extra="ignore")
    port: str = Field(description="Port reported by the scan")
    protocol: str = Field(description="Protocol reported by the scan")
    svc_name: str = Field(description="Service name reported by the scan")
    description: str = Field(description="summary of the finding")
    plugin_id: str = Field(description="plugin id for nessus vuln")
    plugin_name: str = Field(description="Human-readable name of the Nessus plugin that produced")
    plugin_output: str = Field(description="Scan evidence: raw plugin output")
    severity: int = Field(description="severity reported by nessus")

class Instance(BaseModel):
    port: Union[int, str] = Field(description="Port it was found on (0 for the host itself); text only when the report's port is not a number")
    protocol: str = Field(description="Transport protocol, e.g. 'tcp'", default="")
    service: str = Field(description="Service identified on the port, if any", default="")
    output: str = Field(description="Name of this instance's evidence in the finding's `plugin_outputs`, "
                        "or '' when it has none", default="")

class nessusFinding(BaseModel):
    """One vulnerability on one host, with every place it was found."""
    model_config = ConfigDict(extra="ignore")
    id: str = Field(description="The id of the first report item in the group, e.g. T0.V21")
    host: str = Field(description="Targets ip or url")
    hostname: str = Field(description="Targets hostname")
    os: str = Field(description="Operating system running on host")
    description: str = Field(description="summary of the finding")
    plugin_id: str = Field(description="plugin id for nessus vuln")
    plugin_name: str = Field(description="Human-readable name of the Nessus plugin that produced")
    severity: int = Field(description="severity reported by nessus")
    instances: List[Instance] = Field(description="Where it was found, in report order", default_factory=list)
    plugin_outputs: Dict[str, str] = Field(description="Each different plugin output once, by the name its "
                                           "instances use (o1, o2, ...)", default_factory=dict)

class nessusTarget(BaseModel):
    model_config = ConfigDict(extra="ignore")
    target_index : int = Field(description="Index of target")
    host: str = Field(description="Targets ip or url")
    hostname : str = Field(description="Targets hostname",default="")
    os: str = Field(description="Operating system running on host",default="")
    report_items: int = Field(description="How many report items the host had before they were combined", default=0)
    targetVulns : List[nessusFinding] = Field(description="The target's findings, each report item of one "
                                              "vulnerability combined into one", default_factory=list)

def parse_nessus(path: str) -> List[nessusTarget]:
    """Read a .nessus report into one target per ReportHost, with the items of each vulnerability combined into one finding."""
    tree = ET.parse(path)
    root = tree.getroot()
    hosts = []

    for i,report_host in enumerate(root.iter("ReportHost")):
        host = report_host.get("name","")
        target = nessusTarget(host=host,target_index=i)

        # host properties (hostname, OS, etc.)
        props = report_host.find("HostProperties")
        if props is not None:
            for tag in props.findall("tag"):
                if tag.get("name") == "host-fqdn":
                    target.hostname = tag.text or ""
                elif tag.get("name") == "operating-system":
                    target.os = tag.text or ""

        items = [nessusVuln(
                port=item.get("port",""),
                protocol=item.get("protocol",""),
                svc_name=item.get("svc_name",""),
                description=item.findtext("description", default="").strip(),
                plugin_id=item.get("pluginID",""),
                plugin_name=item.get("pluginName",""),
                plugin_output=item.findtext("plugin_output", default="").strip(),
                severity=int(item.get("severity","0") or "0"))
            for item in report_host.findall("ReportItem")]
        target.targetVulns = combine_vulns(target, items)
        target.report_items = len(items)
        logger.debug(f"{host}: {len(items)} report item(s) combined into {len(target.targetVulns)} finding(s)")
        hosts.append(target)

    logger.debug(f"Created {len(hosts)} targets from nessus report")
    return hosts


# ---------------------------------------------------------------------------
# Combine the report items of one host, and give the analysis today's format
# ---------------------------------------------------------------------------
def combine_vulns(target: nessusTarget, vulns: List[nessusVuln]) -> List[nessusFinding]:
    """One finding per vulnerability, in report order: items with the same plugin id, Nessus severity and description combined."""
    same: Dict[tuple, List[int]] = {}
    for index, vuln in enumerate(vulns):
        # An item without a plugin id cannot be matched with another, so it stays on its own.
        key = (vuln.plugin_id, vuln.severity, vuln.description) if vuln.plugin_id else ("item", index)
        same.setdefault(key, []).append(index)
    return [_combine(target, [vulns[k] for k in indexes], indexes[0]) for indexes in same.values()]


def _combine(target: nessusTarget, vulns: List[nessusVuln], first: int) -> nessusFinding:
    """One finding from the items of one vulnerability, with the id of the first one, each different output stored once and exact duplicates left out."""
    finding = nessusFinding(id=f"T{target.target_index}.V{first}", host=target.host, hostname=target.hostname,
                            os=target.os, description=vulns[0].description, plugin_id=vulns[0].plugin_id,
                            plugin_name=vulns[0].plugin_name, severity=vulns[0].severity)
    names: Dict[str, str] = {}  # output -> its name, o1, o2, ...
    seen: Set[tuple] = set()
    for vuln in vulns:
        output = names.setdefault(vuln.plugin_output, f"o{len(names) + 1}") if vuln.plugin_output else ""
        instance = Instance(port=_port(vuln.port), protocol=vuln.protocol, service=vuln.svc_name, output=output)
        if (instance.port, instance.protocol, instance.service, output) not in seen:
            seen.add((instance.port, instance.protocol, instance.service, output))
            finding.instances.append(instance)
    finding.plugin_outputs = {name: text for text, name in names.items()}
    return finding


def _port(value: str) -> Union[int, str]:
    """A report port as a number, or as the text it is when it is not one."""
    return int(value) if value.isdigit() else value


def to_finding(finding: nessusFinding) -> Finding:
    """The finding in the analysis' format: its ports, protocols and services listed, and its outputs labelled by where they were found."""
    def listed(values) -> str:
        return ", ".join(v for v in dict.fromkeys(str(value) for value in values) if v)
    return Finding(id=finding.id, host=finding.host, hostname=finding.hostname, os=finding.os,
                   description=finding.description, port=listed(i.port for i in finding.instances),
                   protocol=listed(i.protocol for i in finding.instances),
                   svc_name=listed(i.service for i in finding.instances),
                   plugin_output=_string_plugin_output(finding))


def _string_plugin_output(finding: nessusFinding) -> str:
    """The finding's outputs as one text: a single output as it is, several each under the instances that gave it."""
    if len(finding.plugin_outputs) <= 1:
        return next(iter(finding.plugin_outputs.values()), "")
    blocks = []
    for name, text in finding.plugin_outputs.items():
        where = ", ".join(_string_where(i) for i in finding.instances if i.output == name)
        blocks.append(f"[{where}]\n{text}")
    return "\n\n".join(blocks)


def _string_where(instance: Instance) -> str:
    """Where an instance was found, e.g. `443/tcp https`, `443/tcp` or `443`."""
    port = f"{instance.port}/{instance.protocol}" if instance.protocol else str(instance.port)
    return f"{port} {instance.service}" if instance.service else port
