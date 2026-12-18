"""Summarize scan settings and finding counts in .nessus files, without hostnames, IPs or plugin output."""
import sys
import xml.etree.ElementTree as ET
from collections import Counter, defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from report_data import read_nessus  # noqa: E402

SCAN_INFO_PLUGIN = "19506"
SAFE_KEYS = {
    "Nessus version", "Plugin feed version", "Scanner edition used", "Scan type",
    "Scan policy used", "Port scanner(s)", "Port range", "Credentialed checks",
    "Thorough tests", "Scan Start Date",
}
SEVERITY = {"0": "info", "1": "low", "2": "medium", "3": "high", "4": "critical"}


def scan_info_fields(output):
    """Return the allowed 'key : value' pairs from Nessus Scan Information plugin output."""
    fields = {}
    for line in output.splitlines():
        key, sep, value = line.partition(" : ")
        if sep and key.strip() in SAFE_KEYS:
            fields[key.strip()] = value.strip()
    return fields


def summarize(path):
    """Return scan settings and finding counts for one .nessus file as a dictionary."""
    hosts = ET.parse(path).getroot().findall(".//ReportHost")
    items = [(host.get("name"), item) for host in hosts for item in host.findall("ReportItem")]
    severities = Counter(SEVERITY.get(item.get("severity"), "?") for _, item in items)
    settings = defaultdict(Counter)
    for _, item in items:
        if item.get("pluginID") == SCAN_INFO_PLUGIN:
            for key, value in scan_info_fields(item.findtext("plugin_output", "")).items():
                settings[key][value] += 1
    petra = read_nessus(path)
    return {
        "hosts": len(hosts),
        "petra": len(petra),
        "petra_above_info": sum(f["severity"] > 0 for f in petra.values()),
        "raw": len(items),
        "severities": severities,
        "plugins": len({item.get("pluginID") for _, item in items}),
        "host_plugin_pairs": len({(host, item.get("pluginID")) for host, item in items}),
        "settings": settings,
    }


def print_summary(path, summary):
    """Print one file's summary in a readable form."""
    print(f"== {path}")
    print(f"Hosts: {summary['hosts']}")
    print(f"Raw findings: {summary['raw']}")
    print(f"By severity: {dict(summary['severities'])}")
    print(f"Non-Info: {summary['raw'] - summary['severities']['info']}")
    print(f"PETRA findings (plugin ID, severity and description per target): {summary['petra']}, "
          f"above Info: {summary['petra_above_info']}")
    print(f"Grouped per target (host, plugin ID): {summary['host_plugin_pairs']}")
    print(f"Unique plugin IDs: {summary['plugins']}")
    for key in sorted(summary["settings"]):
        values = "; ".join(f"{v} ({n} hosts)" for v, n in summary["settings"][key].most_common())
        print(f"{key}: {values}")
    if not summary["settings"]:
        print("No Scan Information output (plugin 19506) found.")
    print()


def main():
    """Summarize each .nessus file given on the command line."""
    for path in sys.argv[1:]:
        print_summary(path, summarize(path))


if __name__ == "__main__":
    main()