# Reading the Nessus report and grouping findings

How a `.nessus` report becomes the findings that the analysis works on (Section 4.1 of the paper).

Code: `src/cli/cli_input.py` (parsing, grouping, conversion) and `load_report` in `src/cli/commands/nessus_analys.py` (when the report is read, and what is saved).

## Overview

```
report.nessus ──parse_nessus──► nessusVuln per <ReportItem>        (no id yet)
                 combine_vulns ─► nessusFinding per vulnerability   (id of its first item)
                 saved once ───► <project>/metadata/<host>.json + report.json
get_targets ──── to_finding ───► Finding per nessusFinding          (what the models see)
```

## 1. When the report is read: `load_report`

A project reads its report once, on its first run. Later runs load what was saved, so every model in the project works on exactly the same findings and ids.

| Project state | What happens |
|---|---|
| Has `report.json` | Its `format` must be `METADATA_FORMAT` (2), or the run stops. If `-r` is given, the file's SHA-256 must match the saved `sha256`, or the run stops, because another report would give other ids. Then `metadata/<host>.json` is loaded for every host in `report.json`. A missing or damaged host file stops the run. The report itself is not read. |
| Has model folders but no `report.json` | Stops: the project was made by an older version. |
| No `report.json` and no `-r` | Stops and asks for `-r`. |
| No `report.json`, `-r` given | First run: parse and group the report, stop if two hosts would get the same folder name, save one `metadata/<host>.json` per host, then save `report.json` last. Because it's saved last, `report.json` only exists when every host file was written. |

`report.json` (`ReportInfo`) holds `format`, `sha256` (of the whole report file), `file` (its name) and `hosts` (in report order).

At the start of every run, the terminal shows: `Report: N target(s), X report item(s) combined into Y finding(s)`.

`--target` and `--target-file` then choose hosts from what was loaded (`get_targets`).

## 2. Parsing: `parse_nessus`

One `nessusTarget` per `<ReportHost>`, in report order. Its `target_index` is the host's position (0, 1, …).

- **Host facts:** `host` is the `name` attribute. `hostname` comes from the `host-fqdn` tag, and `os` from `operating-system`.
- **Report items:** each `<ReportItem>` becomes a `nessusVuln`. It has `port`, `protocol`, `svc_name`, `pluginID`, `pluginName` and `severity` (Nessus 0–4) from the attributes, and `description` and `plugin_output` from the child elements, trimmed. A missing value becomes `""`, and a missing severity becomes 0.
- **Not read:** `<solution>`, `<cve>` and the other plugin fields. The models research CVEs themselves in enrich.
- `report_items` records how many items the host had before grouping.

## 3. Grouping: `combine_vulns` and `_combine`

The items of one host are grouped into one `nessusFinding` per vulnerability. Hosts are never grouped with each other.

**Grouping key:** items with the same `(plugin_id, severity, description)` are one finding. An item without a plugin id can't be matched, so it stays on its own.

**Order:** findings are in the order their first item appears in the report.

**Id:** `T<target_index>.V<index of the first item>`, for example `T0.V21`. The index counts all of the host's report items, starting at 0. So ids skip numbers: the items in between became instances of earlier findings. A host with 1,954 items and 30 findings can have `T0.V1953`. The same report always gives the same ids.

**Instances:** each item becomes an `Instance` with `port`, `protocol`, `service` and `output`.
- `port` is a number when the report's port is one (port 0 means the host itself), and text otherwise.
- `output` names the item's evidence in `plugin_outputs` (`o1`, `o2`, …), or is `""` when the item has none.
- An exact duplicate (same port, protocol, service and output) is kept once.
- One port can have two instances when it gave two different outputs.

**Outputs:** `plugin_outputs` stores each different `plugin_output` text once, by name. Outputs are compared as exact text.

### Example

Three items of plugin 100 on one host:

| Item | Port | Output |
|---|---|---|
| 0 | 443/tcp https | `cert A` |
| 2 | 8443/tcp https | `cert A` |
| 3 | 9443/tcp https | `cert B` |

These become one finding:

```json
{"id": "T0.V0", "plugin_id": "100", "severity": 2,
 "instances": [{"port": 443,  "protocol": "tcp", "service": "https", "output": "o1"},
               {"port": 8443, "protocol": "tcp", "service": "https", "output": "o1"},
               {"port": 9443, "protocol": "tcp", "service": "https", "output": "o2"}],
 "plugin_outputs": {"o1": "cert A", "o2": "cert B"}}
```

## 4. What the models see: `to_finding`

Each saved `nessusFinding` is converted to the analysis' `Finding` when the run starts. The saved metadata is not changed.

- `port`, `protocol` and `svc_name` list each value once, in instance order, joined by `", "`. For example, `port: "443, 8443, 9443"`.
- `plugin_output`:
  - no output: `""`
  - one output, however many instances share it: the text as it is
  - several outputs: each one under a label listing every place that gave it:

    ```
    [443/tcp https, 8443/tcp https]
    cert A

    [9443/tcp https]
    cert B
    ```
- A finding with one instance is exactly what it was before grouping existed.

The analysis graph then works on these `Finding`s (see `analysis-graph.md`).

## Known limits

- **Outputs that only repeat their own port aren't merged.** For example, an open-port plugin writes "Port 443/tcp was found to be open." for each port. Every line differs, so 886 open ports give 886 outputs, each with its own label. In one of the evaluated reports, this made a 70,062-character `plugin_output`. Strip then has to shorten it, and some models loop while doing so (see `analysis-graph.md`).
- **`svc_name` is a separate list,** so on its own it doesn't say which service is on which port. Only the output labels keep that link.
- **The protocol isn't in `port`,** so 53/tcp and 53/udp show as one `53` there.
- **Changing grouping or ids needs a new project folder.** Existing projects keep their saved metadata, and `METADATA_FORMAT` stops a project made by another format.

