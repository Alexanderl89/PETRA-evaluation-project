# Evaluation

This document gives the full details of the evaluation that Sections 5.1 and 5.3–5.5 of the paper summarize, with the results of Section 6,, and how to run it.
The scripts in this folder collect the data from PETRA's output, build the blind-evaluation pages, print the RQ1 table, and compute the RQ2 metrics and baselines. The published results are in [`results/`](results/).

## Reports

| Report | Scan | Endpoints | Report items | Findings after grouping | Above Info (Nessus) | Used in |
|---|---|---|---|---|---|---|
| R1 | External, customer 1 | 2 | 3,876 | 44 | 1 | RQ1, RQ3 |
| R2 | External, customer 2 | 155 | 698 | 627 | 8 | RQ1, RQ3 |
| R3 | Internal, customer 2 | 322 | 13,328 | 8,526 | 1,045 | RQ1, RQ2, RQ3 |

Report items count the same issue separately for each endpoint and port. Findings are counted after grouping (see [parsing-and-grouping.md](../docs/parsing-and-grouping.md)).
The scans were run with Nessus 10.12.6 without credentials. `python evaluation/nessus_info.py <file.nessus> ...` prints a report's scan settings (from plugin 19506), hosts and report items per severity, without hostnames, IP addresses or plugin output. It also counts the findings with PETRA's grouping, which gives the findings and the above-Info counts in the table.
Recall and nDCG (RQ2) are computed only for R3. P1 selected two vulnerabilities on each external report, which is too few for ranking metrics.

## Participants

| Label | Experience | Role |
|---|---|---|
| P1 | More than ten years | Reference for RQ2, and judge in the blind evaluation (RQ3) |
| P2 | Three to five years | Reference point in RQ2, and one of the lists in RQ3 |
| P3 | Less than one year | Reference point in RQ2, and one of the lists in RQ3 |

P2 performed the penetration tests behind all three reports. P1 took part in earlier rounds of the recurring test behind R2 and R3. P3 had no prior knowledge of the environments.

## Selections

Before seeing any output from PETRA, each pentester independently reviewed each Nessus report and selected the findings they considered most relevant for manual investigation:

- at most five positions, most important first, in a single list across all targets of the report;
- a position can hold several findings, for example the same vulnerability on several hosts;
- fewer positions, or none, if fewer findings were considered worth investigating. P2 selected nothing on R1 and R2.

## Running the evaluation

All scripts are run from the repository root with the project's Python (`.venv/bin/python` if `python` is not on the path). `--report` always takes a report by its folder name under `output/`, not a path. The scripts read a report through `report_data.py`, which holds the shared code: the findings, the models' rankings and states, the selection files and their checks, and the `.nessus` file with PETRA's grouping.

| Step | Script | Reads | Writes | Used for |
|---|---|---|---|---|
| 2 | `collect_reports.py` | `output/<folder>/` | `evaluation/data/<folder>.json` | the blind pages |
| 3 | `build_blind_pages.py` | `evaluation/data/<folder>.json` | `evaluation/blind/<name>.html` and `key_<name>.json` | RQ3 |
| 5 | `collect_analysis.py` | `output/<folder>/` | `evaluation/workbook/analysis.xlsx` | RQ1 and the analysis of the selections |
| 6 | `rq1_table.py` | numbers in the script, from the workbook | the terminal | RQ1 table (Table 2) |
| 7 | `rq2_recall_ndcg.py` | `evaluation/results/rq2_r3.json` | the terminal | RQ2 table (Table 3) |
| 8 | `rq2_baselines.py` | the report's `.nessus` file, `output/<folder>/`, the EPSS snapshot and `rq2_r3.json` | `evaluation/results/rq2_baselines_r3.json`, `evaluation/data/rq2_baselines_r3.json` and the terminal | RQ2 baselines and the models' one-per-plugin values (Table 3) |
| – | `nessus_info.py` | `.nessus` files | the terminal | the scan settings, report items and findings in the Reports table |
| – | `tool_inputs.py` | the traces in `output/<folder>/` | the terminal | checking what the models sent to outside services |

The commands below assume that the output folder of report R<n> is `output/sectest_r<n>`.

In short, once the selection files are in place:

```bash
python evaluation/collect_reports.py --report sectest_r1 --report sectest_r2 --report sectest_r3
python evaluation/build_blind_pages.py --report sectest_r1 --name R1
python evaluation/build_blind_pages.py --report sectest_r2 --name R2
python evaluation/build_blind_pages.py --report sectest_r3 --name R3
python evaluation/collect_analysis.py --report sectest_r1=R1 --report sectest_r2=R2 --report sectest_r3=R3
python evaluation/rq1_table.py
python evaluation/rq2_recall_ndcg.py evaluation/results/rq2_r3.json
python evaluation/rq2_baselines.py --report sectest_r3
```

`evaluation/data/`, `evaluation/blind/` and `evaluation/workbook/` hold report data and are not committed. `evaluation/results/` holds only counts, metrics and finding ids, and is published.

### 1. The pentesters' selections

Each pentester's selection for a report is a JSON file in the report's output folder, named `p1_*.json`, `p2_*.json` or `p3_*.json`. For example, `output/sectest_r3/p1_r3.json` is P1's selection for R3. Only the start of the name matters.

```json
{"ids": ["T0.V1946", ["T0.V1930", "T1.V1914"]]}
```

- The outer list has at most five selections, most important first. A selection's position in the list is its rank.
- A selection is one finding id, or a list of ids that the pentester counts as the same vulnerability at one rank, for example one issue on several hosts. The ids do not need to have the same plugin ID. In the example, rank 2 is `T0.V1930` and `T1.V1914`.
- An empty list (`{"ids": []}`) means the pentester selected nothing.
- The ids are PETRA's finding ids, `T<target>.V<n>` (see [parsing-and-grouping.md](../docs/parsing-and-grouping.md)). They are listed in `output/<folder>/metadata/*.json` and shown in the HTML report.

The files are checked when they are read (`report_data.py`), by `collect_reports.py` and `collect_analysis.py` alike. They stop on an unknown id, an empty selection, an id selected twice, or more than five selections. A missing file is only noted.

### 2. Collecting the data for the blind pages

```bash
python evaluation/collect_reports.py --report sectest_r1 --report sectest_r2 --report sectest_r3
```

For each report, the script writes `evaluation/data/<folder>.json`. The file holds:

- every ranked model's top 10;
- the pentesters' selections;
- what each model wrote about its top five;
- the Nessus data for the findings in any of these lists.

The script stops if a ranked finding has no enrichment result.
The blind pages are built only from these files, so run the script again whenever a selection file or a model's run changes.

### 3. Building the blind pages

```bash
python evaluation/build_blind_pages.py --report sectest_r1 --name R1
python evaluation/build_blind_pages.py --report sectest_r2 --name R2
python evaluation/build_blind_pages.py --report sectest_r3 --name R3
```

Each command writes two files to `evaluation/blind/`:

- `R1.html` is the page that is sent to P1. It holds every model's top five and the lists of P2 and P3, under random letters. P1's own list and empty lists are left out. A selection of several findings is shown by its first finding only.
- `key_R1.json` maps each letter to a model or pentester, and is never sent. The letters are seeded by `--name`, so a rebuild gives the same letters.

The script prints the lists it used. If it says that a pentester "has no list", the collected data has no selection for that pentester.

### 4. P1's answers

P1 opens the page offline in a browser, ranks the lists (step 1), submits, and then rates each model's enriched findings (step 2). The answers are kept in the browser while P1 works.
P1 sends back either a copy of the page with the answers included ("Spara kopia att skicka tillbaka") or only the answers as JSON ("Ladda ner svar som JSON"):

| Field | Contents |
|---|---|
| `data_hash`, `title` | Which page the answers belong to |
| `rater`, `saved`, `step1_done` | Who answered, the time of the last change, and when step 1 was submitted |
| `lists.<letter>` | `position` (1 = best) and an optional `comment` |
| `justifications.<letter>` | `correct` and `useful` (0–2) and an optional `comment` for that model's top five |

The letters are mapped back to models and pentesters with the key file.

### 5. The analysis workbook

```bash
python evaluation/collect_analysis.py --report sectest_r1=R1 --report sectest_r2=R2 --report sectest_r3=R3
```

`--report` is a folder name under `output/`, optionally followed by `=` and the sheet name. The script reads the output folders directly, so it does not need step 2.
It writes `evaluation/workbook/analysis.xlsx`, with one sheet per report and a `Totalt` sheet that sums the count tables over the reports. Each report sheet has these tables:

- **Findings som pentestarna valt:** one column per finding selected by any pentester (`Finding-id`), in order of first selection. The rows give:
  - `P1 plats` to `P3 plats`: each pentester's rank for the finding (findings selected together share the rank);
  - `Nessus severity`: I, L, M, H or C;
  - one row per model: the finding's place in the model's top 10 and the model's severity, written `1 (M)` for place 1 at Medium, or `– (L)` if the finding is not in the top 10.
- **Antal findings per severity:** how many findings Nessus and each model rated Low, Medium, High and Critical, their sum (`Summa över Info`), Info, and all findings.
- **Modellen gav samma severity som Nessus:** per model, how many findings it rated the same as Nessus, out of how many, and the share.
- **Findings som Nessus satte till Info:** per model, the severities it gave those findings.

Each count table is given twice: for all findings (`alla findings`) and for the findings that no pentester selected (`findings som ingen pentestare valt`). In the second version of the last two tables, findings that both Nessus and the model rated Info are left out. The last table is then titled **Nessus satte Info, ingen pentestare valde, modellen satte över Info: antal per severity**: per model, how many such findings it rated Low, Medium, High and Critical.
Models without a saved ranking have not finished the report and are left out of its sheet; the script prints which ones. Until every model has finished every report, the rows of the `Totalt` sheet cover different reports and cannot be compared.

### 6. The RQ1 table

```bash
python evaluation/rq1_table.py            # table on the terminal
python evaluation/rq1_table.py --latex    # also LaTeX table rows
```

The script prints Table 2 of the paper: per report, one row each for Nessus and every model:

- **Cov.:** how many of the findings selected by any pentester it rated above Info, out of all selected findings;
- **>Info:** how many findings it rated above Info;
- **H/C:** how many findings it rated High or Critical;
- **Over.:** how many findings it rated High or Critical that Nessus rated Info and no pentester selected (not for Nessus).

The numbers are entered in the script by hand from the workbook (step 5):

- `SELECTED[report]`: the number of findings selected by any pentester, that is, `Alla findings` in **Antal findings per severity** for all findings minus the same for the unselected findings (the Nessus row);
- `DATA[report][source] = (selected above Info, [(total, Nessus Info and not selected) for Low, Medium, High, Critical])`:
  - selected above Info: `Summa över Info` in **Antal findings per severity** for all findings minus the same for the unselected findings;
  - total: the Low to Critical columns of **Antal findings per severity** for all findings;
  - Nessus Info and not selected: the Low to Critical columns of **Nessus satte Info, ingen pentestare valde, modellen satte över Info**.

A source missing from a report is printed as "not run".

### 7. The RQ2 metrics

```bash
python evaluation/rq2_recall_ndcg.py evaluation/results/rq2_r3.json           # table on the terminal
python evaluation/rq2_recall_ndcg.py evaluation/results/rq2_r3.json --latex   # also LaTeX table rows
```

The script prints P1's selections with their relevance, then nDCG@5, nDCG@10, Recall@5 and Recall@10 for every model and for P2 and P3. Cutoff 10 is left out for the pentesters, whose lists have at most five positions.

`evaluation/results/rq2_r3.json` is written by hand, from the pentesters' selection files (step 1) and each model's top 10:

```json
{
  "report": "R3",
  "reference": "P1",
  "vulnerabilities": {"1": ["T3.V12", "T7.V40"]},
  "pentesters": {"P1": {"T3.V12": 1, "T7.V40": 1}, "P2": {}, "P3": {}},
  "models": {"Qwen3.6-35B-A3B": {"T7.V40": 1, "T5.V8": 5}}
}
```

- **`vulnerabilities`** groups findings that count as the same vulnerability, under any label. A finding that is not listed is its own vulnerability.
- **`pentesters`** gives each pentester's position (1–5) for every finding they selected. Findings at the same position share it, as in the selection files.
- **`models`** gives each model's position (1–10) for the findings in its top 10. Findings outside the top 10 are left out.
- **`reference`** is the list the others are measured against (P1).

Add a model to `models` when its run on R3 is finished.
The file is also the record of each selection's position in each ranking, which the paper refers to.

### 8. The RQ2 baselines

```bash
python evaluation/rq2_baselines.py --report sectest_r3
```

The script reads the findings from the report's `.nessus` file with PETRA's grouping, since PETRA does not keep the CVEs and CVSS scores. The file is found by its name in `output/<folder>/report.json`, or given with `--nessus`. The script stops if its sha256 differs from the one in `report.json`, or if the ids it forms differ from the report's saved metadata. EPSS scores come from the snapshot in `resources/epss/` that the models used.

It has two baselines, each also given as one per plugin:

| Baseline | Ranks by |
|---|---|
| Nessus | Nessus severity, the highest CVSS v3.1 base score, CVSS v2; a missing CVSS score is lowest within its severity |
| EPSS | the highest EPSS score of the finding's CVEs only; a finding without a CVE, or whose CVEs have no EPSS score, is lowest |

Report order no longer breaks ties. Findings with the same scores form a tie group, and every metric is the expected value over all orderings within each tie group (McSherry & Najork 2008), so recall can be fractional. It is computed exactly: a selection counts at its first finding, which lies in the earliest tie group holding one of its findings. If that group has $n$ findings (all of them, also those past place 10), $m$ of them from the selection, and starts at place $a$, the first one is at place $a+j-1$ with probability $\binom{n-j}{m-1} / \binom{n}{m}$.

**One per plugin.** For the baselines the plugin is the unit, scored by its best finding. The models get the same variant: findings whose plugin an earlier place already had are removed without refilling, so the list gets shorter. P2's and P3's lists are left as they are; the script prints whether they repeat a plugin from an earlier position.

**Widening by plugin ID.** A finding with the same plugin ID as a finding in one of P1's selections counts as part of that selection, for every list. This makes one per plugin well defined, and a model that picks the same plugin on another host counts as a hit.

The script stops if:

- `vulnerabilities` and P1's positions in `rq2_r3.json` disagree;
- a plugin belongs to more than one of P1's selections (one selection may hold several plugins);
- a place in a model's list holds more than one plugin.

It prints the tie groups that start in each baseline's top 10, with how many findings or plugins share the score and which of P1's selections are in them, then the metrics twice: recall as `1.43/5`, and as in the paper (a whole number when exact, two decimals when it is an expected value).
It writes two files, both with the metrics with two decimals and the EPSS snapshot's source, model version and score date:

- `evaluation/results/rq2_baselines_r3.json` (published): per baseline, the places and sizes of the tie groups in the top 10 and how many of P1's selections each holds, and the places where P2 and P3 repeat a plugin;
- `evaluation/data/rq2_baselines_r3.json` (client data, not published): the same with the ids, plugin IDs and scores.

The paper's results without the one-per-plugin rule are the baseline rows without "(one per plugin)".

### Checking what was sent to outside services

```bash
python evaluation/tool_inputs.py                       # every tool, every report under output/
python evaluation/tool_inputs.py --report sectest_r3   # one report (repeatable)
python evaluation/tool_inputs.py --tool tavily_search  # one tool (repeatable)
python evaluation/tool_inputs.py --web                 # only the web tools
python evaluation/tool_inputs.py > ~/tool_inputs.txt   # the list is long; save it outside the repository
```

The script reads every model's traces and prints the input it sent to its tools, per report, model and tool. Identical inputs are shown once, with a count; targets are not shown. By default it lists every tool, so that everything sent to an outside service can be checked. `--web` limits it to the web tools: `tavily_search`, `searxng_web_search` (`searxng_search` in older runs), `searxng_search_suggestions` and `web_url_read`. `hacktricks_search` searches a local copy of HackTricks and sends nothing out.
The output comes from the reports, so it is not published.

## RQ1: Severity compared with Nessus and the selections

A model's severity for a finding is the enrichment agent's final rating, or Info if the triage agent set the finding aside.
For Nessus and each model, per report:

- **Selected above Info:** how many of the findings selected by any pentester it rated above Info. Each finding counts separately, also when several findings share one position.
- **Above Info by severity:** how many findings it rated Low, Medium, High and Critical, and how many of these were selected.
- **Likely overrated:** findings that a model rated High or Critical, that Nessus rated Info, and that no pentester selected.

Above Info is a generous threshold, since it includes Low.
Nessus severity is based on the CVSS base score and is not a ground truth. A difference shows that the model's assessment departs from the scanner's, not that it is wrong. P1 judges whether the models' severities are justified in RQ3, as part of the correctness rating.

The counts come from the workbook (step 5). The selected findings are the difference between the two versions of **Antal findings per severity**. The likely overrated findings are the High and Critical columns of **Nessus satte Info, ingen pentestare valde, modellen satte över Info**.
Table 2 is printed by `rq1_table.py` (step 6).

The Discussion's counts for R3 follow from the same tables. Raised: the findings Nessus rated Info that the model rated above Info, the Low to Critical columns of **Findings som Nessus satte till Info** for all findings. Lowered: Nessus' findings above Info that the model rated Info, which is Nessus' `Summa över Info` minus (the model's `Summa över Info` minus raised).

## RQ2: Agreement with P1 on R3

Each model's top 10 for R3 is compared with P1's selection. As reference points, the same metrics are computed for the lists of P2 and P3, and for baselines that rank the findings by Nessus severity and EPSS (step 8).

**Selections.** Each of P1's positions $\ell \in \{1, \dots, 5\}$ is one selection $S_\ell$ with relevance $6 - \ell$, so 5 for the first position down to 1 for the fifth. A selection holds every finding of the vulnerabilities at that position: the pentesters select vulnerabilities, often on several hosts, whereas PETRA ranks findings per target, so one vulnerability can be several findings. $|S_P|$ is the number of P1's selections.

**Matching.** Every position of a list is one item: a place in a model's top 10, or a position in a pentester's list, which may hold several findings. Going down the list, an item matches the highest-ranked of P1's selections that one of its findings belongs to and that no earlier item has matched. It then gets that selection's relevance. Otherwise it gets 0: a miss, a further finding of a selection already matched, or an empty place. Every item keeps its position, so $\mathrm{pos}_Q(S_\ell)$ is the position of the item in ranking $Q$ that matched $S_\ell$.

**Recall at cutoff $c$.**

$$\mathrm{Recall}@c = \frac{|\{S_\ell \mid \mathrm{pos}_Q(S_\ell) \le c\}|}{|S_P|}, \qquad c \in \{5, 10\}.$$

The paper reports the numerator, the number of P1's selections found. For the baselines it is an expected value over tied scores and can be fractional (step 8).

**nDCG at cutoff $c$.** With $\mathrm{rel}(q_i)$ the relevance of the item at position $i$:

$$\mathrm{DCG}@c = \sum_{i=1}^{c} \frac{\mathrm{rel}(q_i)}{\log_2(i + 1)}, \qquad \mathrm{nDCG}@c = \frac{\mathrm{DCG}@c}{\mathrm{IDCG}@c},$$

where $\mathrm{IDCG}@c$ is the DCG of P1's own selections in P1's order, so a ranking that matches P1's selections in P1's order scores 1.

The pentesters' lists have at most five positions, so only $c = 5$ is reported for them.
The metrics are computed by `rq2_recall_ndcg.py` (step 7) with scikit-learn's `ndcg_score`.

## RQ3: Blind evaluation

All lists were anonymized and shown in random order in both steps.

1. **Ranking the lists.** For each report, P1 received the top five findings of each model's ranking and the lists of P2 and P3.
   - Empty lists were not included, since they cannot be compared with the other lists and would reveal their source.
   - Every list was shown with the same Nessus data for each finding: plugin name, description, and affected hosts and ports. No text written by the models was shown.
   - A pentester's position that holds several findings was shown by its first finding only, so that every list has at most five rows and the pentesters' lists cannot be told apart from the models' by their length.

   P1 ranked the lists, without ties, by how useful each would be as a starting point for manual investigation, and commented on each list.
2. **Rating the enriched findings.** Only after submitting the ranking did P1 see each model's enriched findings for its top five: title, summary, severity, justification, sources and PoC links. P1 then rated each model's top five on two criteria, with an optional comment:

| Criterion | Question | Scale |
|---|---|---|
| Correctness | Is what the justifications state about the vulnerabilities and the target correct, and is the given severity reasonable for the target? | 0 = contains errors or fabricated claims, 1 = partly correct, 2 = correct |
| Usefulness | Do the justifications help decide whether and how to test the vulnerabilities? | 0 = not useful, 1 = somewhat useful, 2 = very useful |

The paper reports each list's position in P1's ranking, and the ratings of each model, per report.

## Published data

The reports, the per-target states, the collected data, the blind pages and P1's answers contain client data and are not published.
What is published is in [`results/`](results/): the RQ2 input with each selection's position in each ranking, and the RQ2 baselines' metrics and tie groups without ids, plugin IDs or scores. These hold only counts, metrics and finding identifiers, such as `T3.V12`. The RQ1 counts are in `rq1_table.py`.
