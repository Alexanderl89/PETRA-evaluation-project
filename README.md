# PETRA documentation

Supplementary material for the paper *PETRA: An LLM Agent Pipeline for Prioritization, Enrichment and Triage of Reconnaissance Artifacts*.
The paper describes the pipeline and the evaluation in short form. These documents give the full details.
The agents' prompts are in [`src/agents/prompts/`](src/agents/prompts/).

## Contents

|Document|What it covers|Paper section|
|-|-|-|
|[docs/pipeline-formal.md](docs/pipeline-formal.md)|Formal definition of every stage, the budgets, the ranking algorithm and the validation rules|4|
|[docs/parsing-and-grouping.md](docs/parsing-and-grouping.md)|How a `.nessus` report becomes findings: parsing, grouping, identifiers|4.1|
|[docs/analysis-graph.md](docs/analysis-graph.md)|The per-target analysis in the code: strip, triage, enrich, retries, resuming|4.2, 4.4|
|[docs/ranking.md](docs/ranking.md)|The global ranking in the code: rounds, retries, saved results|4.3, 4.4|
|[docs/model-selection.md](docs/model-selection.md)|How the models were selected, step by step|5.2|
|[docs/inference-setup.md](docs/inference-setup.md)|Hardware, llama.cpp setup and the settings of every model|5.2|
|[evaluation/README.md](evaluation/README.md)|The reports, the selections, the metrics, the blind evaluation, and how to run every evaluation script, including the RQ1 and RQ2 tables|5.1, 5.3–5.5, 6|

## Repository layout

```
PETRA-evaluation-project/
├── README.md                  this file
├── LICENSE
├── main.py                    PETRA's command line (python main.py --help)
├── pyproject.toml, uv.lock    the Python dependencies
├── setup.sh                   fetches HackTricks and the EPSS snapshot, and starts the local services
├── docker-compose.yml         the local services: NVD, CISA KEV and Exploit-DB mirrors, SearXNG and its MCP server
├── model_config.json          the model server PETRA talks to, and the default model
├── src/                       the pipeline
├── tests/                     tests of the pipeline and the evaluation scripts
├── config/
│   ├── llama-preset.ini       the llama.cpp preset used in the paper
│   ├── llama-cpp-version.txt  the llama.cpp build and hardware used
│   ├── run_llama-server.sh    starts llama-server with the preset, from the repository root
│   ├── model-revisions.json   the exact Hugging Face revision of every model
│   └── get_models.py          downloads those revisions and converts them to Q8_0 GGUF in models/
├── model_selection/
│   ├── select_models.py                  the filtering script
│   ├── models_snapshot_2026-11-25.csv    the Hugging Face Hub snapshot
│   ├── models_candidates_2026-11-25.csv  left after the automatic filters
│   └── models_selected_2026-11-25.csv    the selected models
├── docs/                      the documents above
├── evaluation/
│   ├── README.md              the evaluation, and how to run it
│   ├── report_data.py         the shared code that reads a report: output folder and .nessus file
│   ├── collect_reports.py     collects the rankings, selections and texts of one report
│   ├── build_blind_pages.py   builds the blind-evaluation page for one report
│   ├── blind_eval_template.html  the page the blind evaluation is done in
│   ├── collect_analysis.py    the analysis workbook: selections and severity counts per report
│   ├── rq1_table.py           prints the RQ1 table (Table 2)
│   ├── rq2_recall_ndcg.py     nDCG and recall for RQ2 (Table 3)
│   ├── rq2_baselines.py       the Nessus and EPSS baselines for RQ2, and the models' one-per-plugin values
│   ├── tool_inputs.py         lists what the models sent to their tools
│   ├── nessus_info.py         scan settings, item and finding counts of .nessus files, without hostnames or IPs
│   └── results/
│       ├── rq2_r3.json                   the RQ2 input: positions of the selections and rankings on R3
│       └── rq2_baselines_r3.json         the baselines' metrics and tie groups on R3, without ids or scores
├── models/                    the GGUF models (not committed; made by config/get_models.py)
├── resources/                 HackTricks, the EPSS snapshot and the SearXNG settings (not committed; made by setup.sh)
└── output/                    one folder per project (not committed; made by PETRA)
```

## Running PETRA

1. **Python.** Install the dependencies with `uv sync` (Python 3.14 or later).
2. **Tools.** Run `./setup.sh` with Docker running. It clones HackTricks and downloads the EPSS snapshot into `resources/`, starts the services in `docker-compose.yml`, and fetches the Exploit-DB, CISA KEV and NVD databases. Running it again removes the containers' data and fetches the databases anew.
3. **Models.** Download and convert the models with `LLAMA_CPP=/path/to/llama.cpp python config/get_models.py` (see [docs/model-selection.md](docs/model-selection.md)), then start the server with `config/run_llama-server.sh`. It listens on port 8071, which `model_config.json` points to. `python main.py list-models` shows the models it offers.
4. **Keys.** The web search and advisory tools read `TAVILY_API_KEY`, `GITHUB_TOKEN` and `CIRCL_API_KEY` from the environment or from a `.env` file in the repository root, which is not committed.
5. **Run.** Analyse a report with one model, or with every model the server offers, and rank the findings:

   ```bash
   python main.py nessus-analysis -r report.nessus -o sectest_r1 -m Qwen3.6-35B-A3B -p
   python main.py nessus-analysis -o sectest_r1 --all-models -p    # later runs use the report saved in the project
   ```

   The results go to `output/sectest_r1/`: each model's per-target states, traces and ranking, and an HTML report. `python main.py report -o sectest_r1` rebuilds the HTML report, and `python main.py show-trace <trace file>` prints a trace.

## Data

The Nessus reports come from real engagements and contain confidential client data.
They are not published, and neither are the per-target states, logs, traces, collected evaluation data, blind pages or answers, which contain the same data.
The published results in `evaluation/results/` hold only counts, metrics and finding identifiers (for example `T3.V12`).
