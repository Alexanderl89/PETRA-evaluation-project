# Model selection

This document describes in full how the models in Section 5.2 of the paper were selected.
The script, the snapshot of the Hugging Face Hub and the script's output are in [`model_selection/`](../model_selection/).
The exact revisions of the models that were run, and the script that downloads and converts them, are in [`config/`](../config/).

## Why open-weight models

We focused exclusively on open-weight models, for two reasons.
First, the data handled in our tests is confidential and must not be sent to external services, so the models have to run on our own infrastructure.
Second, we wanted to evaluate how well common and widely used open-weight models suit this kind of work.

## Why a selection procedure

There is a vast number of open-weight models, and many variants of the same models.
According to Hugging Face's *State of Open Models: Summer 2026 Observations*, the number of public model repositories on the Hub grew to about 2.96 million by August 2026, yet adoption is highly concentrated: 1.5% of repositories account for 99.2% of all downloads.
Many of the remaining repositories are community fine-tunes, merges or requantizations of a small number of base models.
We therefore focused on the leading providers of open-weight models and selected in two steps.

## Criteria

A model is included if:

- it can handle tool calls;
- it has between 24B and 64B parameters, so that it runs Q8_0-quantized on our infrastructure;
- it takes text as input and returns text as output;
- the provider's license allows us to use it for our research;
- it was published from 1 January 2026.

## Step 1: Providers

Lambert and Brand's ATOM Report maps the leading open language models and their providers.
We selected the providers analysed there:

- **Established:** Qwen, DeepSeek, Meta, Mistral AI, OpenAI, Google
- **New entrants:** NVIDIA, Moonshot AI, MiniMax, Z.ai, Ai2, IBM, Xiaomi

## Step 2: Models

We retrieved all model repositories published in 2026 by the official Hugging Face organizations of these providers, using the Hugging Face Hub API (snapshot: 2026-11-25).
For each repository, we recorded its creation date, parameter count, tags, pipeline tag, license and base model.

### Automatic filters

1. **Size:** repositories with a parameter count outside 24B–64B, or without a recorded parameter count, were removed. The script uses 23.5B–64.5B, so that Mistral's "24B" models (23.6B) are counted as 24B. Compressed versions of larger models whose name states a size above 64B were also removed.
2. **Text in, text out:** only models whose pipeline tag is `text-generation`, `image-text-to-text` or `any-to-any` were kept, so models that also accept images were included.
3. **Quantized variants:** repositories with quantized weights (for example FP8, NVFP4, INT4, Q4_0) were removed.
4. **Provider's own models:** models built on another provider's model (for example NVIDIA's quantizations of Qwen models) were removed.

These filters reduced the set from 864 to 31 repositories from seven providers.

### Filters on names and metadata

5. **Domain-specific fine-tunes:** models fine-tuned for a narrow task or domain were removed (for example translation, environment simulation, or Nemotron variants trained for specific sports).
6. **Base checkpoints:** pretrained-only checkpoints without instruction tuning were removed, since the pipeline relies on instruction following and tool calling.
7. **Experimental releases:** research and preview releases were removed (for example NVIDIA's Nemotron-Labs models, diffusion-based language models, and repositories marked as preview).
8. **Superseded versions:** where a provider had released several versions of the same size class, only the most recent was kept.

Steps 5 and 7 were based on keywords in the repository names, and step 6 on the model name, the presence of an instruction-tuned sibling (for example `gemma-4-31B` next to `gemma-4-31B-it`) and the presence of a chat template.
The size class in step 8 is the size stated in the repository name (for example `35B-A3B`).

| Step | Repositories left |
|---|---|
| Published in 2026 | 864 |
| 1. Size | 61 |
| 2. Text in, text out | 51 |
| 3. Quantized variants | 34 |
| 4. Provider's own models | 31 |
| 5. Domain-specific fine-tunes | 25 |
| 6. Base checkpoints | 18 |
| 7. Experimental releases | 13 |
| 8. Superseded versions | 8 |

### Manual checks

- Two repositories not captured by these rules were excluded manually: **BAR-5x7B**, a research model from Ai2, and **Granite-Switch-4.1-30B**, an adapter bundle built on Granite 4.1.
- Tool-call support and license terms, which could not be determined reliably from the metadata, were verified manually for the remaining models, using their chat templates and model cards.

## Result

| Provider | Model | License | Released |
|---|---|---|---|
| Qwen | Qwen3.8-27B | Apache-2.0 | 2026-08-05 |
| Qwen | Qwen3.6-35B-A3B | Apache-2.0 | 2026-04-15 |
| Google | Gemma-4-31B-it | Apache-2.0 | 2026-03-11 |
| Google | Gemma-4-26B-A4B-it | Apache-2.0 | 2026-03-11 |
| Meta | Muse-Glimmer-30B | Apache-2.0 | 2026-08-09 |
| IBM | Granite-4.2-30B | Apache-2.0 | 2026-08-07 |
| Z.ai | GLM-4.7-Flash | MIT | 2026-01-19 |

The procedure selected eight models.
The eighth, **NVIDIA-Nemotron-3.5-Lightning-30B-A3B** (NVIDIA, released 2026-08-01), was included at first but removed after the initial runs, because it could not reliably return output that followed the required schema and failed constantly.
Its revision is still listed in `config/model-revisions.json`, since it was downloaded and run.

## Reproducing

Re-run the filters on the saved snapshot:

```bash
pip install huggingface_hub
python model_selection/select_models.py --snapshot model_selection/models_snapshot_2026-11-25.csv
```

The script prints the repositories per provider, the number left per provider after each step, the selected models and the manual exclusions.
It writes two CSV files next to itself, each with one row per repository (provider, repository, creation date, parameter count, pipeline tag, license, model type, base model, relation to the base model and tags):

- `models_candidates_2026-11-25.csv`: the 31 repositories left after the automatic filters (steps 1–4);
- `models_selected_2026-11-25.csv`: the 8 repositories left after step 8.

Without `--snapshot`, the script fetches a new snapshot from the Hub and names the files by today's date.
The Hub changes over time, so a new snapshot will not give the same result.

To download the models at the exact revisions that were run and convert them to Q8_0 GGUF:

```bash
LLAMA_CPP=/path/to/llama.cpp python config/get_models.py
```

The Gemma models are run with the matching `-assistant` models as draft models for speculative decoding, so these are downloaded too.
