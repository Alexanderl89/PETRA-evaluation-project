# Inference setup

This document gives the full inference configuration that Section 5.2 of the paper summarizes.
The preset file is [`config/llama-preset.ini`](../config/llama-preset.ini), and the llama.cpp build is in [`config/llama-cpp-version.txt`](../config/llama-cpp-version.txt).

## Hardware

- One GPU with 48 GB VRAM
- 512 GB system RAM

## Server

The models are downloaded and converted by [`config/get_models.py`](../config/get_models.py) into `models/` in the repository root, where the preset expects them.
They run with llama.cpp's `llama-server` in router mode, which loads one model at a time from the preset file. [`config/run_llama-server.sh`](../config/run_llama-server.sh) starts it from the repository root:

```bash
llama-server --models-preset config/llama-preset.ini --models-max 1 --port 8071 --host 127.0.0.1
```

## Settings shared by all models

| Setting | Value | Why |
|---|---|---|
| Quantization | Q8_0 weights | Fits 24B–64B models on one GPU |
| `n-gpu-layers` | 999 | All layers on the GPU |
| `flash-attn` | on | Exact attention with lower memory use, allowing longer contexts |
| KV cache | f16 (`cache-type-k`, `cache-type-v`) | The weights are the only quantized part |
| `reasoning-budget` | −1 (no limit) | |
| `n-predict` | −1 | Same maximum output length for all models |
| `min-p` | 0 | |
| `repeat-penalty` | 1.0 | |
| `seed` | 42 | |
| `parallel` | 3 (2 for Gemma-4-31B and Muse-Glimmer-30B, 1 for Granite-4.2-30B) | Targets processed at the same time |
| `kv-unified` | true | One KV buffer shared by all slots, so a single request can use the full context |

## Context window

For each model, the context window is the largest that fits entirely in GPU memory with these settings, as estimated by `llama-fit-params`.

## Sampling and reasoning

We follow the settings that the model developers recommend for reasoning with tool use, usually given in the model card on Hugging Face. Where a model card gives no recommendation, we use the defaults in the model's `generation_config.json`. That is:

- thinking mode is enabled;
- where a model offers reasoning effort levels, the highest is used (`xhigh` for Qwen3.8-27B and Muse-Glimmer-30B; Muse sets its level through the `reasoning_strength` chat-template variable, whose default is `high`);
- the reasoning from earlier steps is kept in the context during tool calls;
- the sampling parameters are those recommended for thinking mode, choosing the setting for precise coding tasks where several are given.

| Model | Context | Temp. | Top-p | Top-k | Speculative decoding | Chat-template arguments |
|---|---|---|---|---|---|---|
| Qwen3.8-27B | 262,144 | 1.0 | 0.95 | 20 | MTP, 2 draft tokens | `enable_thinking`, `preserve_thinking`, `reasoning_effort: xhigh` |
| Qwen3.6-35B-A3B | 262,144 | 0.6 | 0.95 | 20 | MTP, 2 draft tokens | `enable_thinking`, `preserve_thinking` |
| GLM-4.7-Flash | 202,752 | 0.7 | 1.0 | 0 | MTP, 2 draft tokens | `enable_thinking`, `clear_thinking: false` |
| Gemma-4-31B-it | 143,360 | 1.0 | 0.95 | 64 | Assistant draft model, 2 draft tokens | `enable_thinking` |
| Gemma-4-26B-A4B-it | 262,144 | 1.0 | 0.95 | 64 | Assistant draft model, 2 draft tokens | `enable_thinking` |
| Muse-Glimmer-30B | 131,072 | 1.0 | 0.95 | 64 | – | `reasoning_strength: xhigh` |
| Granite-4.2-30B | 58,368 | 1.0 | 0.95 | 0 | – | `enable_thinking` |

## Models not run on the internal report

Due to the size of the internal report (R3), running every model on it was not feasible within the available time, so Gemma-4-31B-it, Muse-Glimmer-30B, Granite-4.2-30B and GLM-4.7-Flash were run only on the external reports (R1 and R2).
