#!/bin/bash
# Start llama-server with the preset from the repository root, where the preset's models/ paths point.
llama-server --models-preset config/llama-preset.ini --models-max 1 --port 8071 --host 127.0.0.1
