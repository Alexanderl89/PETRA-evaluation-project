"""Download the models at their pinned revisions and convert them to Q8_0 GGUF for llama.cpp.

The models and revisions are the ones in model-revisions.json next to this script, so a
re-run fetches exactly the weights that were tested. Finished GGUF files are skipped.

Requirements:
  pip install huggingface_hub
  pip install -r $LLAMA_CPP/requirements/requirements-convert_hf_to_gguf.txt

Environment:
  LLAMA_CPP   the llama.cpp source folder (holds convert_hf_to_gguf.py), or pass --llama-cpp
  HF_TOKEN    a Hugging Face token, for gated models

Usage:
  python get_models.py                          # every model in model-revisions.json
  python get_models.py --only Qwen/Qwen3.8-27B  # only these models (repeat --only)
  python get_models.py --dry-run                # show what would be done
"""
import argparse
import json
import os
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
REVISIONS = HERE / "model-revisions.json"
GGUF_DIR = HERE.parent / "models"  # where llama-preset.ini expects the models
DOWNLOAD_DIR = Path("/tmp") / "downloaded_models"
OUTTYPE = "q8_0"


def gguf_path(repo: str, out_dir: Path) -> Path:
    """The GGUF file a repo is converted to, e.g. 'Qwen/Qwen3.8-27B' -> 'Qwen3.8-27B-Q8_0.gguf'."""
    return out_dir / f"{repo.split('/')[-1]}-{OUTTYPE.upper()}.gguf"


def download(repo: str, revision: str, download_dir: Path) -> Path:
    """Download `repo` at `revision` and return the folder holding its files."""
    from huggingface_hub import snapshot_download
    local_dir = download_dir / repo.split("/")[-1]
    snapshot_download(repo_id=repo, revision=revision, local_dir=local_dir, token=os.getenv("HF_TOKEN") or None)
    return local_dir


def convert(model_dir: Path, outfile: Path, llama_cpp: Path) -> None:
    """Convert a downloaded model to a GGUF file with llama.cpp's converter."""
    outfile.parent.mkdir(parents=True, exist_ok=True)
    subprocess.run([sys.executable, str(llama_cpp / "convert_hf_to_gguf.py"), str(model_dir),
                    "--outtype", OUTTYPE, "--outfile", str(outfile)], check=True)


def main() -> None:
    """Download and convert every requested model that has no GGUF file yet."""
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--only", action="append", default=[], help="only this repo (repeatable)")
    ap.add_argument("--out", type=Path, default=GGUF_DIR, help=f"GGUF folder (default: {GGUF_DIR})")
    ap.add_argument("--download-dir", type=Path, default=DOWNLOAD_DIR,
                    help=f"where the weights are downloaded (default: {DOWNLOAD_DIR})")
    ap.add_argument("--llama-cpp", type=Path, default=os.getenv("LLAMA_CPP") or None,
                    help="llama.cpp source folder (default: $LLAMA_CPP)")
    ap.add_argument("--dry-run", action="store_true", help="only show what would be done")
    args = ap.parse_args()

    revisions = json.loads(REVISIONS.read_text())
    unknown = [repo for repo in args.only if repo not in revisions]
    if unknown:
        sys.exit(f"Not in {REVISIONS.name}: {', '.join(unknown)}")
    if not args.dry_run and not (args.llama_cpp and (args.llama_cpp / "convert_hf_to_gguf.py").exists()):
        sys.exit("Set LLAMA_CPP or --llama-cpp to the llama.cpp source folder (with convert_hf_to_gguf.py).")

    for repo in args.only or list(revisions):
        outfile = gguf_path(repo, args.out)
        if outfile.exists():
            print(f"{repo}: done already ({outfile})")
            continue
        print(f"{repo}@{revisions[repo][:12]} -> {outfile}")
        if not args.dry_run:
            convert(download(repo, revisions[repo], args.download_dir), outfile, args.llama_cpp)


if __name__ == "__main__":
    main()
