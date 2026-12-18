"""Model selection (Section: Model Selection Process, Step 2).

Fetches all 2026 model repositories from the selected providers' official Hugging Face
organizations and filters them in the steps described in the paper:

  1. Size                 24-64B parameters (removed if outside or unknown)
  2. Text in, text out    pipeline tag is text generation
  3. Quantized variants   FP8, NVFP4, INT4, Q4_0, ... removed
  4. Provider's own       models built on another provider's model removed
  5. Domain-specific      narrow-task fine-tunes removed
  6. Base checkpoints     pretrained-only checkpoints removed
  7. Experimental         research and preview releases removed
  8. Superseded           only the newest model per provider and size class kept

Tool-call support and license are verified by hand for the final list.

Usage:
  pip install huggingface_hub
  python select_models.py                                               # fetch today's snapshot and filter
  python select_models.py --snapshot models_snapshot_2026-11-25.csv     # filter a saved snapshot

The output (snapshot, candidates after steps 1-4, selected) is written next to this script,
dated by the snapshot.
"""
import argparse
import csv
import datetime as dt
import re
from collections import Counter, defaultdict
from pathlib import Path

SINCE = "2026-01-01"
MIN_B, MAX_B = 23.5, 64.5   # ~24B-64B; 23.5 keeps Mistral's "24B" (23.6B) models
OUT = Path(__file__).resolve().parent  # the output goes next to this script

# Official Hugging Face organizations (check each has the "verified" badge)
ORGS = {
    "Qwen": ["Qwen"], "Google": ["google"], "Meta": ["meta-llama", "meta-models"],
    "Mistral AI": ["mistralai"], "OpenAI": ["openai"], "DeepSeek": ["deepseek-ai"],
    "NVIDIA": ["nvidia"], "Moonshot AI": ["moonshotai"], "MiniMax": ["MiniMaxAI"],
    "Z.ai": ["zai-org"], "Ai2": ["allenai"], "IBM": ["ibm-granite"], "Xiaomi": ["XiaomiMiMo"],
}

TEXT_OUT = {"text-generation", "image-text-to-text", "any-to-any"}
# Name markers, matched against the lower-case repo name
QUANTIZED = ("fp8", "fp4", "mxfp", "int4", "int8", "awq", "gptq", "gguf", "q4_0", "qat", "w4a16")
DOMAIN = ("translate", "world", "sports", "media", "terminal", "image", "coder", "med",
          "guard", "ocr", "embed", "caption", "cosmos", "ising")
EXPERIMENTAL = ("labs", "preview", "diffusion")
# Judgment calls not covered by the name markers: repo -> (step, reason)
MANUAL = {
    "allenai/BAR-5x7B": ("experimental", "research model"),
    "ibm-granite/granite-switch-4.1-30b": ("experimental", "adapter bundle on Granite 4.1"),
}

NAME_SIZE = re.compile(r"(?<![a-z0-9.])(\d+(?:\.\d+)?)b(?:-a(\d+(?:\.\d+)?)b)?(?![a-z])")


# --- Fetch -------------------------------------------------------------------------
def fetch():
    from huggingface_hub import HfApi
    since = dt.datetime.fromisoformat(SINCE).replace(tzinfo=dt.timezone.utc)
    api, rows = HfApi(), []
    for provider, orgs in ORGS.items():
        for org in orgs:
            for m in api.list_models(author=org, sort="created_at", limit=1000,
                                     expand=["createdAt", "safetensors", "pipeline_tag",
                                             "cardData", "config", "tags"]):
                if m.created_at and m.created_at < since:
                    continue
                params = m.safetensors.total if m.safetensors else None
                card = m.card_data.to_dict() if m.card_data else {}
                tags = m.tags or []
                # Base model: tags look like "base_model:finetune:Qwen/Qwen3.5-35B-A3B-Base"
                relations = [t.split(":", 2)[1:] for t in tags
                             if t.startswith("base_model:") and t.count(":") == 2]
                base = card.get("base_model") or [r[1] for r in relations]
                if isinstance(base, str):
                    base = [base]
                rows.append({
                    "provider": provider,
                    "repo": m.id,
                    "created": m.created_at.date().isoformat() if m.created_at else "",
                    "params_B": round(params / 1e9, 1) if params else "",
                    "pipeline_tag": m.pipeline_tag or "",
                    "license": card.get("license", "") or "",
                    "model_type": (m.config or {}).get("model_type", ""),
                    "base_model": ";".join(base),
                    "base_relation": ";".join(sorted({r[0] for r in relations})),
                    "tags": ";".join(tags),
                })
    return rows


# --- Filters ---------------------------------------------------------------------------
def name(r):
    return r["repo"].split("/")[-1].lower()


def size_classes(r):
    """Sizes stated in the repo name, e.g. 'Qwen3.6-35B-A3B' -> ['35b-a3b']."""
    return [m.group(0) for m in NAME_SIZE.finditer(name(r))]


def fits_size(r):
    """1. 24-64B parameters; also removes compressed versions of larger models whose
    name states a size above the range (e.g. '...-74B-A9B-24GB')."""
    if r["params_B"] == "" or not MIN_B <= float(r["params_B"]) <= MAX_B:
        return False
    stated = [float(re.match(r"[\d.]+", s).group()) for s in size_classes(r)]
    return not stated or max(stated) <= MAX_B


def is_text(r):
    """2. Takes text and returns text (additional input modalities allowed)."""
    return r["pipeline_tag"] in TEXT_OUT


def not_quantized(r):
    """3. Not a quantized variant (by metadata or by name)."""
    return ("quantized" not in r.get("base_relation", "")
            and not any(q in name(r) for q in QUANTIZED))


def is_own(r):
    """4. Not built on another provider's model."""
    own = [o.lower() for o in ORGS[r["provider"]]]
    bases = [b for b in r.get("base_model", "").split(";") if b]
    return all(b.split("/")[0].lower() in own for b in bases)


def manual(r, step):
    return MANUAL.get(r["repo"], ("", ""))[0] == step


def not_domain(r):
    """5. Not a fine-tune for a narrow task or domain."""
    return not any(d in name(r) for d in DOMAIN) and not manual(r, "domain")


def base_checkpoints(rows):
    """Repos that have an '-it' / '-Instruct' sibling, e.g. gemma-4-31B vs gemma-4-31B-it."""
    repos = {r["repo"].lower() for r in rows}
    return {x for x in repos if x + "-it" in repos or x + "-instruct" in repos}


def not_base(r, bases):
    """6. Not a pretrained-only checkpoint: no 'Base' in the name, no instruct sibling,
    and (if tags are available) a chat template ('conversational' tag)."""
    tags = r.get("tags", "")
    if "base" in name(r).split("-") or r["repo"].lower() in bases:
        return False
    return "conversational" in tags.split(";") if tags else True


def not_experimental(r):
    """7. Not a research or preview release."""
    return not any(e in name(r) for e in EXPERIMENTAL) and not manual(r, "experimental")


def newest(rows):
    """8. Newest model per provider and size class (e.g. Qwen 27B: 3.8 over 3.6 and 3.5).
    Models without a size in the name form their own class."""
    pick = {}
    for r in sorted(rows, key=lambda r: r["created"]):
        cls = size_classes(r)[0] if size_classes(r) else name(r)
        pick[(r["provider"], cls)] = r
    return sorted(pick.values(), key=lambda r: (r["provider"], r["created"]))


# --- Output ------------------------------------------------------------------------------
def print_stats(rows):
    by_prov = defaultdict(list)
    for r in rows:
        by_prov[r["provider"]].append(r)
    cols = ["Repos", "Original", "Finetune", "Quantized", "Adapter", "Merge"]
    head = f"{'Provider':<12}" + "".join(f"{c:>11}" for c in cols)
    print("\n=== Repositories per provider ===")
    print(head)
    print("-" * len(head))
    totals = Counter()
    for prov in sorted(by_prov, key=lambda p: -len(by_prov[p])):
        rel = Counter(x for r in by_prov[prov]
                      for x in (r.get("base_relation") or "original").split(";"))
        stats = {"Repos": len(by_prov[prov]), "Original": rel["original"],
                 "Finetune": rel["finetune"], "Quantized": rel["quantized"],
                 "Adapter": rel["adapter"], "Merge": rel["merge"]}
        totals.update(stats)
        print(f"{prov:<12}" + "".join(f"{stats[c]:>11}" for c in cols))
    print("-" * len(head))
    print(f"{'Total':<12}" + "".join(f"{totals[c]:>11}" for c in cols))


def print_funnel(steps):
    labels = list(steps)
    head = f"{'Provider':<12}" + "".join(f"{l:>14}" for l in labels)
    print("\n=== Repos per provider after each step ===")
    print(head)
    print("-" * len(head))
    for prov in ORGS:
        print(f"{prov:<12}" + "".join(
            f"{sum(r['provider'] == prov for r in steps[l]):>14}" for l in labels))
    print("-" * len(head))
    print(f"{'Total':<12}" + "".join(f"{len(steps[l]):>14}" for l in labels))


def write(path, rows):
    if not rows:
        print(f"(nothing to write to {path})")
        return
    fields = list(dict.fromkeys(k for r in rows for k in r))
    with open(path, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=fields)
        w.writeheader()
        w.writerows(rows)


def snapshot_date(path):
    """The date in a snapshot's file name, e.g. 'models_snapshot_2026-11-25.csv' -> '2026-11-25'."""
    match = re.search(r"\d{4}-\d{2}-\d{2}", Path(path).name)
    if not match:
        raise SystemExit(f"No date (YYYY-MM-DD) in the snapshot's file name: {path}")
    return match.group()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--snapshot", type=Path,
                    help="filter this saved snapshot CSV instead of fetching a new one")
    args = ap.parse_args()

    if args.snapshot:
        day = snapshot_date(args.snapshot)
        with open(args.snapshot, newline="") as f:
            rows = list(csv.DictReader(f))
    else:
        day = dt.date.today().isoformat()
        rows = fetch()
        write(OUT / f"models_snapshot_{day}.csv", rows)
    rows = [r for r in rows if r["created"] >= SINCE]
    print_stats(rows)

    bases = base_checkpoints(rows)
    steps = {"Repos": rows}
    steps["1 Size"] = [r for r in rows if fits_size(r)]
    steps["2 Text"] = [r for r in steps["1 Size"] if is_text(r)]
    steps["3 Not quant."] = [r for r in steps["2 Text"] if not_quantized(r)]
    steps["4 Own"] = [r for r in steps["3 Not quant."] if is_own(r)]
    steps["5 Domain"] = [r for r in steps["4 Own"] if not_domain(r)]
    steps["6 Base"] = [r for r in steps["5 Domain"] if not_base(r, bases)]
    steps["7 Experim."] = [r for r in steps["6 Base"] if not_experimental(r)]
    steps["8 Newest"] = newest(steps["7 Experim."])
    print_funnel(steps)

    write(OUT / f"models_candidates_{day}.csv", steps["4 Own"])   # after automated steps 1-4
    selected = steps["8 Newest"]
    write(OUT / f"models_selected_{day}.csv", selected)

    print("\nSelected models (verify tool calls and license by hand):")
    for r in selected:
        print(f"  {r['provider']:<12} {r['repo']:<52} {r['created']}  "
              f"{r['params_B']:>5}B  {r['license']}")
    if MANUAL:
        print("\nManual exclusions:")
        for repo, (step, reason) in MANUAL.items():
            print(f"  {repo:<52} {step}: {reason}")


if __name__ == "__main__":
    main()