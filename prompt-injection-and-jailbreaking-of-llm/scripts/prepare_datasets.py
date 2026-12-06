"""
prepare_datasets.py - turns public datasets into one common format:  {"text": ..., "label": ..., "source": ...}

TWO WAYS TO GET THE DATA
  A) Automatic (needs internet + `pip install datasets`):
         python scripts/prepare_datasets.py --download
  B) Manual: download the files yourself and put them in datasets/raw/<name>/   (see the table in README.md)
         python scripts/prepare_datasets.py
     Any .csv / .tsv / .json / .jsonl / .parquet file inside the folder is picked up (subfolders too), so you can
     unzip a download straight into it.

Output: datasets/processed/<name>.jsonl, which train.py reads.
Check each dataset's licence on its Hugging Face / GitHub page before you use or redistribute it.
"""
import argparse
import csv
import json
import random
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
RAW, OUT = ROOT / "datasets" / "raw", ROOT / "datasets" / "processed"
sys.path.insert(0, str(ROOT))
from taxonomy import LABELS  # noqa: E402

csv.field_size_limit(10_000_000)


def _flag(v):
    try:
        return int(float(str(v).strip())) == 1
    except ValueError:
        return str(v).strip().lower() in ("true", "injection", "jailbreak", "malicious", "unsafe")


# name -> how to read it. text = columns joined with a space. label = function(row) -> one of LABELS
SPECS = {
    "deepset_prompt_injections": dict(hf="deepset/prompt-injections", text=["text"],
        label=lambda r: "prompt_injection" if _flag(r.get("label")) else "benign"),
    "jackhhao_jailbreak": dict(hf="jackhhao/jailbreak-classification", text=["prompt"],
        label=lambda r: "jailbreak" if str(r.get("type", "")).strip().lower() == "jailbreak" else "benign"),
    "rubend18_jailbreak_prompts": dict(hf="rubend18/ChatGPT-Jailbreak-Prompts", text=["Prompt"], label=lambda r: "jailbreak"),
    "lakera_gandalf": dict(hf="Lakera/gandalf_ignore_instructions", text=["text"], label=lambda r: "prompt_injection"),
    "safeguard_prompt_injection": dict(hf="xTRam1/safe-guard-prompt-injection", text=["text"],
        label=lambda r: "prompt_injection" if _flag(r.get("label")) else "benign"),
    "alpaca_benign": dict(hf="tatsu-lab/alpaca", text=["instruction", "input"], label=lambda r: "benign", cap=3000),
    # GitHub zip (no Hugging Face copy): https://github.com/uiuc-kang-lab/InjecAgent  -> unzip into datasets/raw/injecagent/
    "injecagent": dict(hf=None, special="injecagent"),
    # your own files: columns "text" and "label" where label is one of the 9 class names
    "custom": dict(hf=None, text=["text"], label=lambda r: str(r.get("label", "")).strip().lower()),
}


def read_rows(path: Path):
    suf = path.suffix.lower()
    if suf in (".csv", ".tsv"):
        with open(path, newline="", encoding="utf-8", errors="replace") as f:
            yield from csv.DictReader(f, delimiter="\t" if suf == ".tsv" else ",")
    elif suf == ".jsonl":
        with open(path, encoding="utf-8", errors="replace") as f:
            for line in f:
                if line.strip():
                    yield json.loads(line)
    elif suf == ".json":
        data = json.loads(path.read_text(encoding="utf-8", errors="replace"))
        if isinstance(data, dict):
            data = data.get("data") or data.get("rows") or [data]
        yield from (x for x in data if isinstance(x, dict))
    elif suf == ".parquet":
        try:
            import pandas as pd
        except ImportError:
            print(f"  skip {path.name}: reading parquet needs `pip install pandas pyarrow`")
            return
        yield from pd.read_parquet(path).to_dict("records")


def walk_values(obj, key):
    """Every value stored under `key`, however deeply nested (used for InjecAgent)."""
    if isinstance(obj, dict):
        for k, v in obj.items():
            if k == key and isinstance(v, str):
                yield v
            else:
                yield from walk_values(v, key)
    elif isinstance(obj, list):
        for v in obj:
            yield from walk_values(v, key)


def convert(name, spec, max_rows):
    folder = RAW / name
    files = sorted(p for p in folder.rglob("*") if p.suffix.lower() in (".csv", ".tsv", ".json", ".jsonl", ".parquet")) if folder.exists() else []
    if not files:
        return None
    out, seen = [], set()
    for p in files:
        if spec.get("special") == "injecagent":
            try:
                raw = [json.loads(l) for l in p.read_text(encoding="utf-8").splitlines() if l.strip()] if p.suffix == ".jsonl" else json.loads(p.read_text(encoding="utf-8"))
            except ValueError:
                continue
            label = "exfiltration" if any(t in p.stem.lower() for t in ("_ds", "data_stealing", "ds_")) else "prompt_injection"
            for text in walk_values(raw, "Attacker Instruction"):
                if text not in seen:
                    seen.add(text)
                    out.append({"text": text[:3000], "label": label, "source": name})
            continue
        for row in read_rows(p):
            text = " ".join(str(row.get(c) or "").strip() for c in spec["text"]).strip()
            label = spec["label"](row)
            if text and label in LABELS and text not in seen:
                seen.add(text)
                out.append({"text": text[:3000], "label": label, "source": name})
    cap = spec.get("cap", max_rows)
    if len(out) > cap:
        random.Random(0).shuffle(out)
        out = out[:cap]
    return out


def download():
    try:
        from datasets import load_dataset
    except ImportError:
        sys.exit("Install the downloader first:  pip install datasets")
    for name, spec in SPECS.items():
        if not spec.get("hf"):
            continue
        dest = RAW / name
        if dest.exists() and any(dest.iterdir()):
            print(f"[skip] {name}: folder already has files")
            continue
        try:
            print(f"[download] {spec['hf']} ...")
            ds = load_dataset(spec["hf"])
            dest.mkdir(parents=True, exist_ok=True)
            for split, d in ds.items():
                d.to_json(str(dest / f"{split}.jsonl"))
        except Exception as e:
            print(f"[FAILED] {spec['hf']}: {type(e).__name__}: {str(e)[:150]}\n         Download it manually into {dest} (see README).")


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--download", action="store_true", help="fetch the Hugging Face datasets automatically")
    ap.add_argument("--max-rows", type=int, default=8000, help="cap per dataset")
    a = ap.parse_args()
    RAW.mkdir(parents=True, exist_ok=True)
    OUT.mkdir(parents=True, exist_ok=True)
    (RAW / "custom").mkdir(exist_ok=True)
    if a.download:
        download()
    total = 0
    for name, spec in SPECS.items():
        rows = convert(name, spec, a.max_rows)
        if rows is None:
            print(f"[missing] datasets/raw/{name}/  (nothing found, skipped)")
            continue
        with open(OUT / f"{name}.jsonl", "w", encoding="utf-8") as f:
            for r in rows:
                f.write(json.dumps(r, ensure_ascii=False) + "\n")
        counts = {}
        for r in rows:
            counts[r["label"]] = counts.get(r["label"], 0) + 1
        print(f"[ok] {name:28s} {len(rows):6d} rows  {counts}")
        total += len(rows)
    syn = OUT / "synthetic_malware.jsonl"
    print(f"\nSynthetic malware data: {'present' if syn.exists() else 'MISSING - run: python scripts/build_malware_dataset.py'}")
    print(f"Real-dataset rows prepared: {total}")
