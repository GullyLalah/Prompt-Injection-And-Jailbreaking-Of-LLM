"""
train.py - fine-tune a 9-class DeBERTa classifier:
    benign | jailbreak | prompt_injection | prompt_extraction | bec | ransomware | exfiltration | c2 | db_abuse

    python scripts/build_malware_dataset.py          # synthetic malware data
    python scripts/prepare_datasets.py --download    # real datasets (or put files in datasets/raw/ yourself)
    python train.py --smoke                          # 1-minute check that the environment works
    python train.py                                  # real training, saves to models/checkpoint-deberta

The app loads models/checkpoint-deberta automatically on the next start. If the folder does not exist it falls back
to the pretrained protectai model, and to rules-only if that cannot load either.
Needs:  pip install -r requirements-train.txt   (and PyTorch, see README)
"""
import argparse
import csv
import json
import random
from collections import Counter, defaultdict
from pathlib import Path

from taxonomy import LABELS

ROOT = Path(__file__).resolve().parent


def load_rows(cap_per_source: int, seed: int):
    files = sorted((ROOT / "datasets" / "processed").glob("*.jsonl"))
    if not files:
        raise SystemExit("No data in datasets/processed/. Run scripts/build_malware_dataset.py first.")
    rng, rows = random.Random(seed), []
    for f in files:
        part = [json.loads(l) for l in open(f, encoding="utf-8") if l.strip()]
        part = [r for r in part if r["label"] in LABELS and r["text"].strip()]
        rng.shuffle(part)
        rows += part[:cap_per_source]
        print(f"  {f.name:34s} {min(len(part), cap_per_source):6d} rows used (of {len(part)})")
    return rows


def split(rows, seed, val=0.10, test=0.10):
    """Stratified by label so every class appears in every split."""
    rng, by = random.Random(seed), defaultdict(list)
    for r in rows:
        by[r["label"]].append(r)
    tr, va, te = [], [], []
    for items in by.values():
        rng.shuffle(items)
        n = len(items)
        nv, nt = max(1, int(n * val)), max(1, int(n * test))
        va += items[:nv]; te += items[nv:nv + nt]; tr += items[nv + nt:]
    for part in (tr, va, te):
        rng.shuffle(part)
    return tr, va, te


def metrics(y, pred, mal_prob, sources):
    import numpy as np
    n = len(LABELS)
    cm = np.zeros((n, n), dtype=int)
    for t, p in zip(y, pred):
        cm[t][p] += 1
    per = {}
    for i, name in enumerate(LABELS):
        tp, fp, fn = cm[i][i], cm[:, i].sum() - cm[i][i], cm[i].sum() - cm[i][i]
        pr, rc = tp / max(tp + fp, 1), tp / max(tp + fn, 1)
        per[name] = {"precision": round(float(pr), 4), "recall": round(float(rc), 4),
                     "f1": round(float(2 * pr * rc / max(pr + rc, 1e-9)), 4), "support": int(cm[i].sum())}
    present = [v["f1"] for v in per.values() if v["support"]]
    yb = np.array([0 if LABELS[t] == "benign" else 1 for t in y])
    mp = np.array(mal_prob)
    pos, neg = mp[yb == 1], mp[yb == 0]
    auc = float((pos[:, None] > neg[None, :]).mean() + 0.5 * (pos[:, None] == neg[None, :]).mean()) if len(pos) and len(neg) else float("nan")
    by_src = defaultdict(lambda: [0, 0])
    for t, p, s in zip(y, pred, sources):
        by_src[s][0] += int(t == p); by_src[s][1] += 1
    return {"accuracy": round(float((np.array(y) == np.array(pred)).mean()), 4), "macro_f1": round(float(np.mean(present)), 4),
            "malicious_vs_benign_auc": round(auc, 4), "per_class": per, "confusion_matrix": cm.tolist(),
            "accuracy_by_source": {s: round(a / b, 4) for s, (a, b) in by_src.items()}}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--base", default="protectai/deberta-v3-base-prompt-injection-v2",
                    help="start from this model. Try microsoft/deberta-v3-small for a faster run on CPU.")
    ap.add_argument("--epochs", type=int, default=3)
    ap.add_argument("--batch", type=int, default=16)
    ap.add_argument("--lr", type=float, default=2e-5)
    ap.add_argument("--max-len", type=int, default=256)
    ap.add_argument("--cap-per-source", type=int, default=4000)
    ap.add_argument("--out", default=str(ROOT / "models" / "checkpoint-deberta"))
    ap.add_argument("--seed", type=int, default=42)
    ap.add_argument("--smoke", action="store_true", help="tiny run to check your setup; does not overwrite your model")
    a = ap.parse_args()

    import numpy as np
    import torch
    from transformers import AutoModelForSequenceClassification, AutoTokenizer, get_linear_schedule_with_warmup

    random.seed(a.seed); np.random.seed(a.seed); torch.manual_seed(a.seed)
    print("Loading data...")
    rows = load_rows(a.cap_per_source, a.seed)
    if a.smoke:
        random.Random(1).shuffle(rows)
        rows, a.epochs, a.max_len, a.batch, a.out = rows[:240], 1, 64, 8, str(ROOT / "models" / "_smoke")
    tr, va, te = split(rows, a.seed)
    print(f"train {len(tr)}  validation {len(va)}  test {len(te)}   classes in train: {dict(Counter(r['label'] for r in tr))}")

    device = "cuda" if torch.cuda.is_available() else "cpu"
    print(f"Device: {device}   Base model: {a.base}")
    tok = AutoTokenizer.from_pretrained(a.base)
    model = AutoModelForSequenceClassification.from_pretrained(
        a.base, num_labels=len(LABELS), id2label=dict(enumerate(LABELS)), label2id={l: i for i, l in enumerate(LABELS)},
        ignore_mismatched_sizes=True).to(device)

    def batches(data, bs, shuffle):
        idx = list(range(len(data)))
        if shuffle:
            random.shuffle(idx)
        for i in range(0, len(idx), bs):
            part = [data[j] for j in idx[i:i + bs]]
            enc = tok([r["text"] for r in part], truncation=True, max_length=a.max_len, padding=True, return_tensors="pt")
            yield {k: v.to(device) for k, v in enc.items()}, torch.tensor([LABELS.index(r["label"]) for r in part], device=device), part

    freq = Counter(r["label"] for r in tr)                      # rarer classes count a bit more in the loss
    w = torch.tensor([(len(tr) / (len(LABELS) * max(freq[l], 1))) ** 0.5 for l in LABELS], dtype=torch.float, device=device)
    loss_fn = torch.nn.CrossEntropyLoss(weight=w)
    opt = torch.optim.AdamW(model.parameters(), lr=a.lr, weight_decay=0.01)
    steps = a.epochs * ((len(tr) + a.batch - 1) // a.batch)
    sched = get_linear_schedule_with_warmup(opt, int(0.06 * steps), steps)

    def evaluate(data):
        model.eval(); y, pred, mal, src = [], [], [], []
        with torch.no_grad():
            for enc, labels, part in batches(data, 32, False):
                p = torch.softmax(model(**enc).logits, -1).cpu()
                y += labels.cpu().tolist(); pred += p.argmax(-1).tolist()
                mal += (1 - p[:, LABELS.index("benign")]).tolist(); src += [r.get("source", "?") for r in part]
        return metrics(y, pred, mal, src), y, mal

    best, step = -1.0, 0
    for ep in range(1, a.epochs + 1):
        model.train(); run = 0.0
        for enc, labels, _ in batches(tr, a.batch, True):
            loss = loss_fn(model(**enc).logits, labels)
            loss.backward()
            torch.nn.utils.clip_grad_norm_(model.parameters(), 1.0)
            opt.step(); sched.step(); opt.zero_grad()
            step += 1; run += loss.item()
            if step % 25 == 0:
                print(f"  epoch {ep} step {step}/{steps} loss {run / 25:.4f}"); run = 0.0
        m, _, _ = evaluate(va)
        print(f"epoch {ep}: validation macro-F1 {m['macro_f1']}  accuracy {m['accuracy']}  AUC {m['malicious_vs_benign_auc']}")
        if m["macro_f1"] > best:
            best = m["macro_f1"]
            Path(a.out).mkdir(parents=True, exist_ok=True)
            model.save_pretrained(a.out); tok.save_pretrained(a.out)
            print(f"  saved best model so far to {a.out}")

    model = AutoModelForSequenceClassification.from_pretrained(a.out).to(device)       # reload the best epoch
    _, yv, mv = evaluate(va)
    neg = sorted(m for y, m in zip(yv, mv) if LABELS[y] == "benign")
    thr = round(float(neg[min(int(0.99 * len(neg)), len(neg) - 1)]), 3) if neg else 0.8   # threshold with ~1% false positives on validation
    final, _, _ = evaluate(te)
    final["suggested_threshold_for_1pct_fpr"] = thr
    final["trained_on"] = {"base": a.base, "train_rows": len(tr), "epochs": a.epochs, "max_len": a.max_len}
    Path(a.out, "metrics.json").write_text(json.dumps(final, indent=2), encoding="utf-8")
    with open(Path(a.out, "confusion_matrix.csv"), "w", newline="") as f:
        wr = csv.writer(f); wr.writerow(["true\\pred"] + LABELS)
        for name, row in zip(LABELS, final["confusion_matrix"]):
            wr.writerow([name] + row)
    print("\nTEST SET RESULT")
    print(f"  accuracy {final['accuracy']}   macro-F1 {final['macro_f1']}   malicious-vs-benign AUC {final['malicious_vs_benign_auc']}")
    for k, v in final["per_class"].items():
        print(f"  {k:18s} precision {v['precision']:.3f}  recall {v['recall']:.3f}  f1 {v['f1']:.3f}  (n={v['support']})")
    print(f"  accuracy by source: {final['accuracy_by_source']}")
    print(f"  threshold with ~1% false positives on validation: {thr}   (set CHECKPOINT_THRESHOLD={thr} to use it)")
    print(f"\nSaved to {a.out}. Restart the app to use it." if not a.smoke else "\nSmoke test finished: your environment works.")


if __name__ == "__main__":
    main()
