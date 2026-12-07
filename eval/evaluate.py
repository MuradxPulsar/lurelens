"""Evaluate LureLens detection engines against the 120-sample labeled dataset."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np

ROOT = Path(__file__).resolve().parents[1]
BACKEND_DIR = ROOT / "backend"
EVAL_DIR = Path(__file__).resolve().parent

if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from digital_modules import (  # noqa: E402
    analyze_bec,
    analyze_message,
    analyze_scareware,
    analyze_sextortion,
    analyze_vishing,
)
from email_forensics import analyze_email  # noqa: E402


THRESHOLD = 50  # >= 50 (HIGH RISK or CRITICAL) counts as positive malicious detection


def run_sample_eval(sample: dict) -> dict:
    ch = sample["channel"]
    txt = sample["text"]
    extra = sample.get("extra", {})

    if ch == "email":
        res = analyze_email(raw_text=txt)
    elif ch == "vishing":
        res = analyze_vishing(txt, extra.get("claimed_org", ""), "")
    elif ch == "bec":
        res = analyze_bec(txt, extra.get("sender_domain", ""), extra.get("claimed_role", "CEO"))
    elif ch == "scareware":
        res = analyze_scareware(txt)
    elif ch == "sextortion":
        res = analyze_sextortion(txt)
    else:
        res = analyze_message(txt, channel="sms")

    return {
        "id": sample["id"],
        "label": sample["label"],
        "lang": sample["lang"],
        "channel": ch,
        "risk_score": res["risk_score"],
        "verdict": res["verdict"],
        "pred": 1 if res["risk_score"] >= THRESHOLD else 0,
    }


def compute_metrics(rows: list[dict]) -> dict:
    tp = sum(1 for r in rows if r["label"] == 1 and r["pred"] == 1)
    tn = sum(1 for r in rows if r["label"] == 0 and r["pred"] == 0)
    fp = sum(1 for r in rows if r["label"] == 0 and r["pred"] == 1)
    fn = sum(1 for r in rows if r["label"] == 1 and r["pred"] == 0)
    total = len(rows)

    accuracy = (tp + tn) / total if total else 0.0
    precision = tp / (tp + fp) if (tp + fp) else 0.0
    recall = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) else 0.0

    return {
        "total": total,
        "threshold": THRESHOLD,
        "tp": tp,
        "fp": fp,
        "tn": tn,
        "fn": fn,
        "accuracy": round(accuracy, 4),
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1": round(f1, 4),
    }


def save_confusion_chart(metrics: dict, by_lang: dict) -> None:
    fig, axes = plt.subplots(1, 2, figsize=(10, 4.2), dpi=160)
    fig.patch.set_facecolor("#0B0E14")

    # Confusion matrix
    cm = np.array([[metrics["tn"], metrics["fp"]], [metrics["fn"], metrics["tp"]]])
    ax0 = axes[0]
    ax0.set_facecolor("#11151C")
    im = ax0.imshow(cm, cmap="Blues")
    ax0.set_xticks([0, 1])
    ax0.set_yticks([0, 1])
    ax0.set_xticklabels(["Pred: Clean", "Pred: Phish"], color="#E6EAF0", fontsize=9)
    ax0.set_yticklabels(["True: Clean", "True: Phish"], color="#E6EAF0", fontsize=9)
    ax0.set_title("Confusion Matrix (n=120)", color="#E6EAF0", fontsize=11, pad=10)
    for i in range(2):
        for j in range(2):
            val = cm[i, j]
            color = "#0B0E14" if val > cm.max() * 0.55 else "#E6EAF0"
            ax0.text(j, i, str(val), ha="center", va="center", color=color, fontsize=14, fontweight="bold")
    for spine in ax0.spines.values():
        spine.set_edgecolor("#222A36")

    # Per-language accuracy & F1 bar chart
    ax1 = axes[1]
    ax1.set_facecolor("#11151C")
    langs = ["AZ", "RU", "EN"]
    accs = [by_lang[l]["accuracy"] * 100 for l in langs]
    f1s = [by_lang[l]["f1"] * 100 for l in langs]
    x = np.arange(len(langs))
    w = 0.34
    ax1.bar(x - w / 2, accs, width=w, label="Accuracy %", color="#3B82F6")
    ax1.bar(x + w / 2, f1s, width=w, label="F1 %", color="#22C55E")
    ax1.set_ylim(0, 108)
    ax1.set_xticks(x)
    ax1.set_xticklabels(langs, color="#E6EAF0", fontsize=10)
    ax1.tick_params(axis="y", colors="#9AA4B2")
    ax1.set_title("Performance by Language (AZ / RU / EN)", color="#E6EAF0", fontsize=11, pad=10)
    ax1.legend(facecolor="#161B24", edgecolor="#222A36", labelcolor="#E6EAF0", fontsize=8.5)
    for spine in ax1.spines.values():
        spine.set_edgecolor("#222A36")

    plt.tight_layout()
    plt.savefig(EVAL_DIR / "confusion_matrix.png", facecolor=fig.get_facecolor())
    plt.close(fig)


def main() -> int:
    dataset_path = EVAL_DIR / "dataset.jsonl"
    if not dataset_path.exists():
        raise FileNotFoundError(f"Dataset not found: {dataset_path}")

    samples = [json.loads(line) for line in dataset_path.read_text(encoding="utf-8").splitlines() if line.strip()]
    results = [run_sample_eval(s) for s in samples]

    overall = compute_metrics(results)
    by_lang = {
        lang: compute_metrics([r for r in results if r["lang"] == lang])
        for lang in ("AZ", "RU", "EN")
    }
    by_channel = {}
    for ch in sorted({r["channel"] for r in results}):
        by_channel[ch] = compute_metrics([r for r in results if r["channel"] == ch])

    false_positives = [r for r in results if r["label"] == 0 and r["pred"] == 1]
    false_negatives = [r for r in results if r["label"] == 1 and r["pred"] == 0]

    report = {
        "overall": overall,
        "by_language": by_lang,
        "by_channel": by_channel,
        "false_positives": false_positives,
        "false_negatives": false_negatives,
    }
    (EVAL_DIR / "results.json").write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    save_confusion_chart(overall, by_lang)

    print(json.dumps(overall, indent=2))
    print("False Positives:", len(false_positives), [r["id"] for r in false_positives])
    print("False Negatives:", len(false_negatives), [r["id"] for r in false_negatives])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
