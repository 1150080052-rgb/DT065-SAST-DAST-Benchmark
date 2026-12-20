"""Tong hop ket qua tai lap Liang et al. (2025) tu results/liang_dl/folds_*.csv."""
import csv, glob, json
from pathlib import Path
import numpy as np
from scipy import stats

ROOT = Path(__file__).resolve().parents[1]
D = ROOT / "results/liang_dl"


def load():
    rows, seen = [], set()
    for f in sorted(glob.glob(str(D / "folds_*.csv"))):
        for r in csv.DictReader(open(f, encoding="utf-8")):
            key = (r["exp"], r["model"], r["input"], r["fold"])
            if key in seen:            # BASE duoc ghi lai o moi file
                continue
            seen.add(key); rows.append(r)
    return rows


def nb_test(diff, ratio=0.25):
    """Kiem dinh t hieu chinh Nadeau-Bengio cho cross-validation."""
    k = len(diff); m = diff.mean(); v = diff.var(ddof=1)
    if v == 0:
        return m, 0.0, 0.0
    t = m / np.sqrt((1 / k + ratio) * v)
    return m, t, 2 * stats.t.sf(abs(t), k - 1)


def main():
    rows = load()
    groups = {}
    for r in rows:
        if r["exp"] == "E3":
            continue
        groups.setdefault((r["exp"], r["model"], r["input"]), []).append(r)
    out = []
    base_f1 = {int(r["fold"]): float(r["F1"]) for r in rows if r["exp"] == "BASE" and r["model"] == "Semgrep"}
    for (e, mdl, inp), rs in groups.items():
        rs = sorted(rs, key=lambda r: int(r["fold"]))
        g = lambda k: np.array([float(r[k]) for r in rs])
        rec = dict(exp=e, model=mdl, input=inp, n=len(rs))
        for k in ("Precision", "Recall", "F1", "FPR"):
            rec[k] = g(k).mean(); rec[k + "_sd"] = g(k).std(ddof=1)
        rec["train_s"] = g("train_s").mean()
        rec["FP"] = g("FP").sum(); rec["FN"] = g("FN").sum(); rec["TP"] = g("TP").sum(); rec["TN"] = g("TN").sum()
        diff = g("F1") - np.array([base_f1[int(r["fold"])] for r in rs])
        m, t, p = nb_test(diff)
        rec.update(dF1_vs_semgrep=m, p_vs_semgrep=p, folds_better=int((diff > 0).sum()))
        out.append(rec)
    e3 = [r for r in rows if r["exp"] == "E3"]
    with open(D / "summary.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(out[0].keys())); w.writeheader(); w.writerows(out)
    for r in out:
        print(f'{r["exp"]:4} {r["model"]:22} {r["input"]:10} P={r["Precision"]:.4f} R={r["Recall"]:.4f} '
              f'F1={r["F1"]:.4f}+-{r["F1_sd"]:.4f} FPR={r["FPR"]:.4f} t={r["train_s"]:.1f}s '
              f'dF1={r["dF1_vs_semgrep"]:+.4f} p={r["p_vs_semgrep"]:.4g} better={r["folds_better"]}')
    for r in e3:
        print("E3", r["model"], r["input"], "F1=%.4f R=%.4f FPR=%.4f n=%d" % (
            float(r["F1"]), float(r["Recall"]), float(r["FPR"]),
            int(r["TP"]) + int(r["FP"]) + int(r["FN"]) + int(r["TN"])))


if __name__ == "__main__":
    main()
