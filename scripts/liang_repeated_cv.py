"""Kiem dinh xep hang mo hinh bang repeated 5-fold CV (3 lan lap x 5 fold = 15 fold).

Lan 0: results/liang_dl/folds_E1.csv ; lan 1-2: results/liang_dl/repeat_r*_*.csv
Kiem dinh: t hieu chinh Nadeau-Bengio cho repeated k-fold (Bouckaert & Frank 2004):
    t = mean(d) / sqrt((1/(k*r) + n_test/n_train) * var(d))
Xuat: results/liang_dl/repeated_summary.json
"""
import csv, glob, json
from pathlib import Path
import numpy as np
from scipy import stats

D = Path(__file__).resolve().parents[1] / "results/liang_dl"
DL = ["LSTM", "BLSTM", "GRU", "BGRU", "CNN"]


def load():
    rows = {}
    for r in csv.DictReader(open(D / "folds_E1.csv", encoding="utf-8")):
        if r["exp"] == "E1":
            rows[(r["model"], f"0-{r['fold']}")] = r
        elif r["exp"] == "BASE" and r["model"] == "Semgrep":
            rows[("Semgrep", f"0-{r['fold']}")] = r
    for f in glob.glob(str(D / "repeat_r*.csv")):
        for r in csv.DictReader(open(f, encoding="utf-8")):
            rows[(r["model"], r["fold"])] = r
    return rows


def corrected_t(d, ratio=0.25):
    n = len(d); m = d.mean(); v = d.var(ddof=1)
    t = m / np.sqrt((1 / n + ratio) * v) if v > 0 else np.inf
    return float(m), float(t), float(2 * stats.t.sf(abs(t), n - 1))


def main():
    rows = load()
    folds = sorted({f for (_, f) in rows if all((m, f) in rows for m in DL + ["Semgrep"])})
    F = {m: np.array([float(rows[(m, f)]["F1"]) for f in folds]) for m in DL + ["Semgrep"]}
    out = {"n_folds": len(folds), "folds": folds, "models": {}}
    ranks = np.array([stats.rankdata([-F[m][i] for m in DL]) for i in range(len(folds))])
    for j, m in enumerate(DL + ["Semgrep"]):
        g = lambda k: np.array([float(rows[(m, f)][k]) for f in folds])
        out["models"][m] = dict(F1=float(g("F1").mean()), F1_sd=float(g("F1").std(ddof=1)),
                                Precision=float(g("Precision").mean()), Recall=float(g("Recall").mean()),
                                FPR=float(g("FPR").mean()), train_s=float(g("train_s").mean()),
                                mean_rank=float(ranks[:, j].mean()) if m in DL else None,
                                # so fold co F1 cao nhat (tinh ca truong hop dong hang)
                                rank1=int(sum(F[m][i] >= max(F[o][i] for o in DL) for i in range(len(folds))))
                                if m in DL else None)
    pairs = [("BGRU", o) for o in DL if o != "BGRU"] + [("BLSTM", "LSTM"), ("BGRU", "GRU"), ("BGRU", "Semgrep"), ("CNN", "BGRU")]
    out["pairs"] = {}
    for a, b in pairs:
        d = F[a] - F[b]
        m, t, p = corrected_t(d)
        w, l = int((d > 0).sum()), int((d < 0).sum())
        # kiem dinh dau (sign test): dem so fold thang/thua, bo fold hoa
        p_sign = float(stats.binomtest(w, w + l, 0.5).pvalue) if w + l else 1.0
        out["pairs"][f"{a}-{b}"] = dict(dF1=m, t=t, p=p, p_sign=p_sign, wins=w, ties=int((d == 0).sum()),
                                        losses=l)
    # Friedman: 5 mo hinh tren 15 fold
    fr = stats.friedmanchisquare(*[F[m] for m in DL])
    out["friedman"] = dict(stat=float(fr.statistic), p=float(fr.pvalue))
    # ---- Hoi quy logistic tren dau vao chuan hoa (lan 0: folds_E4.csv; lan 1-2: repeat_r*_LR.csv)
    LRN = "LogReg bag-of-token"
    if (D / "folds_E4.csv").exists():
        for r in csv.DictReader(open(D / "folds_E4.csv", encoding="utf-8")):
            if r["exp"] == "E4" and r["model"] == LRN:
                rows[(LRN, f"0-{r['fold']}")] = r
    if all((LRN, f) in rows for f in folds):
        v = np.array([float(rows[(LRN, f)]["F1"]) for f in folds])
        out["logreg_std"] = dict(F1=float(v.mean()), F1_sd=float(v.std(ddof=1)), n=len(folds))
        print("LogReg chuan hoa:", out["logreg_std"])

    # ---- Bien the che chuoi hang (E5): lan 0 trong folds_E5.csv, lan 1-2 trong repeat_masked_r*.csv
    MM = ["BGRU", "CNN", "LogReg bag-of-token"]
    mrows = {}
    if (D / "folds_E5.csv").exists():
        for r in csv.DictReader(open(D / "folds_E5.csv", encoding="utf-8")):
            if r["exp"] == "E5":
                mrows[(r["model"], f"0-{r['fold']}")] = r
    for f in glob.glob(str(D / "repeat_masked_r*.csv")):
        for r in csv.DictReader(open(f, encoding="utf-8")):
            mrows[(r["model"], r["fold"])] = r
    mfolds = sorted({f for (_, f) in mrows if all((m, f) in mrows for m in MM)})
    if mfolds:
        MF = {m: np.array([float(mrows[(m, f)]["F1"]) for f in mfolds]) for m in MM}
        ms = {"n_folds": len(mfolds), "models": {}, "pairs": {}}
        for m in MM:
            ms["models"][m] = dict(F1=float(MF[m].mean()), F1_sd=float(MF[m].std(ddof=1)),
                                   rank1=int(sum(MF[m][i] >= max(MF[o][i] for o in MM) for i in range(len(mfolds)))))
        for a_, b_ in (("BGRU", "CNN"), ("BGRU", "LogReg bag-of-token"), ("CNN", "LogReg bag-of-token")):
            d = MF[a_] - MF[b_]
            m_, t_, p_ = corrected_t(d)
            w, l = int((d > 0).sum()), int((d < 0).sum())
            ms["pairs"][f"{a_}-{b_}"] = dict(dF1=m_, p=p_, p_sign=float(stats.binomtest(w, w + l, 0.5).pvalue) if w + l else 1.0,
                                            wins=w, losses=l)
        out["masked"] = ms
        print("masked folds:", len(mfolds))
        for m, r in ms["models"].items():
            print(f"  {m:20} F1={r['F1']:.4f}+-{r['F1_sd']:.4f} top1={r['rank1']}")
        for k, r in ms["pairs"].items():
            print(f"  {k:28} dF1={r['dF1']:+.4f} p={r['p']:.4g} sign={r['p_sign']:.4g} W/L={r['wins']}/{r['losses']}")
    json.dump(out, open(D / "repeated_summary.json", "w", encoding="utf-8"), indent=2, ensure_ascii=False)
    print("folds:", len(folds))
    for m, r in out["models"].items():
        print(f"{m:8} F1={r['F1']:.4f}+-{r['F1_sd']:.4f} P={r['Precision']:.4f} R={r['Recall']:.4f} "
              f"FPR={r['FPR']:.4f} t={r['train_s']:.0f}s rank={r['mean_rank']} top1={r['rank1']}")
    for k, r in out["pairs"].items():
        print(f"{k:14} dF1={r['dF1']:+.4f} p={r['p']:.4g} sign={r['p_sign']:.4g} W/T/L={r['wins']}/{r['ties']}/{r['losses']}")
    print("Friedman", out["friedman"])


if __name__ == "__main__":
    main()
