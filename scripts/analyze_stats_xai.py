"""Post-experiment statistical analysis, calibration, length-stratified evaluation,
cross-dataset transfer (OWASP -> Juliet), post-hoc XAI (Token Occlusion), and
publication-quality figures (300 DPI) for DT065 final report.
"""
import json
import sys
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
import torch
from scipy.stats import binomtest
from sklearn.metrics import (
    average_precision_score,
    confusion_matrix,
    precision_recall_curve,
    roc_auc_score,
    roc_curve,
)

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
from run_fair_experiments import build_model, encode_seqs, eval_probs, extract_static_features, predict_batches

PROC = ROOT / "data" / "processed"
OUT = ROOT / "results" / "final"
PREDS = OUT / "preds"
MODELS = OUT / "models"
FIG = OUT / "figures"
FIG.mkdir(parents=True, exist_ok=True)

plt.rcParams.update({
    "font.family": "DejaVu Sans",
    "font.size": 10,
    "axes.titlesize": 11.5,
    "axes.titleweight": "bold",
    "axes.grid": True,
    "grid.alpha": 0.25,
    "figure.dpi": 300,
})

MODEL_COLORS = {
    "VulFusionNet": "#D62728",
    "VulFusionNet_W2V": "#8C564B",
    "TextCNN": "#1F77B4",
    "BGRU": "#2CA02C",
    "BLSTM": "#9467BD",
    "GRU": "#FF7F0E",
    "LSTM": "#17BECF",
    "StaticMLP": "#BCBD22",
    "LogReg": "#7F7F7F",
    "Semgrep": "#E377C2",
    "FindSecBugs": "#333333",
}


# =====================================================================
# 1. Paired Bootstrap (2,000 resamples) & Exact McNemar Test
# =====================================================================
def paired_bootstrap_and_mcnemar(y: np.ndarray, p_a: np.ndarray, tau_a: float,
                                 p_b: np.ndarray, tau_b: float, n_boot: int = 2000, seed: int = 42):
    rng = np.random.RandomState(seed)
    n = len(y)
    pred_a = (p_a >= tau_a).astype(int)
    pred_b = (p_b >= tau_b).astype(int)

    # Exact McNemar on correctness at locked tau*
    a_ok = (pred_a == y)
    b_ok = (pred_b == y)
    n10 = int((a_ok & ~b_ok).sum())  # A right, B wrong
    n01 = int((~a_ok & b_ok).sum())  # A wrong, B right
    mcnemar_p = float(binomtest(min(n10, n01), n10 + n01, 0.5).pvalue) if (n10 + n01) > 0 else 1.0

    # Paired bootstrap on AUROC, AUPRC, F1@tau*
    def f1_fast(yt, pr):
        tp = ((pr == 1) & (yt == 1)).sum()
        fp = ((pr == 1) & (yt == 0)).sum()
        fn = ((pr == 0) & (yt == 1)).sum()
        d = 2 * tp + fp + fn
        return (2.0 * tp / d) if d > 0 else 0.0

    d_auroc, d_auprc, d_f1 = [], [], []
    for _ in range(n_boot):
        idx = rng.randint(0, n, size=n)
        yb = y[idx]
        if yb.min() == yb.max():
            continue
        d_auroc.append(roc_auc_score(yb, p_a[idx]) - roc_auc_score(yb, p_b[idx]))
        d_auprc.append(average_precision_score(yb, p_a[idx]) - average_precision_score(yb, p_b[idx]))
        d_f1.append(f1_fast(yb, pred_a[idx]) - f1_fast(yb, pred_b[idx]))

    def summarize(arr):
        a = np.asarray(arr)
        lo, hi = np.percentile(a, [2.5, 97.5])
        p_two = float(2.0 * min((a <= 0).mean(), (a >= 0).mean()))
        return dict(mean=float(a.mean()), ci95_lo=float(lo), ci95_hi=float(hi), p_boot=min(1.0, p_two))

    return {
        "n": int(n),
        "n10_A_right_B_wrong": n10,
        "n01_A_wrong_B_right": n01,
        "mcnemar_p": mcnemar_p,
        "delta_AUROC": summarize(d_auroc),
        "delta_AUPRC": summarize(d_auprc),
        "delta_F1": summarize(d_f1),
    }


def run_stats_for_dataset(tag: str, focal_model: str = "VulFusionNet_W2V",
                          compare_models=("VulFusionNet", "TextCNN", "BGRU", "BLSTM", "GRU", "LSTM", "StaticMLP", "LogReg", "Semgrep")):
    fp_focal = PREDS / f"{tag}_{focal_model}_s0.npz"
    if not fp_focal.exists():
        focal_model = "VulFusionNet"
        fp_focal = PREDS / f"{tag}_{focal_model}_s0.npz"
    if not fp_focal.exists():
        return {}
    za = np.load(fp_focal, allow_pickle=True)
    y = za["y_test"]
    pa, ta = za["p_test"], float(za["tau_star"])
    out = {}
    for cm in compare_models:
        if cm == focal_model:
            continue
        fp_b = PREDS / f"{tag}_{cm}_s0.npz"
        if not fp_b.exists():
            continue
        zb = np.load(fp_b, allow_pickle=True)
        out[f"{focal_model}_vs_{cm}"] = paired_bootstrap_and_mcnemar(
            y, pa, ta, zb["p_test"], float(zb["tau_star"])
        )
    return out


# =====================================================================
# 2. Plotting: ROC, PR, Confusion Matrix, Calibration, Seed Boxplot, Length Bins
# =====================================================================
def plot_roc_pr_cm(tag: str, title_prefix: str, focal: str = "VulFusionNet_W2V",
                   models_order=("VulFusionNet_W2V", "VulFusionNet", "TextCNN", "BGRU", "BLSTM", "GRU", "LSTM", "LogReg", "Semgrep")):
    fig, axes = plt.subplots(1, 3, figsize=(15.5, 4.7))
    present = []
    for m in models_order:
        fp = PREDS / f"{tag}_{m}_s0.npz"
        if fp.exists():
            present.append((m, np.load(fp, allow_pickle=True)))
    if not present:
        plt.close(fig)
        return
    if focal not in dict(present):
        focal = present[0][0]

    # (a) ROC Curve
    for m, z in present:
        y, p = z["y_test"], z["p_test"]
        auc = roc_auc_score(y, p)
        fpr, tpr, _ = roc_curve(y, p)
        lw = 2.4 if m == focal else 1.4
        ls = "--" if m in ("LogReg", "Semgrep") else "-"
        axes[0].plot(fpr, tpr, label=f"{m} ({auc:.3f})", color=MODEL_COLORS.get(m, None), lw=lw, ls=ls)
    axes[0].plot([0, 1], [0, 1], "k:", alpha=0.5)
    axes[0].set_xlabel("Tỷ lệ báo nhầm (FPR)")
    axes[0].set_ylabel("Tỷ lệ phát hiện (TPR / Recall)")
    axes[0].set_title("(a) Đường cong ROC (AUROC)")
    axes[0].legend(loc="lower right", fontsize=8)

    # (b) PR Curve
    y0 = present[0][1]["y_test"]
    prev = y0.mean()
    for m, z in present:
        y, p = z["y_test"], z["p_test"]
        ap = average_precision_score(y, p)
        if m == "Semgrep":
            # Binary rule-based tool: plot actual operating point as star instead of diagonal interpolation
            tp = ((p >= 0.5) & (y == 1)).sum()
            fp = ((p >= 0.5) & (y == 0)).sum()
            fn = ((p < 0.5) & (y == 1)).sum()
            pr_pt = tp / (tp + fp) if (tp + fp) else 0.0
            rc_pt = tp / (tp + fn) if (tp + fn) else 0.0
            axes[1].scatter([rc_pt], [pr_pt], marker="*", s=160, color=MODEL_COLORS.get(m, "#E377C2"),
                            edgecolors="black", linewidths=0.6, zorder=6,
                            label=f"Semgrep (P={pr_pt:.2f}, R={rc_pt:.2f})")
        else:
            prec, rec, _ = precision_recall_curve(y, p)
            lw = 2.4 if m == focal else 1.4
            ls = "--" if m == "LogReg" else "-"
            axes[1].plot(rec, prec, label=f"{m} ({ap:.3f})", color=MODEL_COLORS.get(m, None), lw=lw, ls=ls)
    axes[1].axhline(prev, color="gray", linestyle=":", lw=1.2, label=f"Ngẫu nhiên ({prev:.3f})")
    axes[1].set_xlabel("Độ phủ (Recall)")
    axes[1].set_ylabel("Độ chính xác dương (Precision)")
    axes[1].set_title("(b) Đường cong Precision–Recall (AUPRC)")
    axes[1].legend(loc="upper right" if prev < 0.25 else "lower left", fontsize=7.8, framealpha=0.9)

    # (c) Confusion Matrix of focal model at locked tau*
    z_f = dict(present).get(focal, present[0][1])
    yf, pf, tf = z_f["y_test"], z_f["p_test"], float(z_f["tau_star"])
    cm = confusion_matrix(yf, (pf >= tf).astype(int))
    im = axes[2].imshow(cm, cmap="Blues")
    axes[2].set_xticks([0, 1])
    axes[2].set_yticks([0, 1])
    axes[2].set_xticklabels(["Dự đoán:\nAn toàn (0)", "Dự đoán:\nCó lỗi (1)"])
    axes[2].set_yticklabels(["Thực tế:\nAn toàn (0)", "Thực tế:\nCó lỗi (1)"])
    thresh = cm.max() / 2.0
    lbls = [["TN", "FP"], ["FN", "TP"]]
    for i in range(2):
        for j in range(2):
            pct = 100.0 * cm[i, j] / cm[i].sum()
            axes[2].text(j, i, f"{lbls[i][j]} = {cm[i, j]}\n({pct:.1f}%)",
                         ha="center", va="center",
                         color="white" if cm[i, j] > thresh else "black",
                         fontsize=10.5, fontweight="bold")
    axes[2].set_title(f"(c) Ma trận nhầm lẫn — {focal}\n(ngưỡng khóa τ* = {tf:.3f})")
    axes[2].grid(False)

    fig.suptitle(f"{title_prefix} — Đường cong ROC, PR và Ma trận nhầm lẫn trên tập Test độc lập",
                 fontsize=13, fontweight="bold", y=1.02)
    plt.tight_layout()
    fig.savefig(FIG / f"fig_perf_{tag}.png", bbox_inches="tight")
    plt.close(fig)


def plot_seed_stability_and_calibration(tag: str, title_prefix: str,
                                        models_order=("VulFusionNet_W2V", "VulFusionNet", "TextCNN", "BGRU", "BLSTM", "GRU", "LSTM", "StaticMLP", "LogReg")):
    csv_p = OUT / f"results_{tag}.csv"
    if not csv_p.exists():
        return
    df = pd.read_csv(csv_p)
    present_m = [m for m in models_order if m in df["model"].values]

    fig, axes = plt.subplots(1, 3, figsize=(16.0, 4.7))

    # (a) Seed stability boxplot (F1@tau*)
    data_f1 = [df[df.model == m]["F1"].values for m in present_m]
    bp = axes[0].boxplot(data_f1, tick_labels=present_m, patch_artist=True, showmeans=True)
    for patch, m in zip(bp["boxes"], present_m):
        patch.set_facecolor(MODEL_COLORS.get(m, "#CCCCCC"))
        patch.set_alpha(0.75)
    axes[0].tick_params(axis="x", rotation=32, labelsize=8.3)
    axes[0].set_ylabel("F1-score tại ngưỡng khóa τ*")
    axes[0].set_title("(a) Độ ổn định F1 qua 5 seed độc lập")

    # (b) Seed stability boxplot (AUPRC)
    data_ap = [df[df.model == m]["AUPRC"].values for m in present_m]
    bp2 = axes[1].boxplot(data_ap, tick_labels=present_m, patch_artist=True, showmeans=True)
    for patch, m in zip(bp2["boxes"], present_m):
        patch.set_facecolor(MODEL_COLORS.get(m, "#CCCCCC"))
        patch.set_alpha(0.75)
    axes[1].tick_params(axis="x", rotation=32, labelsize=8.3)
    axes[1].set_ylabel("AUPRC trên tập Test")
    axes[1].set_title("(b) Độ ổn định AUPRC qua 5 seed độc lập")

    # (c) Calibration Reliability Curve (seed 0) for top 4 models
    cal_models = [m for m in ("VulFusionNet_W2V", "VulFusionNet", "TextCNN", "BGRU", "LogReg") if (PREDS / f"{tag}_{m}_s0.npz").exists()]
    bins = np.linspace(0.0, 1.0, 11)
    axes[2].plot([0, 1], [0, 1], "k--", lw=1.2, label="Hiệu chuẩn lý tưởng")
    for m in cal_models:
        z = np.load(PREDS / f"{tag}_{m}_s0.npz", allow_pickle=True)
        y, p = z["y_test"], z["p_test"]
        xs, ys = [], []
        for lo, hi in zip(bins[:-1], bins[1:]):
            mk = (p >= lo) & (p < hi if hi < 1.0 else p <= hi)
            if mk.sum() >= 5:
                xs.append(p[mk].mean())
                ys.append(y[mk].mean())
        ece = float(df[(df.model == m) & (df.seed_idx == 0)]["ECE"].iloc[0])
        axes[2].plot(xs, ys, marker="o", lw=1.8, color=MODEL_COLORS.get(m, None), label=f"{m} (ECE={ece:.3f})")
    axes[2].set_xlabel("Xác suất dự đoán trung bình")
    axes[2].set_ylabel("Tần suất có lỗi thực tế")
    axes[2].set_title("(c) Đường cong hiệu chuẩn xác suất")
    axes[2].legend(fontsize=8)

    fig.suptitle(f"{title_prefix} — Độ ổn định theo seed & Hiệu chuẩn xác suất", fontsize=13, fontweight="bold", y=1.02)
    plt.tight_layout()
    fig.savefig(FIG / f"fig_stability_cal_{tag}.png", bbox_inches="tight")
    plt.close(fig)


def plot_length_stratified(tag: str, parquet_name: str, title_prefix: str,
                           models=("VulFusionNet_W2V", "VulFusionNet", "TextCNN", "BGRU", "LogReg")):
    df = pd.read_parquet(PROC / parquet_name)
    te_df = df[df["split_s0"] == "test"].reset_index(drop=True)
    # 4 quantile length bins
    q = np.quantile(te_df["tok_len"], [0, 0.25, 0.5, 0.75, 1.0])
    q = np.unique(np.round(q).astype(int))
    if len(q) < 4:
        return {}
    bin_labels = [f"{q[i]}–{q[i+1]}" for i in range(len(q) - 1)]
    bins = pd.cut(te_df["tok_len"], bins=q, include_lowest=True, labels=bin_labels)

    fig, ax = plt.subplots(figsize=(8.2, 4.4))
    out = {}
    x = np.arange(len(bin_labels))
    for m in models:
        fp = PREDS / f"{tag}_{m}_s0.npz"
        if not fp.exists():
            continue
        z = np.load(fp, allow_pickle=True)
        y, p, tau = z["y_test"], z["p_test"], float(z["tau_star"])
        f1s = []
        for bl in bin_labels:
            mk = (bins == bl).values
            if mk.sum() > 0 and y[mk].sum() > 0:
                f1s.append(eval_probs(y[mk], p[mk], tau)["F1"])
            else:
                f1s.append(np.nan)
        out[m] = dict(zip(bin_labels, [None if np.isnan(v) else round(float(v), 4) for v in f1s]))
        ax.plot(x, f1s, marker="o", lw=2.0, color=MODEL_COLORS.get(m, None), label=m)
    ax.set_xticks(x)
    ax.set_xticklabels([f"{b} tok" for b in bin_labels])
    ax.set_xlabel("Nhóm độ dài chuỗi token (phân vị 25%)")
    ax.set_ylabel("F1-score tại ngưỡng khóa τ*")
    ax.set_title(f"{title_prefix} — Hiệu năng theo độ dài mã nguồn")
    ax.legend(fontsize=8.5)
    plt.tight_layout()
    fig.savefig(FIG / f"fig_length_{tag}.png", bbox_inches="tight")
    plt.close(fig)
    return out


# =====================================================================
# 3. Post-Hoc XAI: Token Occlusion (BiModalNet-style sliding-window/token occlusion)
# =====================================================================
def run_xai_occlusion(tag: str, parquet_name: str, model_name: str = "VulFusionNet"):
    ckpt_p = MODELS / f"{tag}_{model_name}_s0.pt"
    if not ckpt_p.exists():
        return None
    ck = torch.load(ckpt_p, map_location="cpu", weights_only=False)
    vocab = ck["vocab"]
    L = ck["max_len"]
    tau = float(ck["tau_star"])
    tok_col = ck["token_col"]
    masked_static = bool(ck.get("masked_static", False))

    model = build_model(ck["model_name"], len(vocab) + 2, ck["n_static"])
    model.load_state_dict(ck["state_dict"])
    model.eval()

    df = pd.read_parquet(PROC / parquet_name)
    te_df = df[df["split_s0"] == "test"].reset_index(drop=True)
    seqs = [s.split()[:L] for s in te_df[tok_col].tolist()]
    y = te_df["label"].values.astype(int)
    S_raw = extract_static_features(te_df, masked_strings=masked_static)
    S_norm = ((S_raw - ck["scaler_mean"]) / ck["scaler_scale"]).astype(np.float32)

    X_te = encode_seqs(seqs, vocab, L)
    S_te = torch.from_numpy(S_norm)
    probs = predict_batches(model, X_te, S_te)
    preds = (probs >= tau).astype(int)

    # Pick representative TP, FP, FN, TN examples (moderate length 25..160 for clean display)
    cases = {}
    for cname, cond in [
        ("TP", (y == 1) & (preds == 1)),
        ("FP", (y == 0) & (preds == 1)),
        ("FN", (y == 1) & (preds == 0)),
        ("TN", (y == 0) & (preds == 0)),
    ]:
        idxs = np.where(cond)[0]
        if len(idxs) == 0:
            continue
        # Prefer high-confidence moderate-length sample
        cand = sorted(
            idxs,
            key=lambda i: (abs(len(seqs[i]) - 90) / 100.0 - abs(probs[i] - 0.5)),
        )
        i = int(cand[0])
        base_p = float(probs[i])
        toks = seqs[i]
        # Sliding 3-token window occlusion (replace window with PAD=0)
        x_base = X_te[i:i + 1].clone()
        s_one = S_te[i:i + 1]
        n_tok = len(toks)
        batch_x = x_base.repeat(n_tok, 1)
        for j in range(n_tok):
            lo, hi = max(0, j - 1), min(n_tok, j + 2)
            batch_x[j, lo:hi] = 0
        with torch.no_grad():
            p_occ = torch.sigmoid(model(batch_x, s_one.repeat(n_tok, 1))).numpy()
        # Positive delta = masking this token REDUCES vuln probability => token pushes TOWARD vulnerable
        imp = base_p - p_occ
        top_idx = np.argsort(np.abs(imp))[::-1][:12]
        top_tokens = [(toks[j], int(j), round(float(imp[j]), 4)) for j in top_idx]
        cases[cname] = {
            "sample_id": str(te_df.loc[i, "sample_id"]),
            "cwe": str(te_df.loc[i, "cwe"]) if "cwe" in te_df.columns else "",
            "repo_or_cat": str(te_df.loc[i, "repo_name"]) if "repo_name" in te_df.columns else str(te_df.loc[i, "category"]),
            "true_label": int(y[i]),
            "pred_prob": round(base_p, 4),
            "tau_star": round(tau, 4),
            "n_tokens": n_tok,
            "top_tokens": top_tokens,
        }

    # Global occlusion summary across 60 random TP test samples -> aggregate token impact
    tp_idxs = np.where((y == 1) & (preds == 1))[0]
    rng = np.random.RandomState(42)
    sample_tps = rng.choice(tp_idxs, size=min(60, len(tp_idxs)), replace=False) if len(tp_idxs) else []
    tok_scores = {}
    tok_counts = {}
    for i in sample_tps:
        toks = seqs[i]
        n_tok = min(len(toks), L)
        x_base = X_te[i:i + 1]
        s_one = S_te[i:i + 1]
        base_p = float(probs[i])
        # Stride 2 for fast global attribution
        pos_list = list(range(0, n_tok, 2))
        batch_x = x_base.repeat(len(pos_list), 1)
        for bi, j in enumerate(pos_list):
            batch_x[bi, max(0, j - 1):min(n_tok, j + 2)] = 0
        with torch.no_grad():
            p_occ = torch.sigmoid(model(batch_x, s_one.repeat(len(pos_list), 1))).numpy()
        for bi, j in enumerate(pos_list):
            t = toks[j]
            if len(t) <= 1 or t in ("{", "}", "(", ")", ";", ",", "."):
                continue
            delta = float(base_p - p_occ[bi])
            tok_scores[t] = tok_scores.get(t, 0.0) + delta
            tok_counts[t] = tok_counts.get(t, 0) + 1

    global_top = sorted(
        [(t, tok_scores[t] / tok_counts[t], tok_counts[t]) for t in tok_scores if tok_counts[t] >= 3],
        key=lambda x: -x[1],
    )[:15]

    # Plot XAI figure: (a) Global top vulnerability-driving tokens, (b) TP case, (c) FP or FN case
    fig, axes = plt.subplots(1, 3, figsize=(15.5, 4.8))
    if global_top:
        gt_lbl = [f"{t} (n={c})" for t, _, c in global_top[::-1]]
        gt_val = [v for _, v, _ in global_top[::-1]]
        axes[0].barh(gt_lbl, gt_val, color="#D62728", alpha=0.85)
        axes[0].set_xlabel("ΔP trung bình khi che token (Occlusion)")
        axes[0].set_title("(a) Top token đẩy xác suất Lỗ hổng (toàn cục)")

    for ax_idx, cname in [(1, "TP"), (2, "FP" if "FP" in cases else "FN")]:
        if cname not in cases:
            continue
        cinfo = cases[cname]
        tlist = cinfo["top_tokens"][:10][::-1]
        lbls = [f"{t} [@{pos}]" for t, pos, _ in tlist]
        vals = [v for _, _, v in tlist]
        cols = ["#D62728" if v > 0 else "#1F77B4" for v in vals]
        axes[ax_idx].barh(lbls, vals, color=cols, alpha=0.85)
        axes[ax_idx].axvline(0, color="black", lw=0.9)
        axes[ax_idx].set_xlabel("ΔP = P(gốc) − P(che token)")
        axes[ax_idx].set_title(
            f"({'b' if ax_idx == 1 else 'c'}) Ca {cname}: {cinfo['sample_id']} ({cinfo['cwe']})\n"
            f"P={cinfo['pred_prob']:.3f} vs τ*={cinfo['tau_star']:.3f}"
        )

    fig.suptitle(f"Giải thích mô hình hậu kiểm (XAI — Token Occlusion) trên {tag.upper()} ({model_name})",
                 fontsize=13, fontweight="bold", y=1.02)
    plt.tight_layout()
    fig.savefig(FIG / f"fig_xai_{tag}.png", bbox_inches="tight")
    plt.close(fig)

    return {"model": model_name, "cases": cases, "global_top_tokens": [(t, round(v, 5), c) for t, v, c in global_top]}


# =====================================================================
# 4. Cross-Dataset Generalization: OWASP-trained -> Juliet-Java Test
# =====================================================================
def run_cross_dataset_owasp_to_juliet():
    jul = pd.read_parquet(PROC / "juliet_java_clean.parquet")
    y_j = jul["label"].values.astype(int)
    S_j_raw = extract_static_features(jul, masked_strings=False)
    seqs_j = [s.split() for s in jul["std_tokens"].tolist()]
    rows = []
    for mname in ("LSTM", "BLSTM", "GRU", "BGRU", "TextCNN", "StaticMLP", "VulFusionNet", "VulFusionNet_W2V"):
        ckpt_p = MODELS / f"owasp_{mname}_s0.pt"
        if not ckpt_p.exists():
            continue
        ck = torch.load(ckpt_p, map_location="cpu", weights_only=False)
        model = build_model(ck["model_name"], len(ck["vocab"]) + 2, ck["n_static"])
        model.load_state_dict(ck["state_dict"])
        X_j = encode_seqs(seqs_j, ck["vocab"], ck["max_len"])
        S_j = torch.from_numpy(((S_j_raw - ck["scaler_mean"]) / ck["scaler_scale"]).astype(np.float32))
        p_j = predict_batches(model, X_j, S_j)
        m = eval_probs(y_j, p_j, float(ck["tau_star"]))
        m.update(direction="OWASP->Juliet", model=mname)
        rows.append(m)
    if "semgrep_flag" in jul.columns:
        m = eval_probs(y_j, jul["semgrep_flag"].values.astype(float), 0.5)
        m.update(direction="Rule-based->Juliet", model="Semgrep")
        rows.append(m)
    if rows:
        pd.DataFrame(rows).to_csv(OUT / "cross_dataset_owasp_to_juliet.csv", index=False)
    return rows


def plot_loco_unseen_cwe():
    loco_p = OUT / "owasp_loco_unseen_cwe.csv"
    if not loco_p.exists():
        return
    df = pd.read_csv(loco_p)
    piv = df.pivot(index="unseen_cwe", columns="model", values="F1")
    order_m = [m for m in ("Semgrep", "StaticMLP", "TextCNN", "VulFusionNet") if m in piv.columns]
    piv = piv[order_m].sort_values("VulFusionNet", ascending=True)
    fig, ax = plt.subplots(figsize=(11.5, 5.4))
    x = np.arange(len(piv))
    w = 0.2
    for idx, m in enumerate(order_m):
        offset = (idx - (len(order_m) - 1) / 2.0) * w
        ax.bar(x + offset, piv[m].values, w, label=f"{m} (TB={piv[m].mean():.3f})",
               color=MODEL_COLORS.get(m, None), alpha=0.88)
    ax.set_xticks(x)
    ax.set_xticklabels(piv.index, rotation=25, ha="right")
    ax.set_ylabel("F1-score trên loại CWE hoàn toàn chưa học")
    ax.set_ylim(0, 1.12)
    ax.set_title("Thí nghiệm Leave-One-CWE-Out trên OWASP Benchmark (Kiểm chứng hạn chế 6.1.3 của Liang et al. 2025)")
    ax.legend(loc="upper left", ncol=2, fontsize=9)
    plt.tight_layout()
    fig.savefig(FIG / "fig_loco_unseen_cwe.png", bbox_inches="tight")
    plt.close(fig)


def main():
    summary_stats = {}
    for tag, pq, title in [
        ("owasp", "owasp_clean.parquet", "OWASP Benchmark Java 1.2"),
        ("owasp_masked", "owasp_clean.parquet", "OWASP Benchmark (Che chuỗi hằng)"),
        ("megavul", "megavul_java_clean.parquet", "MegaVul-Java (Dự án thật, tách Repo)"),
        ("juliet", "juliet_java_clean.parquet", "NIST SARD Juliet Java v1.3"),
    ]:
        if not (OUT / f"results_{tag}.csv").exists():
            continue
        print(f"Analyzing {tag} ...", flush=True)
        plot_roc_pr_cm(tag, title)
        plot_seed_stability_and_calibration(tag, title)
        len_res = plot_length_stratified(tag, pq, title)
        st = run_stats_for_dataset(tag)
        xai_m = "VulFusionNet_W2V" if (MODELS / f"{tag}_VulFusionNet_W2V_s0.pt").exists() else "VulFusionNet"
        xai = run_xai_occlusion(tag, pq, xai_m)
        summary_stats[tag] = {"bootstrap_mcnemar": st, "length_bins": len_res, "xai": xai}

    plot_loco_unseen_cwe()
    cross = run_cross_dataset_owasp_to_juliet()
    summary_stats["cross_owasp_to_juliet"] = cross
    (OUT / "stats_and_xai_summary.json").write_text(
        json.dumps(summary_stats, indent=2, ensure_ascii=False), encoding="utf-8"
    )
    print("ALL STATS, CALIBRATION, LENGTH BINS, XAI & PLOTS COMPLETED!", flush=True)


if __name__ == "__main__":
    main()
