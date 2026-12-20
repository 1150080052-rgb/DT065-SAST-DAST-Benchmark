# -*- coding: utf-8 -*-
"""Vẽ các hình 3.2, 3.3 và 4.1–4.6 của báo cáo từ số liệu trong results/final và data/processed."""
import json
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
from matplotlib.ticker import FuncFormatter
from sklearn.metrics import precision_recall_curve, roc_curve

ROOT = Path(__file__).resolve().parents[1]
RES = ROOT / "results" / "final"
OUT = ROOT / "figures"
NAME = {"VulFusionNet_W2V": "CNN+SAST+W2V", "VulFusionNet": "CNN+SAST", "TextCNN": "CNN", "StaticMLP": "MLP tĩnh"}
COL = {"VulFusionNet_W2V": "#B2182B", "VulFusionNet": "#E08214", "TextCNN": "#2166AC", "BGRU": "#1B7837",
       "BLSTM": "#762A83", "GRU": "#01A0A0", "LSTM": "#8C510A", "StaticMLP": "#555555", "LogReg": "#999999", "Semgrep": "#000000"}
STY = {"StaticMLP": "--", "LogReg": ":", "Semgrep": "-."}
plt.rcParams.update({"font.family": "Times New Roman", "font.size": 11, "axes.spines.top": False, "axes.spines.right": False,
                     "axes.grid": True, "grid.color": "#E3E3E3", "grid.linewidth": 0.6, "axes.axisbelow": True, "legend.frameon": False})


def vi(d):
    return FuncFormatter(lambda v, _: f"{v:.{d}f}".replace(".", ","))


def ng(v):
    return f"{int(v):,}".replace(",", ".")


def save(fig, name):
    fig.tight_layout()
    fig.savefig(OUT / name, dpi=220)
    plt.close(fig)


def owasp():
    d = pd.read_parquet(ROOT / "data/processed/owasp_clean.parquet")
    fig, ax = plt.subplots(1, 2, figsize=(7.4, 3.0), gridspec_kw={"width_ratios": [1.15, 1]})
    c = d.groupby(["category", "label"]).size().unstack().sort_values(1)
    y = np.arange(len(c))
    ax[0].barh(y, c[1], color="#B2182B", label="Có lỗi")
    ax[0].barh(y, c[0], left=c[1], color="#92C5DE", label="An toàn")
    ax[0].set_yticks(y, c.index); ax[0].set_xlabel("Số ca kiểm thử"); ax[0].legend(loc="lower right"); ax[0].grid(axis="y", visible=False)
    ax[0].set_title("a) Số ca theo nhóm lỗi", fontsize=11)
    b = np.linspace(60, 860, 41)
    ax[1].hist([d[d.label == 1].tok_len, d[d.label == 0].tok_len], bins=b, color=["#B2182B", "#92C5DE"], stacked=True, label=["Có lỗi", "An toàn"])
    ax[1].axvline(560, color="k", ls="--", lw=1); ax[1].text(568, ax[1].get_ylim()[1] * .9, "cắt ở L = 560", fontsize=10)
    ax[1].set_xlabel("Số token của ca kiểm thử"); ax[1].set_ylabel("Số ca")
    ax[1].set_title("b) Độ dài chuỗi token", fontsize=11)
    save(fig, "hinh_3_2_owasp.png")


def megavul():
    a = json.loads((RES / "data_audit_report.json").read_text(encoding="utf-8"))["megavul_java"]
    o, s = a["original_split_audit"], a["splits"]["split_s0"]
    fig, ax = plt.subplots(1, 2, figsize=(7.4, 3.1), gridspec_kw={"width_ratios": [1.25, 1]})
    lab = ["Hàm trùng\nTrain–Val", "Hàm trùng\nTrain–Test", "Hàm trùng\nVal–Test", "Kho có ở cả\nTrain và Test"]
    bf = [o["orig_leak_tr_va"], o["orig_leak_tr_te"], o["orig_leak_va_te"], o["orig_repo_overlap_tr_te"]]
    af = [s["token_overlap_tr_va"], s["token_overlap_tr_te"], s["token_overlap_va_te"], s["group_overlap"]]
    x = np.arange(4)
    r1 = ax[0].bar(x - .2, bf, .38, color="#B2182B", label="Cách chia gốc"); r2 = ax[0].bar(x + .2, af, .38, color="#2166AC", label="Sau làm sạch, chia theo kho")
    ax[0].bar_label(r1, fontsize=10); ax[0].bar_label(r2, fontsize=10)
    ax[0].set_xticks(x, lab, fontsize=9.5); ax[0].set_ylabel("Số lượng"); ax[0].set_ylim(0, 400); ax[0].legend(loc="upper left", fontsize=9.5); ax[0].grid(axis="x", visible=False)
    ax[0].set_title("a) Rò rỉ giữa các tập", fontsize=11)
    t = list(a["top_cwes_vuln"].items()); t = [(("Khác" if k == "CWE-Other" else k), v) for k, v in t][:10][::-1]
    b = ax[1].barh([k for k, _ in t], [v for _, v in t], color="#2166AC"); ax[1].bar_label(b, fontsize=9.5, padding=2)
    ax[1].set_xlim(0, 280); ax[1].set_xlabel("Số hàm có lỗi"); ax[1].grid(axis="y", visible=False); ax[1].set_title("b) Mười nhóm lỗi nhiều nhất", fontsize=11)
    save(fig, "hinh_3_3_megavul.png")


def perf(tag, models, fname):
    P = {m: np.load(RES / "preds" / f"{tag}_{m}_s0.npz", allow_pickle=True) for m in models}
    fig, ax = plt.subplots(1, 3, figsize=(7.9, 3.1), gridspec_kw={"width_ratios": [1, 1, .82]})
    for m in models:
        y, p = P[m]["y_test"], P[m]["p_test"]
        lw = 2.0 if m == "VulFusionNet_W2V" else 1.0
        if m == "Semgrep":
            q = p >= .5; tp = (q & (y == 1)).sum()
            ax[0].plot((q & (y == 0)).sum() / (y == 0).sum(), tp / y.sum(), "k*", ms=9, label="Semgrep")
            ax[1].plot(tp / y.sum(), tp / q.sum(), "k*", ms=9)
            continue
        f, t, _ = roc_curve(y, p); ax[0].plot(f, t, color=COL[m], ls=STY.get(m, "-"), lw=lw, label=NAME.get(m, m))
        pr, rc, _ = precision_recall_curve(y, p); ax[1].plot(rc, pr, color=COL[m], ls=STY.get(m, "-"), lw=lw)
    ax[0].plot([0, 1], [0, 1], color="#BBBBBB", lw=.8)
    base = P[models[0]]["y_test"].mean(); ax[1].axhline(base, color="#BBBBBB", lw=.8)
    ax[0].set(xlabel="FPR", ylabel="Recall"); ax[1].set(xlabel="Recall", ylabel="Precision", ylim=(0, 1.03))
    ax[0].set_title("a) Đường cong ROC", fontsize=11); ax[1].set_title("b) Đường cong PR", fontsize=11)
    for k in (0, 1):
        ax[k].xaxis.set_major_formatter(vi(1)); ax[k].yaxis.set_major_formatter(vi(1))
    ax[0].legend(fontsize=7.8, loc="lower right", handlelength=1.6, labelspacing=.25)
    q = P["VulFusionNet_W2V"]; y = q["y_test"]; h = q["p_test"] >= float(q["tau_star"])
    M = np.array([[(~h & (y == 0)).sum(), (h & (y == 0)).sum()], [(~h & (y == 1)).sum(), (h & (y == 1)).sum()]])
    R = M / M.sum(1, keepdims=True)
    ax[2].imshow(R, cmap="Blues", vmin=0, vmax=1.15); ax[2].grid(False)
    for i in range(2):
        for j in range(2):
            ax[2].text(j, i, f"{ng(M[i, j])}\n({R[i, j]*100:.1f}%)".replace(".", ",") if M[i, j] < 1000 else f"{ng(M[i, j])}\n(" + f"{R[i, j]*100:.1f}%)".replace(".", ","),
                       ha="center", va="center", color="white" if R[i, j] > .6 else "black", fontsize=10.5)
    ax[2].set_xticks([0, 1], ["An toàn", "Có lỗi"]); ax[2].set_yticks([0, 1], ["An toàn", "Có lỗi"], rotation=90, va="center")
    ax[2].set_xlabel("Mô hình dự đoán"); ax[2].set_ylabel("Nhãn"); ax[2].set_title("c) CNN+SAST+W2V", fontsize=11)
    for s in ax[2].spines.values(): s.set_visible(False)
    print(tag, "tau*", float(q["tau_star"]), M.tolist())
    save(fig, fname)


def box():
    fig, ax = plt.subplots(1, 2, figsize=(7.6, 3.1), gridspec_kw={"width_ratios": [.8, 1]})
    for a, f, t in ((ax[0], "results_owasp_masked.csv", "a) OWASP-Masked"), (ax[1], "results_megavul.csv", "b) MegaVul-Java")):
        d = pd.read_csv(RES / f)
        ms = [m for m in ["VulFusionNet_W2V", "VulFusionNet", "TextCNN", "BGRU", "BLSTM", "GRU", "LSTM", "StaticMLP", "LogReg"] if m in set(d.model)]
        bp = a.boxplot([d[d.model == m].F1 for m in ms], patch_artist=True, widths=.55, medianprops={"color": "k"}, showfliers=False)
        for p, m in zip(bp["boxes"], ms): p.set(facecolor=COL[m], alpha=.35, edgecolor=COL[m])
        for i, m in enumerate(ms, 1): a.plot([i] * 5, d[d.model == m].F1, "o", ms=3.2, color=COL[m])
        a.set_xticks(range(1, len(ms) + 1), [NAME.get(m, m) for m in ms], rotation=35, ha="right", fontsize=9.5)
        a.set_title(t, fontsize=11); a.set_ylabel("F1 tại τ*"); a.yaxis.set_major_formatter(vi(2)); a.grid(axis="x", visible=False)
    save(fig, "hinh_4_4_f1_5_seed.png")


def loco():
    d = pd.read_csv(RES / "owasp_loco_unseen_cwe.csv").pivot_table(index="unseen_cwe", columns="model", values="F1")
    d = d.sort_values("TextCNN"); y = np.arange(len(d))
    fig, ax = plt.subplots(figsize=(6.8, 3.5))
    for i, (_, r) in enumerate(d.iterrows()): ax.plot([r[["Semgrep", "TextCNN", "VulFusionNet"]].min(), r[["Semgrep", "TextCNN", "VulFusionNet"]].max()], [i, i], color="#CCCCCC", lw=2, zorder=1)
    for m, mk in (("Semgrep", "*"), ("TextCNN", "s"), ("VulFusionNet", "o")):
        ax.scatter(d[m], y, marker=mk, s=70 if mk == "*" else 38, color=COL[m], label=NAME.get(m, m), zorder=3)
    ax.set_yticks(y, d.index); ax.set_xlabel("F1 trên nhóm lỗi không có trong tập huấn luyện"); ax.xaxis.set_major_formatter(vi(1)); ax.set_xlim(-.03, 1.03)
    ax.legend(loc="center left", bbox_to_anchor=(.12, .62)); ax.grid(axis="y", visible=False)
    save(fig, "hinh_4_5_loco.png")


def drop():
    f = {"OWASP": "results_owasp.csv", "OWASP-Masked": "results_owasp_masked.csv", "MegaVul-Java": "results_megavul.csv"}
    D = {k: pd.read_csv(RES / v).groupby("model").F1.mean() for k, v in f.items()}
    fig, ax = plt.subplots(figsize=(6.4, 3.0))
    for m in ["VulFusionNet_W2V", "TextCNN", "BGRU", "LogReg", "StaticMLP", "Semgrep"]:
        ys = [D[k][m] for k in f]; ax.plot(range(3), ys, marker="o", ms=4.5, color=COL[m], ls=STY.get(m, "-"), label=NAME.get(m, m), lw=2 if m == "VulFusionNet_W2V" else 1.2)
    ax.set_xticks(range(3), f.keys()); ax.set_xlim(-.15, 2.15); ax.set_ylim(0, 1.05); ax.set_ylabel("F1 trung bình 5 seed"); ax.yaxis.set_major_formatter(vi(1))
    ax.legend(loc="center left", bbox_to_anchor=(1.0, .5)); ax.grid(axis="x", visible=False)
    save(fig, "hinh_4_2_f1_ba_bo_du_lieu.png")


def xai():
    s = json.loads((RES / "stats_and_xai_summary.json").read_text(encoding="utf-8"))["megavul"]["xai"]["cases"]
    fig, ax = plt.subplots(1, 2, figsize=(7.6, 2.9))
    for a, k, t in ((ax[0], "TP", "a) MVJ_13548, đoán đúng có lỗi"), (ax[1], "FP", "b) MVJ_22382, cảnh báo giả")):
        r = s[k]["top_tokens"][:8][::-1]
        a.barh(range(8), [x[2] for x in r], color=["#B2182B" if x[2] > 0 else "#2166AC" for x in r])
        a.set_yticks(range(8), [f"{x[0]}  (vị trí {x[1]})" for x in r], fontsize=9); a.axvline(0, color="k", lw=.8)
        a.set_title(t, fontsize=11); a.set_xlabel("ΔP khi che cụm token"); a.xaxis.set_major_formatter(vi(3 if k == "TP" else 2)); a.grid(axis="y", visible=False); a.locator_params(axis="x", nbins=5)
    save(fig, "hinh_4_6_che_thu_token.png")


if __name__ == "__main__":
    owasp(); megavul()
    perf("owasp_masked", ["VulFusionNet_W2V", "VulFusionNet", "TextCNN", "BGRU", "StaticMLP", "LogReg", "Semgrep"], "hinh_4_1_roc_owasp_masked.png")
    perf("megavul", ["VulFusionNet_W2V", "VulFusionNet", "TextCNN", "BGRU", "BLSTM", "GRU", "LSTM", "StaticMLP", "LogReg", "Semgrep"], "hinh_4_3_roc_megavul.png")
    box(); loco(); drop(); xai()
