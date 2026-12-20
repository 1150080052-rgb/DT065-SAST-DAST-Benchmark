"""Generate publication-quality EDA & Data-Cleaning figures (300 DPI) for DT065 final report.

Figures saved to results/final/figures/:
  - fig1_owasp_eda.png
  - fig2_megavul_cleaning_eda.png
  - fig3_juliet_eda.png
  - fig4_datasets_overview.png
"""
import json
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
PROC = ROOT / "data" / "processed"
FIG = ROOT / "results" / "final" / "figures"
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

C_VULN = "#D62728"
C_SAFE = "#1F77B4"
C_ACCENT = "#2CA02C"
C_WARN = "#FF7F0E"


def plot_owasp(audit):
    df = pd.read_parquet(PROC / "owasp_clean.parquet")
    fig, axes = plt.subplots(1, 3, figsize=(15, 4.6))

    # (a) 11 CWE categories stacked bar
    ct = df.groupby(["category", "label"]).size().unstack(fill_value=0)
    ct["total"] = ct[0] + ct[1]
    ct = ct.sort_values("total", ascending=True)
    y = np.arange(len(ct))
    axes[0].barh(y, ct[1], color=C_VULN, alpha=0.88, label="Có lỗ hổng (1)")
    axes[0].barh(y, ct[0], left=ct[1], color=C_SAFE, alpha=0.82, label="An toàn (0)")
    axes[0].set_yticks(y)
    axes[0].set_yticklabels(ct.index)
    axes[0].set_xlabel("Số mẫu testcase")
    axes[0].set_title("(a) Phân bố 11 nhóm CWE sau làm sạch")
    axes[0].legend(loc="lower right", fontsize=8.5)

    # (b) Token length distribution by class
    axes[1].hist(df[df.label == 0]["tok_len"], bins=30, alpha=0.6, color=C_SAFE, label="An toàn (0)")
    axes[1].hist(df[df.label == 1]["tok_len"], bins=30, alpha=0.6, color=C_VULN, label="Có lỗ hổng (1)")
    p95 = np.percentile(df["tok_len"], 95)
    med = np.median(df["tok_len"])
    axes[1].axvline(med, color="black", linestyle="--", lw=1.3, label=f"Trung vị = {int(med)}")
    axes[1].axvline(p95, color=C_WARN, linestyle="-.", lw=1.5, label=f"P95 = {int(p95)}")
    axes[1].set_xlabel("Độ dài chuỗi token (chuẩn hóa)")
    axes[1].set_ylabel("Số lượng mẫu")
    axes[1].set_title("(b) Phân bố độ dài chuỗi token")
    axes[1].legend(fontsize=8.5)

    # (c) Train / Val / Test split balance (seed 0)
    sp_order = ["train", "val", "test"]
    sp_labels = ["Huấn luyện\n(Train 70%)", "Thẩm định\n(Val 15%)", "Kiểm thử\n(Test 15%)"]
    sp_v = [int(((df.split_s0 == s) & (df.label == 1)).sum()) for s in sp_order]
    sp_s = [int(((df.split_s0 == s) & (df.label == 0)).sum()) for s in sp_order]
    x = np.arange(3)
    w = 0.36
    b1 = axes[2].bar(x - w / 2, sp_v, w, color=C_VULN, label="Có lỗ hổng")
    b2 = axes[2].bar(x + w / 2, sp_s, w, color=C_SAFE, label="An toàn")
    for bars in (b1, b2):
        for bar in bars:
            h = bar.get_height()
            axes[2].text(bar.get_x() + bar.get_width() / 2, h + 15, f"{h}", ha="center", va="bottom", fontsize=8.5)
    axes[2].set_xticks(x)
    axes[2].set_xticklabels(sp_labels)
    axes[2].set_ylabel("Số mẫu")
    axes[2].set_title(f"(c) Chia tập phân tầng (n={len(df)}, 0 trùng lặp)")
    axes[2].legend(fontsize=8.5)

    fig.suptitle("OWASP Benchmark Java 1.2 — Khám phá dữ liệu sau khi khử trùng lặp", fontsize=13, fontweight="bold", y=1.02)
    plt.tight_layout()
    fig.savefig(FIG / "fig1_owasp_eda.png", bbox_inches="tight")
    plt.close(fig)


def plot_megavul(audit):
    df = pd.read_parquet(PROC / "megavul_java_clean.parquet")
    orig = audit["megavul_java"]["original_split_audit"]
    dedup = audit["megavul_java"]["dedup"]
    sp0 = audit["megavul_java"]["splits"]["split_s0"]

    fig, axes = plt.subplots(2, 2, figsize=(13.5, 9.2))

    # (a) Cleaning & Leakage Audit (Before vs After)
    cats = ["Tổng mẫu", "Trùng lặp\nchính xác", "Xung đột\nnhãn", "Rò rỉ mã\nTrain∩Test", "Trùng Repo\nTrain∩Test"]
    before = [orig["n_raw"], orig["exact_dups_raw"], orig["exact_label_conflicts_raw"],
              orig["orig_leak_tr_te"], orig["orig_repo_overlap_tr_te"]]
    after = [dedup["n_clean"], 0, 0, 0, 0]
    # Plot log-friendly or two-panel? Better: highlight leakage issues cleanly in subplot (a)
    issues = ["Trùng mã\n(exact/std)", "Xung đột\nnhãn", "Rò rỉ\nTrain∩Val", "Rò rỉ\nTrain∩Test", "Rò rỉ\nVal∩Test", "Trùng Repo\nTrain∩Test"]
    v_before = [orig["exact_dups_raw"], orig["exact_label_conflicts_raw"], orig["orig_leak_tr_va"],
                orig["orig_leak_tr_te"], orig["orig_leak_va_te"], orig["orig_repo_overlap_tr_te"]]
    v_after = [0, 0, 0, 0, 0, 0]
    x = np.arange(len(issues))
    w = 0.38
    b1 = axes[0, 0].bar(x - w / 2, v_before, w, color=C_VULN, alpha=0.88, label="Bản công bố gốc (chưa lọc)")
    b2 = axes[0, 0].bar(x + w / 2, v_after, w, color=C_ACCENT, alpha=0.9, label="Sau làm sạch & chia tách Repo")
    for bar in b1:
        h = bar.get_height()
        axes[0, 0].text(bar.get_x() + bar.get_width() / 2, h + 18, f"{h:,}", ha="center", va="bottom", fontsize=8.5, fontweight="bold", color=C_VULN)
    for bar in b2:
        axes[0, 0].text(bar.get_x() + bar.get_width() / 2, 18, "0", ha="center", va="bottom", fontsize=8.5, fontweight="bold", color=C_ACCENT)
    axes[0, 0].set_xticks(x)
    axes[0, 0].set_xticklabels(issues, fontsize=8.5)
    axes[0, 0].set_ylabel("Số lượng vi phạm / trùng lặp")
    axes[0, 0].set_ylim(0, max(v_before) * 1.18)
    axes[0, 0].set_title("(a) Kiểm tra nhiễu & rò rỉ dữ liệu: Trước vs Sau xử lý")
    axes[0, 0].legend(fontsize=8.5)

    # (b) Repo-disjoint Train / Val / Test split
    sp_labels = [
        f"Train\n({sp0['groups_train']} repo)",
        f"Val\n({sp0['groups_val']} repo)",
        f"Test\n({sp0['groups_test']} repo)",
    ]
    sp_neg = [sp0["n_train"] - sp0["pos_train"], sp0["n_val"] - sp0["pos_val"], sp0["n_test"] - sp0["pos_test"]]
    sp_pos = [sp0["pos_train"], sp0["pos_val"], sp0["pos_test"]]
    x2 = np.arange(3)
    axes[0, 1].bar(x2, sp_neg, 0.5, color=C_SAFE, alpha=0.82, label="Hàm an toàn (0)")
    axes[0, 1].bar(x2, sp_pos, 0.5, bottom=sp_neg, color=C_VULN, alpha=0.9, label="Hàm có lỗ hổng CVE (1)")
    for i, (n_, p_) in enumerate(zip(sp_neg, sp_pos)):
        tot = n_ + p_
        pct = 100.0 * p_ / tot
        axes[0, 1].text(i, tot + 400, f"Tổng: {tot:,}\n(Lỗi: {p_:,} | {pct:.1f}%)", ha="center", va="bottom", fontsize=8.5)
    axes[0, 1].set_xticks(x2)
    axes[0, 1].set_xticklabels(sp_labels)
    axes[0, 1].set_ylabel("Số hàm Java")
    axes[0, 1].set_ylim(0, max(n_ + p_ for n_, p_ in zip(sp_neg, sp_pos)) * 1.22)
    axes[0, 1].set_title(f"(b) Phân chia tách biệt hoàn toàn theo Repo (n={len(df):,})")
    axes[0, 1].legend(fontsize=8.5)

    # (c) Top 10 CWE in vulnerable real-world Java functions
    top_cwes = pd.Series(audit["megavul_java"]["top_cwes_vuln"]).head(10).sort_values()
    axes[1, 0].barh(top_cwes.index, top_cwes.values, color=C_VULN, alpha=0.85)
    for idx, val in enumerate(top_cwes.values):
        axes[1, 0].text(val + 4, idx, f"{val}", va="center", fontsize=8.5)
    axes[1, 0].set_xlim(0, top_cwes.max() * 1.15)
    axes[1, 0].set_xlabel("Số hàm có lỗ hổng")
    axes[1, 0].set_title("(c) Top 10 nhóm CWE phổ biến trong MegaVul-Java")

    # (d) Token length distribution (clipped at 600 for readability)
    clip = 600
    l0 = df[df.label == 0]["tok_len"].clip(upper=clip)
    l1 = df[df.label == 1]["tok_len"].clip(upper=clip)
    axes[1, 1].hist(l0, bins=35, density=True, alpha=0.55, color=C_SAFE, label="An toàn (0)")
    axes[1, 1].hist(l1, bins=35, density=True, alpha=0.55, color=C_VULN, label="Có lỗ hổng (1)")
    p95 = np.percentile(df["tok_len"], 95)
    med = np.median(df["tok_len"])
    axes[1, 1].axvline(med, color="black", linestyle="--", lw=1.3, label=f"Trung vị = {int(med)}")
    axes[1, 1].axvline(min(p95, clip), color=C_WARN, linestyle="-.", lw=1.5, label=f"P95 = {int(p95)}")
    axes[1, 1].set_xlabel("Độ dài chuỗi token (cắt hiển thị ở 600)")
    axes[1, 1].set_ylabel("Mật độ phân bố")
    axes[1, 1].set_title("(d) Mật độ độ dài hàm giữa lớp Lỗi và An toàn")
    axes[1, 1].legend(fontsize=8.5)

    fig.suptitle("MegaVul-Java (bản Java của MegaVul) — Làm sạch, chống rò rỉ dữ liệu & Khám phá phân bố", fontsize=13.5, fontweight="bold", y=1.01)
    plt.tight_layout()
    fig.savefig(FIG / "fig2_megavul_cleaning_eda.png", bbox_inches="tight")
    plt.close(fig)


def plot_juliet(audit):
    df = pd.read_parquet(PROC / "juliet_java_clean.parquet")
    dedup = audit["juliet_java"]["dedup"]
    fig, axes = plt.subplots(1, 3, figsize=(15, 4.6))

    # (a) CWE breakdown
    ct = df.groupby(["category", "label"]).size().unstack(fill_value=0)
    ct["total"] = ct[0] + ct[1]
    ct = ct.sort_values("total", ascending=True)
    y = np.arange(len(ct))
    axes[0].barh(y, ct[1], color=C_VULN, alpha=0.88, label="Hàm lỗi (bad)")
    axes[0].barh(y, ct[0], left=ct[1], color=C_SAFE, alpha=0.82, label="Hàm an toàn (good)")
    axes[0].set_yticks(y)
    axes[0].set_yticklabels(ct.index)
    axes[0].set_xlabel("Số hàm sau khử trùng lặp")
    axes[0].set_title("(a) 10 nhóm CWE khớp với OWASP Benchmark")
    axes[0].legend(loc="lower right", fontsize=8.5)

    # (b) Before vs After deduplication
    bars = axes[1].bar(["Trước lọc\n(hàm trích xuất)", "Sau lọc\n(khử trùng & ẩn tên)"],
                       [dedup["n_raw"], dedup["n_clean"]],
                       color=[C_WARN, C_ACCENT], width=0.5)
    for b in bars:
        h = b.get_height()
        axes[1].text(b.get_x() + b.get_width() / 2, h + max(dedup["n_raw"], 100) * 0.02,
                     f"{h:,}", ha="center", va="bottom", fontweight="bold")
    axes[1].set_ylabel("Số lượng hàm")
    axes[1].set_ylim(0, dedup["n_raw"] * 1.18)
    axes[1].set_title(f"(b) Khử {dedup['n_dup_rows_removed']:,} mẫu trùng lặp")

    # (c) Token length distribution
    axes[2].hist(df[df.label == 0]["tok_len"], bins=30, alpha=0.6, color=C_SAFE, label="An toàn (0)")
    axes[2].hist(df[df.label == 1]["tok_len"], bins=30, alpha=0.6, color=C_VULN, label="Có lỗ hổng (1)")
    med = np.median(df["tok_len"])
    p95 = np.percentile(df["tok_len"], 95)
    axes[2].axvline(med, color="black", linestyle="--", lw=1.3, label=f"Trung vị = {int(med)}")
    axes[2].axvline(p95, color=C_WARN, linestyle="-.", lw=1.5, label=f"P95 = {int(p95)}")
    axes[2].set_xlabel("Độ dài chuỗi token (chuẩn hóa)")
    axes[2].set_ylabel("Số lượng hàm")
    axes[2].set_title("(c) Phân bố độ dài token Juliet Java")
    axes[2].legend(fontsize=8.5)

    fig.suptitle("NIST SARD Juliet Java v1.3 — Làm sạch, ẩn nhãn & Phân bố dữ liệu", fontsize=13, fontweight="bold", y=1.02)
    plt.tight_layout()
    fig.savefig(FIG / "fig3_juliet_eda.png", bbox_inches="tight")
    plt.close(fig)


def main():
    audit = json.loads((ROOT / "results/final/data_audit_report.json").read_text(encoding="utf-8"))
    plot_owasp(audit)
    plot_megavul(audit)
    plot_juliet(audit)
    print("Saved EDA figures to", FIG)


if __name__ == "__main__":
    main()
