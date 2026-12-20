"""Generate clean Architecture Diagram (VulFusionNet + XAI + Locked tau*) and
2020-2025 Literature Survey Performance Trend Chart (300 DPI).
"""
import json
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import FancyBboxPatch
import numpy as np

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "results" / "final"
FIG = OUT / "figures"
FIG.mkdir(parents=True, exist_ok=True)

plt.rcParams.update({
    "font.family": "DejaVu Sans",
    "font.size": 9.5,
    "figure.dpi": 300,
})


def draw_box(ax, x, y, w, h, text, fc="#EBF5FB", ec="#1F618D", tc="#17202A", lw=1.6, fs=9, bold=False):
    box = FancyBboxPatch((x, y), w, h, boxstyle="round,pad=0.02,rounding_size=0.04",
                         facecolor=fc, edgecolor=ec, linewidth=lw)
    ax.add_patch(box)
    ax.text(x + w / 2, y + h / 2, text, ha="center", va="center",
            fontsize=fs, color=tc, fontweight="bold" if bold else "normal")


def arrow(ax, x1, y1, x2, y2, color="#2C3E50"):
    ax.annotate("", xy=(x2, y2), xytext=(x1, y1),
                arrowprops=dict(arrowstyle="-|>,head_width=0.28,head_length=0.45",
                                color=color, lw=1.6))


def plot_architecture():
    fig, ax = plt.subplots(figsize=(14.2, 6.8))
    ax.set_xlim(0, 14.2)
    ax.set_ylim(0, 6.8)
    ax.axis("off")

    ax.text(7.1, 6.52, "Kiến trúc tổng thể VulFusionNet — Kết hợp đa đầu vào (Token + Static/SAST), Khóa ngưỡng τ* & XAI",
            ha="center", va="center", fontsize=12.5, fontweight="bold", color="#1B2631")

    # Input
    draw_box(ax, 0.25, 2.7, 2.0, 1.35,
             "Hàm mã nguồn Java\n(OWASP / MegaVul\n/ Juliet — đã khử trùng)",
             fc="#FEF9E7", ec="#B7950B", fs=8.8, bold=True)

    # Branch 1 (Top)
    draw_box(ax, 2.75, 4.55, 2.35, 1.35,
             "Nhánh 1: Tiền xử lý chuỗi\n• Bỏ chú thích\n• Chuẩn hóa VARn / FUNn\n• Cắt/đệm độ dài L",
             fc="#EBF5FB", ec="#1F618D", fs=8.3)
    draw_box(ax, 5.5, 4.55, 2.25, 1.35,
             "Embedding (64 chiều)\n(Học trực tiếp hoặc\nWord2Vec trên Train)\n+ Multi-Scale 1D-CNN\n(k = 3, 5, 7 × 64 lọc)",
             fc="#D6EAF8", ec="#1A5276", fs=8.1)
    draw_box(ax, 8.15, 4.75, 1.45, 0.95,
             "Global\nMax-Pool\n(192 chiều)",
             fc="#AED6F1", ec="#154360", fs=8.5, bold=True)

    # Branch 2 (Bottom)
    draw_box(ax, 2.75, 1.15, 2.35, 1.45,
             "Nhánh 2: Đặc trưng tĩnh\n• Cảnh báo Semgrep\n• Sink/Sanitizer bảo mật\n• Độ phức tạp cấu trúc\n(18 đặc trưng chuẩn hóa)",
             fc="#E8F8F5", ec="#117864", fs=8.2)
    draw_box(ax, 5.5, 1.25, 2.25, 1.25,
             "Mạng MLP nhánh tĩnh\nLinear(18 → 32)\nLayerNorm + ReLU\nDropout(0.2)",
             fc="#D1F2EB", ec="#0E6251", fs=8.3)
    draw_box(ax, 8.15, 1.4, 1.45, 0.95,
             "Vector tĩnh\n& SAST\n(32 chiều)",
             fc="#A3E4D7", ec="#0B5345", fs=8.5, bold=True)

    # Fusion & Head
    draw_box(ax, 10.0, 2.55, 1.75, 1.7,
             "Kết hợp (Fusion)\nConcat [192 + 32]\nLinear(224 → 64)\nLayerNorm + ReLU\nDropout(0.3)\nLinear(64 → 1)",
             fc="#FDEDEC", ec="#922B21", fs=8.2, bold=True)

    # Output & Locked tau*
    draw_box(ax, 12.15, 3.65, 1.85, 1.3,
             "Đầu ra Sigmoid\np̂ = σ(z) ∈ [0, 1]\nHàm mất mát:\nBinary Cross-Entropy",
             fc="#FDEBD0", ec="#AF601A", fs=8.1, bold=True)
    draw_box(ax, 12.15, 1.9, 1.85, 1.35,
             "Khóa ngưỡng τ*\n• Chọn τ* trên Val\n• Đóng băng trên Test\n• Dự đoán: p̂ ≥ τ*",
             fc="#FADBD8", ec="#C0392B", fs=8.2, bold=True)

    # Post-hoc XAI box at bottom
    draw_box(ax, 2.75, 0.12, 11.25, 0.78,
             "Giải thích hậu kiểm (Post-Hoc XAI — Token Occlusion)\nChe trượt cửa sổ 3 token → đo ΔP = P(gốc) − P(che) để định vị chính xác đoạn mã quyết định dự đoán",
             fc="#F4ECF7", ec="#6C3483", fs=8.5, bold=True)

    # Arrows
    arrow(ax, 2.25, 3.65, 2.75, 5.15)
    arrow(ax, 2.25, 3.10, 2.75, 1.90)
    arrow(ax, 5.10, 5.22, 5.50, 5.22)
    arrow(ax, 7.75, 5.22, 8.15, 5.22)
    arrow(ax, 5.10, 1.88, 5.50, 1.88)
    arrow(ax, 7.75, 1.88, 8.15, 1.88)
    arrow(ax, 9.60, 5.22, 10.0, 3.85)
    arrow(ax, 9.60, 1.88, 10.0, 2.95)
    arrow(ax, 11.75, 3.70, 12.15, 4.20)
    arrow(ax, 13.07, 3.65, 13.07, 3.25)
    arrow(ax, 13.07, 1.90, 13.07, 0.87, color="#6C3483")

    plt.tight_layout()
    fig.savefig(FIG / "fig_arch_vulfusionnet.png", bbox_inches="tight")
    plt.close(fig)
    print("Saved architecture diagram ->", FIG / "fig_arch_vulfusionnet.png")


def plot_survey_trend():
    # Verified published papers (2020-2025) — exact numbers from published venues (NO arXiv!)
    records = [
        ("Mateo Tudela\nFSB (AppSci)", 2020, 0.740, "SAST/DAST Java (OWASP)"),
        ("Mateo Tudela\nZAP (AppSci)", 2020, 0.450, "SAST/DAST Java (OWASP)"),
        ("μVulDeePecker\n(TDSC)", 2021, 0.947, "Tổng hợp (SARD+NVD)"),
        ("IVDetect\n(FSE)", 2021, 0.350, "Thực tế (CVE/Real)"),
        ("VulDeeLocator\n(TDSC)", 2022, 0.972, "Tổng hợp (SARD+NVD)"),
        ("SEVulDet\n(DSN)", 2022, 0.945, "Tổng hợp (SARD+NVD)"),
        ("SySeVR\n(TDSC)", 2022, 0.926, "Tổng hợp (SARD+NVD)"),
        ("LineVul\n(MSR)", 2022, 0.910, "Thực tế (Big-Vul gốc*)"),
        ("VulCNN\n(ICSE)", 2022, 0.824, "Tổng hợp (SARD+NVD)"),
        ("ReVeal\n(TSE)", 2022, 0.413, "Thực tế (CVE/Real)"),
        ("LineVD\n(MSR)", 2022, 0.360, "Thực tế (CVE/Real)"),
        ("Li et al. SAST\n(FSE)", 2023, 0.780, "SAST/DAST Java (OWASP)"),
        ("DiverseVul\n(RAID)", 2023, 0.470, "Thực tế (CVE/Real)"),
        ("Qin DeepSeek-R1\n(AppSci)", 2025, 0.966, "Tổng hợp (SARD+NVD)"),
        ("Chang et al.\nReVeal (AppSci)", 2025, 0.561, "Thực tế (CVE/Real)"),
        ("PrimeVul\n(ICSE)", 2025, 0.210, "Thực tế (khử trùng lặp)"),
    ]

    fig, axes = plt.subplots(1, 2, figsize=(15.0, 5.1))

    palette = {
        "Tổng hợp (SARD+NVD)": ("#1F77B4", "o"),
        "SAST/DAST Java (OWASP)": ("#2CA02C", "*"),
        "Thực tế (Big-Vul gốc*)": ("#FF7F0E", "^"),
        "Thực tế (CVE/Real)": ("#D62728", "s"),
        "Thực tế (khử trùng lặp)": ("#8B0000", "D"),
    }
    used = set()
    offsets = {
        "Mateo Tudela\nFSB (AppSci)": (2020.18, 0.740, "left"),
        "Mateo Tudela\nZAP (AppSci)": (2020.18, 0.460, "left"),
        "μVulDeePecker\n(TDSC)": (2020.85, 0.995, "left"),
        "IVDetect\n(FSE)": (2021.15, 0.305, "left"),
        "VulDeeLocator\n(TDSC)": (2022.22, 0.990, "left"),
        "SEVulDet\n(DSN)": (2022.22, 0.945, "left"),
        "SySeVR\n(TDSC)": (2022.22, 0.898, "left"),
        "LineVul\n(MSR)": (2021.75, 0.878, "right"),
        "VulCNN\n(ICSE)": (2022.22, 0.835, "left"),
        "ReVeal\n(TSE)": (2022.20, 0.425, "left"),
        "LineVD\n(MSR)": (2022.20, 0.345, "left"),
        "Li et al. SAST\n(FSE)": (2023.18, 0.780, "left"),
        "DiverseVul\n(RAID)": (2023.18, 0.470, "left"),
        "Qin DeepSeek-R1\n(AppSci)": (2024.78, 0.935, "right"),
        "Chang et al.\nReVeal (AppSci)": (2024.78, 0.561, "right"),
        "PrimeVul\n(ICSE)": (2024.80, 0.255, "right"),
    }
    for lbl, yr, f1, grp in records:
        col, mk = palette[grp]
        axes[0].scatter(yr, f1, c=col, marker=mk, s=90 if mk != "*" else 165,
                        label=grp if grp not in used else None, zorder=4, edgecolors="white", linewidths=0.7)
        used.add(grp)
        tx, ty, ha = offsets[lbl]
        axes[0].annotate(
            f"{lbl.replace(chr(10), ' ')} ({f1:.2f})",
            xy=(yr, f1), xytext=(tx, ty), ha=ha, va="center",
            fontsize=7.4, color="#1C2833",
            arrowprops=dict(arrowstyle="-", color="#7F8C8D", lw=0.7, shrinkA=0, shrinkB=4),
        )

    axes[0].axhspan(0.82, 1.02, color="#1F77B4", alpha=0.06)
    axes[0].axhspan(0.14, 0.59, color="#D62728", alpha=0.06)
    axes[0].text(2025.35, 1.00, "Dữ liệu tổng hợp (SARD)", fontsize=7.8, color="#1F618D", fontweight="bold", ha="right")
    axes[0].text(2025.35, 0.155, "Dữ liệu dự án thật (mất cân bằng)", fontsize=7.8, color="#922B21", fontweight="bold", ha="right")
    axes[0].set_xlim(2019.65, 2025.45)
    axes[0].set_ylim(0.12, 1.04)
    axes[0].set_xticks([2020, 2021, 2022, 2023, 2024, 2025])
    axes[0].set_xlabel("Năm xuất bản")
    axes[0].set_ylabel("F1-score báo cáo trong công trình gốc")
    axes[0].set_title("(a) Xu hướng F1 giai đoạn 2020–2025 (Tổng hợp vs Thực tế vs SAST/DAST)")
    axes[0].legend(loc="lower left", bbox_to_anchor=(0.01, 0.02), fontsize=7.2, framealpha=0.93)
    axes[0].grid(True, alpha=0.25)

    # (b) Bar comparison by benchmark regime (Mean F1)
    regimes = [
        "DL/LLM trên SARD\n(tổng hợp, 6 bài)",
        "SAST Java trên\nOWASP (2 bài)",
        "DL trên CVE thực tế\n(5 bài 2021–2025)",
        "Code LLM khử trùng\n(PrimeVul ICSE'25)",
    ]
    vals = [
        np.mean([0.947, 0.926, 0.972, 0.945, 0.824, 0.966]),
        np.mean([0.740, 0.780]),
        np.mean([0.350, 0.413, 0.360, 0.470, 0.561]),
        0.210,
    ]
    cols = ["#1F77B4", "#2CA02C", "#D62728", "#8B0000"]
    bars = axes[1].bar(regimes, vals, color=cols, alpha=0.88, width=0.55)
    for b, v in zip(bars, vals):
        axes[1].text(b.get_x() + b.get_width() / 2, v + 0.02, f"{v:.3f}", ha="center", va="bottom", fontweight="bold", fontsize=9.5)
    axes[1].set_ylim(0, 1.08)
    axes[1].set_ylabel("F1-score trung bình")
    axes[1].tick_params(axis="x", labelsize=8.3)
    axes[1].set_title("(b) Khoảng cách hiệu năng Tổng hợp vs Thực tế")
    axes[1].grid(True, axis="y", alpha=0.25)

    fig.suptitle("Khảo sát công trình đã xuất bản (2020–2025, 30/30 DOI xác minh Crossref, 0 arXiv)", fontsize=12.5, fontweight="bold", y=1.02)
    plt.tight_layout()
    fig.savefig(FIG / "fig_survey_trend_2020_2025.png", bbox_inches="tight")
    plt.close(fig)
    print("Saved survey trend chart ->", FIG / "fig_survey_trend_2020_2025.png")


if __name__ == "__main__":
    plot_architecture()
    plot_survey_trend()
