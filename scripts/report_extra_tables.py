# -*- coding: utf-8 -*-
"""Sinh các bảng 4.16-4.21 và hình 4.7 của báo cáo từ kết quả đã lưu, không huấn luyện lại.

Bảng 4.16, 4.17: đọc cảnh báo thô của OWASP ZAP trong results/zap_active_scan_alerts.zip.
Bảng 4.18: Recall theo nhóm CWE trên MegaVul-Java, gộp 5 tập Test, ngưỡng tau* đã khóa.
Bảng 4.19, hình 4.7: hiệu chuẩn Platt khớp trên Validation, đo ECE và Brier trên Test.
Bảng 4.20, 4.21: F1 và AUROC của từng seed trên MegaVul-Java.
"""
import csv
import json
import re
import sys
import zipfile
from collections import Counter, defaultdict
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
from matplotlib.ticker import FuncFormatter
from sklearn.linear_model import LogisticRegression

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
from run_fair_experiments import compute_ece

RES, TAB, FIG = ROOT / "results", ROOT / "tables", ROOT / "figures"
PREDS = RES / "final" / "preds"
NAME = {"VulFusionNet_W2V": "CNN+SAST+W2V", "VulFusionNet": "CNN+SAST", "TextCNN": "CNN", "StaticMLP": "MLP tĩnh"}
CWE = {"CWE-611": "Thực thể XML ngoài (XXE)", "CWE-79": "Cross-site scripting", "CWE-22": "Duyệt đường dẫn",
       "CWE-89": "SQL injection", "CWE-502": "Giải tuần tự hóa không an toàn", "CWE-74": "Injection nói chung",
       "CWE-20": "Kiểm tra đầu vào sai", "CWE-200": "Lộ thông tin", "CWE-668": "Lộ tài nguyên sai phạm vi",
       "CWE-400": "Cạn kiệt tài nguyên", "CWE-863": "Phân quyền sai"}


def vi(x, d):
    return f"{x:.{d}f}".replace(".", ",")


def ng(x):
    return f"{int(x):,}".replace(",", ".")


def save(name, head, rows):
    with open(TAB / name, "w", encoding="utf-8-sig", newline="") as f:
        csv.writer(f).writerows([head] + rows)
    print(f"\n{name}\n" + " | ".join(head))
    for r in rows:
        print(" | ".join(map(str, r)))


def zap():
    raw = zipfile.ZipFile(RES / "zap_active_scan_alerts.zip").read("zap_active_scan_alerts.json")
    alerts = json.loads(raw.decode("utf-8-sig"))
    with open(ROOT / "data" / "expectedresults-1.2.csv") as f:
        lab = {r[0]: (r[1], r[2] == "true") for r in csv.reader(f) if r[0].startswith("BenchmarkTest")}
    by = defaultdict(set)
    n, vul, safe = Counter(), defaultdict(set), defaultdict(set)
    for a in alerts:
        m = re.search(r"BenchmarkTest\d{5}", a["url"])
        n[a["alert"]] += 1
        if m and m.group() in lab:
            by[m.group()].add(a["alert"])
            (vul if lab[m.group()][1] else safe)[a["alert"]].add(m.group())
    print("tong", len(alerts), "| sourceid", Counter(a["sourceid"] for a in alerts), "| co attack", sum(bool(a["attack"]) for a in alerts),
          "| ca co mat", len(by))
    save("bang_4_16_canh_bao_cua_owasp_zap_theo_loai.csv", ["Loại cảnh báo", "Số cảnh báo", "Số ca có lỗi", "Số ca an toàn"],
         [[k, ng(v), ng(len(vul[k])), ng(len(safe[k]))] for k, v in n.most_common(14)
          if k not in ("In Page Banner Information Leak", "Information Disclosure - Debug Error Messages")])  # trùng số với Application Error Disclosure
    rows, sc = [], [t for t in lab if lab[t][0] == "securecookie"]
    for label, v in (("Có lỗi", True), ("An toàn", False)):
        for state, err in (("Chạy bình thường", False), ("Có trang lỗi", True)):
            g = [t for t in sc if lab[t][1] == v and ("Application Error Disclosure" in by[t]) == err]
            hit = sum("Cookie Without Secure Flag" in by[t] for t in g)
            rows.append([label, state, len(g), hit, len(g) - hit])
    rows.append(["Tổng", ""] + [sum(r[i] for r in rows) for i in (2, 3, 4)])
    save("bang_4_17_owasp_zap_tren_67_ca_securecookie.csv", ["Nhãn của ca", "Phản hồi của ứng dụng", "Số ca", "ZAP báo CWE-614", "ZAP không báo"], rows)


def per_cwe():
    df = pd.read_parquet(ROOT / "data/processed/megavul_java_clean.parquet").set_index("sample_id")
    parts = []
    for s in range(5):
        for m in ("Semgrep", "StaticMLP", "TextCNN", "VulFusionNet_W2V"):
            z = np.load(PREDS / f"megavul_{m}_s{s}.npz", allow_pickle=True)
            d = df.loc[z["sample_ids_test"]]
            assert (d.label.values == z["y_test"]).all() and (d[f"split_s{s}"] == "test").all()
            parts.append(pd.DataFrame({"id": d.index, "m": m, "y": z["y_test"], "hit": z["p_test"] >= float(z["tau_star"]),
                                       "cwe": d.cwe.values, "repo": d.repo_name.values}))
    a = pd.concat(parts)
    v = a[a.y == 1]
    one = v[v.m == "Semgrep"].groupby("cwe").agg(luot=("id", "size"), ham=("id", "nunique"), kho=("repo", "nunique"))
    rec = v.groupby(["cwe", "m"]).hit.mean().unstack()
    fpr = a[(a.y == 0) & (a.m == "VulFusionNet_W2V")].groupby("cwe").hit.mean()
    rows = []
    for c in one.sort_values("luot", ascending=False).index:
        if c in CWE:
            o, r = one.loc[c], rec.loc[c]
            rows.append([f"{CWE[c]} ({c})", o.luot, o.ham, o.kho] + [vi(r[m], 3) for m in ("Semgrep", "StaticMLP", "TextCNN", "VulFusionNet_W2V")] + [vi(fpr[c], 3)])
    save("bang_4_18_recall_theo_nhom_loi_tren_megavul_java.csv",
         ["Nhóm lỗi", "Lượt có lỗi", "Hàm khác nhau", "Số kho", "Semgrep", "MLP tĩnh", "CNN", "CNN+SAST+W2V", "FPR, mô hình ghép"], rows)
    for m in ("Semgrep", "VulFusionNet_W2V"):
        t = v[(v.m == m) & v.hit]
        print(m, "tong TP", len(t), "| XXE", (t.cwe == "CWE-611").sum(), "| Recall ngoai XXE", round(v[(v.m == m) & (v.cwe != "CWE-611")].hit.mean(), 4))
    print("luot co loi", int(one.luot.sum()), "| so nhom", len(one), "| luot trong bang", sum(r[1] for r in rows))


def calibrate():
    logit = lambda p: np.log(np.clip(p, 1e-6, 1 - 1e-6) / (1 - np.clip(p, 1e-6, 1 - 1e-6))).reshape(-1, 1)
    rows, keep = [], {}
    for m in ("VulFusionNet_W2V", "VulFusionNet", "TextCNN", "BGRU", "StaticMLP", "LogReg"):
        out = []
        for s in range(5):
            z = np.load(PREDS / f"megavul_{m}_s{s}.npz", allow_pickle=True)
            y, p = z["y_test"], z["p_test"].astype(float)
            cal = LogisticRegression(C=1e6, max_iter=1000).fit(logit(z["p_val"].astype(float)), z["y_val"])
            q = cal.predict_proba(logit(p))[:, 1]
            assert cal.coef_[0, 0] > 0
            out.append([compute_ece(y, p), compute_ece(y, q), np.mean((p - y) ** 2), np.mean((q - y) ** 2), p.mean(), q.mean(), y.mean()])
            keep.setdefault(m, []).append((y, p, q))
        a, sd = np.mean(out, 0), np.std(out, 0, ddof=1)
        rows.append([NAME.get(m, m)] + [f"{vi(a[i], 3)} ± {vi(sd[i], 3)}" for i in range(4)] + [vi(a[4] * 100, 1) + "%", vi(a[5] * 100, 1) + "%"])
        print(m, "ty le loi that", round(a[6], 4), "| ECE giam o", sum(o[1] < o[0] for o in out), "/5 seed")
    save("bang_4_19_hieu_chuan_platt_tren_megavul_java.csv",
         ["Mô hình", "ECE trước", "ECE sau", "Brier trước", "Brier sau", "Xác suất TB trước", "Xác suất TB sau"], rows)

    plt.rcParams.update({"font.family": "Times New Roman", "font.size": 11, "axes.spines.top": False, "axes.spines.right": False,
                         "axes.grid": True, "grid.color": "#E3E3E3", "grid.linewidth": 0.6, "axes.axisbelow": True, "legend.frameon": False})
    fig, ax = plt.subplots(1, 2, figsize=(7.4, 3.1), sharey=True)
    for k, (title, i) in enumerate((("a) Xác suất gốc", 1), ("b) Sau hiệu chuẩn Platt", 2))):
        ax[k].plot([0, 1], [0, 1], color="k", ls="--", lw=0.8, label="Hiệu chuẩn hoàn hảo")
        for m, c, mk in (("VulFusionNet_W2V", "#B2182B", "o"), ("BGRU", "#1B7837", "s"), ("StaticMLP", "#555555", "^")):
            y = np.concatenate([t[0] for t in keep[m]]); p = np.concatenate([t[i] for t in keep[m]])
            b = np.minimum((p * 10).astype(int), 9)
            xy = [(p[b == j].mean(), y[b == j].mean()) for j in range(10) if (b == j).sum() >= 20]
            ax[k].plot(*zip(*xy), color=c, marker=mk, ms=4, lw=1.3, label=NAME.get(m, m))
        ax[k].set(xlim=(0, 1), ylim=(0, 1), xlabel="Xác suất dự đoán trung bình của nhóm")
        ax[k].set_title(title, fontsize=11)
        for axis in (ax[k].xaxis, ax[k].yaxis):
            axis.set_major_formatter(FuncFormatter(lambda v, _: vi(v, 1)))
    ax[0].set_ylabel("Tỷ lệ hàm có lỗi thật")
    ax[0].legend(loc="upper left", fontsize=9.5)
    fig.tight_layout()
    fig.savefig(FIG / "hinh_4_7_hieu_chuan.png", dpi=220)


def per_seed():
    d = pd.read_csv(RES / "final" / "results_megavul.csv")
    order = d.groupby("model").AUROC.mean().sort_values(ascending=False).index
    for no, col, slug in ((20, "F1", "f1"), (21, "AUROC", "auroc")):
        p = d.pivot(index="model", columns="seed_idx", values=col)
        save(f"bang_4_{no}_{slug}_tung_seed_tren_megavul_java.csv", ["Mô hình"] + [f"Seed {i}" for i in range(5)] + ["Trung bình", "Độ lệch chuẩn"],
             [[NAME.get(m, m)] + [vi(x, 4) for x in p.loc[m]] + [vi(p.loc[m].mean(), 4), vi(p.loc[m].std(ddof=1), 4)] for m in order])


if __name__ == "__main__":
    zap()
    per_cwe()
    calibrate()
    per_seed()
