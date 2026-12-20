"""Quick 2-second live demo for DT065 defense!

Loads the trained CNN+SAST+W2V checkpoint (results/final/models/megavul_VulFusionNet_W2V_s0.pt),
evaluates 1 real vulnerable Java function (CWE-611 XXE) and 1 safe Java function from the
independent MegaVul-Java test split, prints predicted probability vs frozen tau*,
top-5 influential tokens via XAI Token Occlusion, and measures runtime + peak RAM.
"""
import sys
import time
import tracemalloc
from pathlib import Path

import numpy as np
import pandas as pd
import torch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
from run_fair_experiments import build_model, encode_seqs, extract_static_features


def explain_one(model, x_one, s_one, toks, base_p):
    n_tok = min(len(toks), x_one.shape[1])
    batch_x = x_one.repeat(n_tok, 1)
    for j in range(n_tok):
        batch_x[j, max(0, j - 1):min(n_tok, j + 2)] = 0
    with torch.no_grad():
        p_occ = torch.sigmoid(model(batch_x, s_one.repeat(n_tok, 1))).numpy()
    imp = base_p - p_occ
    order = np.argsort(np.abs(imp))[::-1]
    out = []
    for j in order:
        if toks[j] in ("{", "}", "(", ")", ";", ",", "."):
            continue
        out.append((toks[j], int(j), float(imp[j])))
        if len(out) >= 5:
            break
    return out


def main():
    tracemalloc.start()
    t0 = time.time()
    ck = torch.load(ROOT / "results/final/models/megavul_VulFusionNet_W2V_s0.pt",
                    map_location="cpu", weights_only=False)
    model = build_model(ck["model_name"], len(ck["vocab"]) + 2, ck["n_static"])
    model.load_state_dict(ck["state_dict"])
    model.eval()
    tau = float(ck["tau_star"])

    df = pd.read_parquet(ROOT / "data/processed/megavul_java_clean.parquet")
    te = df[df["split_s0"] == "test"].reset_index(drop=True)
    S_all = extract_static_features(te, masked_strings=False)
    S_norm = ((S_all - ck["scaler_mean"]) / ck["scaler_scale"]).astype(np.float32)

    demo_ids = ["MVJ_13548", "MVJ_04105"]
    print("=" * 72)
    print("DEMO TRUC TIEP DT065 — MO HINH KET HOP CNN+SAST+W2V (MEGAVUL-JAVA TEST)")
    print(f"Nguong khoa tau* (chon tren Validation, dong bang tren Test): {tau:.3f}")
    print("=" * 72)
    for sid in demo_ids:
        matches = te.index[te["sample_id"] == sid].tolist()
        if not matches:
            continue
        i = matches[0]
        row = te.loc[i]
        toks = row["std_tokens"].split()[:ck["max_len"]]
        x_one = encode_seqs([toks], ck["vocab"], ck["max_len"])
        s_one = torch.from_numpy(S_norm[i:i + 1])
        with torch.no_grad():
            p = float(torch.sigmoid(model(x_one, s_one)).item())
        pred = "CO LO HONG (1)" if p >= tau else "AN TOAN (0)"
        truth = "CO LO HONG (1)" if int(row["label"]) == 1 else "AN TOAN (0)"
        top_xai = explain_one(model, x_one, s_one, toks, p)
        print(f"\n[Mau {sid}] Repo: {row['repo_name']} | CWE: {row['cwe']} | Nhan that: {truth}")
        print(f"  -> Xac suat du doan: {p:.4f} vs tau*={tau:.3f} => Ket luan: {pred}")
        print("  -> Top 5 tu khoa anh huong manh nhat (XAI Occlusion):")
        for tok, pos, dp in top_xai:
            direction = "day ve CO LOI" if dp > 0 else "day ve AN TOAN"
            print(f"       {tok:25s} (vi tri @{pos:3d}): deltaP = {dp:+.4f} ({direction})")

    _, peak_bytes = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    print("\n" + "=" * 72)
    print(f"Thoi gian chay demo: {time.time() - t0:.2f}s | Peak Python RAM: {peak_bytes / (1024*1024):.1f} MB")
    print("=" * 72)


if __name__ == "__main__":
    main()
