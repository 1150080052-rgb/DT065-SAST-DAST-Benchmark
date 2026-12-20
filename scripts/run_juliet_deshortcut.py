"""Follow-up XAI-driven verification on Juliet Java v1.3:
XAI Token Occlusion revealed that models achieved F1=1.000 in epoch 1 on Juliet
primarily by exploiting the Java access modifier ('public' on bad() vs 'private'
on good1/goodG2B/goodB2G).

Here we strip the method signature (keeping strictly the method body inside '{ ... }')
so the 'public'/'private' shortcut is 100% eliminated, then re-evaluate:
  (1) In-domain template-disjoint performance (seed 0)
  (2) True zero-shot cross-dataset transfer OWASP -> Juliet (body-only)
"""
import random
import sys
import time
from pathlib import Path

import numpy as np
import pandas as pd
import torch
import torch.nn as nn
from sklearn.feature_extraction.text import CountVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import average_precision_score
from sklearn.preprocessing import StandardScaler

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
from run_fair_experiments import (
    build_model,
    build_vocab,
    build_w2v_matrix,
    encode_seqs,
    eval_probs,
    extract_static_features,
    find_tau_star,
    predict_batches,
)

PROC = ROOT / "data" / "processed"
OUT = ROOT / "results" / "final"
MODELS = OUT / "models"
SEED = 42


def strip_signature(std_tok_str: str) -> list[str]:
    toks = std_tok_str.split()
    if "{" in toks:
        i = toks.index("{")
        return toks[i + 1 : -1] if toks[-1] == "}" else toks[i + 1 :]
    return toks


def main():
    torch.set_num_threads(12)
    df = pd.read_parquet(PROC / "juliet_java_clean.parquet")
    seqs = [strip_signature(s) for s in df["std_tokens"].tolist()]
    y = df["label"].values.astype(int)
    S_all = extract_static_features(df, masked_strings=False)
    sp = df["split_s0"].values
    tr_idx, va_idx, te_idx = np.where(sp == "train")[0], np.where(sp == "val")[0], np.where(sp == "test")[0]
    L = 512

    tr_seqs = [seqs[i] for i in tr_idx]
    va_seqs = [seqs[i] for i in va_idx]
    te_seqs = [seqs[i] for i in te_idx]
    vocab = build_vocab(tr_seqs, L)
    scaler = StandardScaler().fit(S_all[tr_idx])
    Str = torch.from_numpy(scaler.transform(S_all[tr_idx]).astype(np.float32))
    Sva = torch.from_numpy(scaler.transform(S_all[va_idx]).astype(np.float32))
    Ste = torch.from_numpy(scaler.transform(S_all[te_idx]).astype(np.float32))
    Xtr = encode_seqs(tr_seqs, vocab, L)
    Xva = encode_seqs(va_seqs, vocab, L)
    Xte = encode_seqs(te_seqs, vocab, L)
    ytr, yva, yte = y[tr_idx], y[va_idx], y[te_idx]
    w2v = build_w2v_matrix(tr_seqs, vocab, L, dim=64, seed=SEED)

    rows = []
    # Semgrep
    ms = eval_probs(yte, df["semgrep_flag"].values[te_idx].astype(float), 0.5)
    ms.update(setting="Juliet-BodyOnly", model="Semgrep")
    rows.append(ms)

    # LogReg
    vec = CountVectorizer(token_pattern=r"\S+", ngram_range=(1, 2), min_df=2, binary=True, max_features=30000)
    Mtr = vec.fit_transform([" ".join(s[:L]) for s in tr_seqs])
    Mva = vec.transform([" ".join(s[:L]) for s in va_seqs])
    Mte = vec.transform([" ".join(s[:L]) for s in te_seqs])
    lr = LogisticRegression(C=1.0, max_iter=2000, random_state=SEED).fit(Mtr, ytr)
    tau_lr = find_tau_star(yva, lr.predict_proba(Mva)[:, 1])
    mlr = eval_probs(yte, lr.predict_proba(Mte)[:, 1], tau_lr)
    mlr.update(setting="Juliet-BodyOnly", model="LogReg")
    rows.append(mlr)
    print(f"  [Juliet-BodyOnly] LogReg           AUROC={mlr['AUROC']:.4f} F1={mlr['F1']:.4f} Acc={mlr['Accuracy']:.4f}", flush=True)

    for mname in ("StaticMLP", "TextCNN", "BGRU", "VulFusionNet", "VulFusionNet_W2V"):
        torch.manual_seed(SEED); np.random.seed(SEED); random.seed(SEED)
        ew = w2v if mname.endswith("_W2V") else None
        model = build_model(mname, len(vocab) + 2, S_all.shape[1], emb_weights=ew)
        opt = torch.optim.AdamW(model.parameters(), lr=2e-3, weight_decay=1e-4)
        lossf = nn.BCEWithLogitsLoss()
        ytr_t = torch.tensor(ytr, dtype=torch.float32)
        best_sc, best_st, pat = -1.0, None, 0
        for ep in range(1, 11):
            model.train()
            perm = torch.randperm(len(Xtr))
            for b in range(0, len(perm), 64):
                idx = perm[b:b + 64]
                opt.zero_grad(); loss = lossf(model(Xtr[idx], Str[idx]), ytr_t[idx]); loss.backward()
                nn.utils.clip_grad_norm_(model.parameters(), 2.0); opt.step()
            p_va = predict_batches(model, Xva, Sva)
            sc = float(average_precision_score(yva, p_va))
            if sc > best_sc + 1e-5:
                best_sc = sc; best_st = {k: v.cpu().clone() for k, v in model.state_dict().items()}; pat = 0
            else:
                pat += 1
                if pat >= 4:
                    break
        model.load_state_dict(best_st)
        tau = find_tau_star(yva, predict_batches(model, Xva, Sva))
        m = eval_probs(yte, predict_batches(model, Xte, Ste), tau)
        m.update(setting="Juliet-BodyOnly", model=mname)
        rows.append(m)
        print(f"  [Juliet-BodyOnly] {mname:16s} AUROC={m['AUROC']:.4f} AUPRC={m['AUPRC']:.4f} F1={m['F1']:.4f} Acc={m['Accuracy']:.4f} tau*={tau:.3f}", flush=True)

    # True zero-shot cross-dataset OWASP -> Juliet-BodyOnly
    cross_rows = []
    for mname in ("LSTM", "BLSTM", "GRU", "BGRU", "TextCNN", "StaticMLP", "VulFusionNet", "VulFusionNet_W2V"):
        ck = torch.load(MODELS / f"owasp_{mname}_s0.pt", map_location="cpu", weights_only=False)
        model = build_model(ck["model_name"], len(ck["vocab"]) + 2, ck["n_static"])
        model.load_state_dict(ck["state_dict"])
        X_j = encode_seqs(seqs, ck["vocab"], ck["max_len"])
        S_j = torch.from_numpy(((S_all - ck["scaler_mean"]) / ck["scaler_scale"]).astype(np.float32))
        p_j = predict_batches(model, X_j, S_j)
        m = eval_probs(y, p_j, float(ck["tau_star"]))
        m.update(setting="OWASP->Juliet-BodyOnly", model=mname)
        cross_rows.append(m)
    ms_all = eval_probs(y, df["semgrep_flag"].values.astype(float), 0.5)
    ms_all.update(setting="Rule-based->Juliet-BodyOnly", model="Semgrep")
    cross_rows.append(ms_all)

    pd.DataFrame(rows).to_csv(OUT / "juliet_bodyonly_results.csv", index=False)
    pd.DataFrame(cross_rows).to_csv(OUT / "cross_owasp_to_juliet_bodyonly.csv", index=False)
    print("\n=== TRUE CROSS-DATASET OWASP -> JULIET (BODY-ONLY, NO public/private SHORTCUT) ===")
    print(pd.DataFrame(cross_rows)[["model", "AUROC", "AUPRC", "Accuracy", "F1", "Precision", "Recall"]].round(4).to_string(index=False))


if __name__ == "__main__":
    main()
