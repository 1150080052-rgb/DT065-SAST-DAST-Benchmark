"""Leave-One-CWE-Out (LOCO) generalization test on OWASP Benchmark Java 1.2.

Directly tests Liang et al. (2025) Section 6.1.3 (generalization to unseen CWE types):
compares pure Token DL (TextCNN) vs Proposed Multi-Input Fusion (VulFusionNet) vs
Semgrep (SAST baseline) when each CWE category is completely withheld from training.
Uses strict Validation split from the 10 seen CWEs to lock tau*, then evaluates on
the completely unseen held-out CWE.
"""
import random
import sys
import time
from pathlib import Path

import numpy as np
import pandas as pd
import torch
import torch.nn as nn
from sklearn.metrics import average_precision_score
from sklearn.model_selection import StratifiedShuffleSplit
from sklearn.preprocessing import StandardScaler

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
from run_fair_experiments import (
    build_model,
    build_vocab,
    encode_seqs,
    eval_probs,
    extract_static_features,
    find_tau_star,
    predict_batches,
)

PROC = ROOT / "data" / "processed"
OUT = ROOT / "results" / "final"
SEED = 42


def train_one(mname, Xtr, Str, ytr, Xva, Sva, yva, Xte, Ste, yte, V, n_static, epochs=10):
    torch.manual_seed(SEED)
    np.random.seed(SEED)
    random.seed(SEED)
    model = build_model(mname, V, n_static)
    opt = torch.optim.AdamW(model.parameters(), lr=2e-3, weight_decay=1e-4)
    lossf = nn.BCEWithLogitsLoss()
    ytr_t = torch.tensor(ytr, dtype=torch.float32)
    best_sc, best_st, pat = -1.0, None, 0
    for ep in range(1, epochs + 1):
        model.train()
        perm = torch.randperm(len(Xtr))
        for b in range(0, len(perm), 64):
            idx = perm[b:b + 64]
            opt.zero_grad()
            loss = lossf(model(Xtr[idx], Str[idx]), ytr_t[idx])
            loss.backward()
            nn.utils.clip_grad_norm_(model.parameters(), 2.0)
            opt.step()
        p_va = predict_batches(model, Xva, Sva)
        sc = float(average_precision_score(yva, p_va))
        if sc > best_sc + 1e-5:
            best_sc = sc
            best_st = {k: v.cpu().clone() for k, v in model.state_dict().items()}
            pat = 0
        else:
            pat += 1
            if pat >= 4:
                break
    model.load_state_dict(best_st)
    p_va = predict_batches(model, Xva, Sva)
    tau = find_tau_star(yva, p_va)
    p_te = predict_batches(model, Xte, Ste)
    return eval_probs(yte, p_te, tau)


def main():
    torch.set_num_threads(12)
    df = pd.read_parquet(PROC / "owasp_clean.parquet")
    seqs = [s.split() for s in df["std_tokens"].tolist()]
    y = df["label"].values.astype(int)
    cats = df["category"].values
    S = extract_static_features(df, masked_strings=False)
    L = 560

    rows = []
    for c in sorted(set(cats)):
        te_idx = np.where(cats == c)[0]
        seen_idx = np.where(cats != c)[0]
        sss = StratifiedShuffleSplit(n_splits=1, test_size=0.15, random_state=SEED)
        tr_rel, va_rel = next(sss.split(seen_idx, y[seen_idx]))
        tr_idx, va_idx = seen_idx[tr_rel], seen_idx[va_rel]

        vocab = build_vocab([seqs[i] for i in tr_idx], L)
        scaler = StandardScaler().fit(S[tr_idx])
        Str = torch.from_numpy(scaler.transform(S[tr_idx]).astype(np.float32))
        Sva = torch.from_numpy(scaler.transform(S[va_idx]).astype(np.float32))
        Ste = torch.from_numpy(scaler.transform(S[te_idx]).astype(np.float32))
        Xtr = encode_seqs([seqs[i] for i in tr_idx], vocab, L)
        Xva = encode_seqs([seqs[i] for i in va_idx], vocab, L)
        Xte = encode_seqs([seqs[i] for i in te_idx], vocab, L)

        # Semgrep on unseen CWE
        ms = eval_probs(y[te_idx], df["semgrep_flag"].values[te_idx].astype(float), 0.5)
        ms.update(unseen_cwe=c, model="Semgrep", n_test=len(te_idx))
        rows.append(ms)

        for mname in ("TextCNN", "StaticMLP", "VulFusionNet"):
            m = train_one(mname, Xtr, Str, y[tr_idx], Xva, Sva, y[va_idx], Xte, Ste, y[te_idx],
                          len(vocab) + 2, S.shape[1], epochs=10)
            m.update(unseen_cwe=c, model=mname, n_test=len(te_idx))
            rows.append(m)
        print(f"  [LOCO unseen={c:13s}] Semgrep={rows[-4]['F1']:.3f} | TextCNN={rows[-3]['F1']:.3f} | StaticMLP={rows[-2]['F1']:.3f} | VulFusionNet={rows[-1]['F1']:.3f}", flush=True)

    out_p = OUT / "owasp_loco_unseen_cwe.csv"
    pd.DataFrame(rows).to_csv(out_p, index=False)
    print("Saved LOCO results ->", out_p)


if __name__ == "__main__":
    main()
