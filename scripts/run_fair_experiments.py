"""Fair, zero-leakage, locked-threshold (tau*) evaluation suite for DT065.

Protocol enforced identically across ALL models:
  1. Strict Train / Validation / Test splits from pre-audited zero-leakage parquets.
  2. Vocabulary, Word2Vec, CountVectorizer, and StandardScaler fit strictly on Train.
  3. Best checkpoint selected strictly on Validation AUPRC (threshold-free).
  4. Decision threshold tau* selected strictly on Validation probabilities to maximize
     Validation F1, then FROZEN when evaluating on the independent Test set.
  5. Reports AUROC, AUPRC, Accuracy@tau*, F1@tau*, Precision, Recall, FPR, Specificity,
     ECE, Brier Score, TP/FP/FN/TN, n_params, train_s, infer_s.
  6. Saves full test/val probability arrays (.npz) for ROC/PR/Bootstrap/McNemar and
     seed-0 checkpoints (.pt) for post-hoc XAI (Token Occlusion) & cross-dataset testing.
"""
import argparse
import json
import math
import random
import re
import time
from collections import Counter
from pathlib import Path

import numpy as np
import pandas as pd
import torch
import torch.nn as nn
from gensim.models import Word2Vec
from sklearn.feature_extraction.text import CountVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import average_precision_score, brier_score_loss, roc_auc_score
from sklearn.preprocessing import StandardScaler

ROOT = Path(__file__).resolve().parents[1]
PROC = ROOT / "data" / "processed"
OUT = ROOT / "results" / "final"
PREDS = OUT / "preds"
MODELS = OUT / "models"
for d in (OUT, PREDS, MODELS):
    d.mkdir(parents=True, exist_ok=True)

SEEDS = [42, 102, 202, 302, 402]

STATIC_FEAT_NAMES = [
    "log_tok_len", "log_n_lines", "n_branches", "n_loops", "n_try_catch", "max_brace_depth",
    "api_sql", "api_prepared_stmt", "api_cmd_exec", "api_file_io",
    "api_crypto", "str_weak_crypto", "api_random", "api_web_io",
    "api_ldap_xpath_xml", "api_sanitizer",
    "semgrep_flag", "log_semgrep_findings",
]


def max_brace_depth(code: str) -> int:
    cur, best = 0, 0
    for ch in code:
        if ch == "{":
            cur += 1
            if cur > best:
                best = cur
        elif ch == "}":
            cur = max(0, cur - 1)
    return best


def extract_static_features(df: pd.DataFrame, masked_strings: bool = False) -> np.ndarray:
    """18 universal static code-security & SAST features (works on OWASP, MegaVul, Juliet)."""
    feats = np.zeros((len(df), len(STATIC_FEAT_NAMES)), dtype=np.float32)
    sg_flag = df["semgrep_flag"].values if "semgrep_flag" in df.columns else np.zeros(len(df))
    sg_n = df["semgrep_n_findings"].values if "semgrep_n_findings" in df.columns else sg_flag
    codes = df["code"].fillna("").tolist()
    tok_lens = df["tok_len"].values

    for i, code in enumerate(codes):
        c = re.sub(r'"(?:\\.|[^"\\])*"', '""', code) if masked_strings else code
        n_lines = c.count("\n") + 1
        feats[i, 0] = math.log1p(tok_lens[i])
        feats[i, 1] = math.log1p(n_lines)
        feats[i, 2] = len(re.findall(r"\b(if|else|switch|case)\b|\?", c))
        feats[i, 3] = len(re.findall(r"\b(for|while)\b", c))
        feats[i, 4] = len(re.findall(r"\b(try|catch)\b", c))
        feats[i, 5] = max_brace_depth(c)
        feats[i, 6] = len(re.findall(r"\b(Statement|createStatement|executeQuery|executeUpdate|executeBatch|prepareCall)\b", c))
        feats[i, 7] = len(re.findall(r"\b(PreparedStatement|prepareStatement)\b", c))
        feats[i, 8] = len(re.findall(r"\b(Runtime|ProcessBuilder|getRuntime|\.exec)\b", c))
        feats[i, 9] = len(re.findall(r"\b(File|FileInputStream|FileOutputStream|FileWriter|FileReader|Paths|Files)\b", c))
        feats[i, 10] = len(re.findall(r"\b(Cipher|MessageDigest|SecretKey|SecretKeySpec|KeyGenerator)\b", c))
        feats[i, 11] = len(re.findall(r"\b(MD5|SHA-?1|DES|DESede|ECB|RC4)\b", c, re.I))
        feats[i, 12] = len(re.findall(r"\b(Random|nextInt|nextDouble|nextBytes|Math\.random)\b", c))
        feats[i, 13] = len(re.findall(r"\b(HttpServletRequest|HttpServletResponse|getParameter|getHeader|getCookies|Cookie|getWriter|PrintWriter|sendRedirect)\b", c))
        feats[i, 14] = len(re.findall(r"\b(DirContext|InitialDirContext|XPath|DocumentBuilder|SAXParser|XMLInputFactory|ObjectInputStream|readObject)\b", c))
        feats[i, 15] = len(re.findall(r"\b(setSecure|setHttpOnly|SecureRandom|encodeFor|escapeHtml|escapeXml|AES|SHA-?256|SHA-?512|setFeature)\b", c))
        feats[i, 16] = float(sg_flag[i])
        feats[i, 17] = math.log1p(float(sg_n[i]))
    return feats


# ----------------------------------------------------------------- Architectures
class RNNClf(nn.Module):
    def __init__(self, V, cell, bi, emb=64, hid=64, emb_weights=None):
        super().__init__()
        self.emb = nn.Embedding(V, emb, padding_idx=0)
        if emb_weights is not None:
            self.emb.weight.data.copy_(torch.from_numpy(emb_weights))
        R = nn.LSTM if cell == "lstm" else nn.GRU
        self.rnn = R(emb, hid, batch_first=True, bidirectional=bi)
        self.fc = nn.Sequential(nn.Dropout(0.3), nn.Linear(hid * (2 if bi else 1), 1))

    def forward(self, x, s=None):
        h, _ = self.rnn(self.emb(x))
        mask = (x != 0).unsqueeze(-1)
        h = h.masked_fill(~mask, -1e4).max(1).values
        return self.fc(h).squeeze(-1)


class TextCNNClf(nn.Module):
    def __init__(self, V, emb=64, nf=64, ks=(3, 5, 7), emb_weights=None):
        super().__init__()
        self.emb = nn.Embedding(V, emb, padding_idx=0)
        if emb_weights is not None:
            self.emb.weight.data.copy_(torch.from_numpy(emb_weights))
        self.convs = nn.ModuleList([nn.Conv1d(emb, nf, k, padding=k // 2) for k in ks])
        self.fc = nn.Sequential(nn.Dropout(0.3), nn.Linear(nf * len(ks), 1))

    def forward(self, x, s=None):
        e = self.emb(x).transpose(1, 2)
        h = torch.cat([torch.relu(c(e)).max(2).values for c in self.convs], 1)
        return self.fc(h).squeeze(-1)


class StaticMLPClf(nn.Module):
    def __init__(self, n_static):
        super().__init__()
        self.net = nn.Sequential(
            nn.Linear(n_static, 32),
            nn.LayerNorm(32),
            nn.ReLU(),
            nn.Dropout(0.25),
            nn.Linear(32, 1),
        )

    def forward(self, x, s):
        return self.net(s).squeeze(-1)


class VulFusionNet(nn.Module):
    """Proposed Multi-Input Fusion Model: Token-Sequence TextCNN + Static/SAST MLP."""
    def __init__(self, V, n_static, emb=64, nf=64, ks=(3, 5, 7), emb_weights=None):
        super().__init__()
        self.emb = nn.Embedding(V, emb, padding_idx=0)
        if emb_weights is not None:
            self.emb.weight.data.copy_(torch.from_numpy(emb_weights))
        self.convs = nn.ModuleList([nn.Conv1d(emb, nf, k, padding=k // 2) for k in ks])
        self.static_branch = nn.Sequential(
            nn.Linear(n_static, 32),
            nn.LayerNorm(32),
            nn.ReLU(),
            nn.Dropout(0.2),
        )
        self.fusion = nn.Sequential(
            nn.Linear(nf * len(ks) + 32, 64),
            nn.LayerNorm(64),
            nn.ReLU(),
            nn.Dropout(0.3),
            nn.Linear(64, 1),
        )

    def forward(self, x, s):
        e = self.emb(x).transpose(1, 2)
        h_tok = torch.cat([torch.relu(c(e)).max(2).values for c in self.convs], 1)
        h_sta = self.static_branch(s)
        return self.fusion(torch.cat([h_tok, h_sta], dim=1)).squeeze(-1)


def build_model(name, V, n_static, emb_weights=None):
    if name == "LSTM":
        return RNNClf(V, "lstm", False, emb_weights=emb_weights)
    if name == "BLSTM":
        return RNNClf(V, "lstm", True, emb_weights=emb_weights)
    if name == "GRU":
        return RNNClf(V, "gru", False, emb_weights=emb_weights)
    if name == "BGRU":
        return RNNClf(V, "gru", True, emb_weights=emb_weights)
    if name in ("TextCNN", "TextCNN_W2V"):
        return TextCNNClf(V, emb_weights=emb_weights)
    if name == "StaticMLP":
        return StaticMLPClf(n_static)
    if name in ("VulFusionNet", "VulFusionNet_W2V"):
        return VulFusionNet(V, n_static, emb_weights=emb_weights)
    raise ValueError(f"Unknown model {name}")


# ----------------------------------------------------------------- Metrics & Tau*
def compute_ece(y_true: np.ndarray, y_prob: np.ndarray, n_bins: int = 10) -> float:
    bins = np.linspace(0.0, 1.0, n_bins + 1)
    ece = 0.0
    n = len(y_true)
    for lo, hi in zip(bins[:-1], bins[1:]):
        mask = (y_prob >= lo) & (y_prob < hi if hi < 1.0 else y_prob <= hi)
        if mask.any():
            acc = y_true[mask].mean()
            conf = y_prob[mask].mean()
            ece += (mask.sum() / n) * abs(acc - conf)
    return float(ece)


def find_tau_star(y_val: np.ndarray, p_val: np.ndarray) -> float:
    """Select decision threshold tau* strictly on Validation to maximize Validation F1.
    If multiple thresholds tie for the maximum F1 (plateau), choose the midpoint
    of the optimal plateau (maximum classification margin).
    """
    taus = np.linspace(0.05, 0.95, 181)
    f1s = np.empty(len(taus), dtype=np.float64)
    for k, tau in enumerate(taus):
        pred = (p_val >= tau).astype(int)
        tp = int(((pred == 1) & (y_val == 1)).sum())
        fp = int(((pred == 1) & (y_val == 0)).sum())
        fn = int(((pred == 0) & (y_val == 1)).sum())
        denom = 2 * tp + fp + fn
        f1s[k] = (2.0 * tp / denom) if denom > 0 else 0.0
    best_f1 = f1s.max()
    tied = taus[f1s >= best_f1 - 1e-9]
    return float(np.median(tied))


def eval_probs(y_true: np.ndarray, y_prob: np.ndarray, tau: float) -> dict:
    pred = (y_prob >= tau).astype(int)
    tp = int(((pred == 1) & (y_true == 1)).sum())
    fp = int(((pred == 1) & (y_true == 0)).sum())
    fn = int(((pred == 0) & (y_true == 1)).sum())
    tn = int(((pred == 0) & (y_true == 0)).sum())
    P = tp / (tp + fp) if (tp + fp) else 0.0
    R = tp / (tp + fn) if (tp + fn) else 0.0
    F1 = 2 * P * R / (P + R) if (P + R) else 0.0
    Acc = (tp + tn) / len(y_true)
    FPR = fp / (fp + tn) if (fp + tn) else 0.0
    Spec = tn / (tn + fp) if (tn + fp) else 0.0
    auroc = float(roc_auc_score(y_true, y_prob)) if len(np.unique(y_true)) > 1 else 0.0
    auprc = float(average_precision_score(y_true, y_prob)) if len(np.unique(y_true)) > 1 else 0.0
    ece = compute_ece(y_true, y_prob)
    brier = float(brier_score_loss(y_true, np.clip(y_prob, 0.0, 1.0)))
    return dict(
        AUROC=auroc, AUPRC=auprc, Accuracy=Acc, F1=F1, Precision=P, Recall=R,
        FPR=FPR, Specificity=Spec, ECE=ece, Brier=brier,
        tau_star=tau, TP=tp, FP=fp, FN=fn, TN=tn,
    )


def build_vocab(seqs, L, min_freq=2, max_vocab=25000):
    cnt = Counter(t for s in seqs for t in s[:L])
    items = [(t, c) for t, c in cnt.items() if c >= min_freq]
    items.sort(key=lambda x: (-x[1], x[0]))
    items = items[:max_vocab]
    return {t: idx + 2 for idx, (t, _) in enumerate(items)}


def build_w2v_matrix(seqs_train, vocab, L, dim=64, seed=42):
    """Train Word2Vec strictly on Train token sequences (Liang et al. 2025 Fig. 4)."""
    sents = [s[:L] for s in seqs_train]
    w2v = Word2Vec(sentences=sents, vector_size=dim, window=5, min_count=2, sg=1,
                   epochs=8, workers=4, seed=seed)
    rng = np.random.RandomState(seed)
    mat = rng.normal(0, 0.05, size=(len(vocab) + 2, dim)).astype(np.float32)
    mat[0] = 0.0
    for tok, idx in vocab.items():
        if tok in w2v.wv:
            mat[idx] = w2v.wv[tok]
    return mat


def encode_seqs(seqs, vocab, L):
    X = np.zeros((len(seqs), L), dtype=np.int64)
    for i, s in enumerate(seqs):
        ids = [vocab.get(t, 1) for t in s[:L]]
        X[i, :len(ids)] = ids
    return torch.from_numpy(X)


def predict_batches(model, X, S, batch_size=256):
    model.eval()
    probs = []
    with torch.no_grad():
        for i in range(0, len(X), batch_size):
            logits = model(X[i:i + batch_size], S[i:i + batch_size])
            probs.append(torch.sigmoid(logits).cpu().numpy())
    return np.concatenate(probs)


def run_dataset(tag: str, parquet_path: Path, token_col: str, models_to_run: list,
                seeds_idx: list, max_len: int, epochs: int, batch_size: int,
                train_neg_ratio: float | None = None, masked_static: bool = False):
    print(f"\n================ DATASET: {tag} (col={token_col}, L={max_len}) ================", flush=True)
    df = pd.read_parquet(parquet_path)
    seqs_all = [s.split() for s in df[token_col].tolist()]
    y_all = df["label"].values.astype(int)
    ids_all = df["sample_id"].values
    S_all = extract_static_features(df, masked_strings=masked_static)

    results = []
    out_csv = OUT / f"results_{tag}.csv"

    # Load any existing rows so incremental runs append/overwrite cleanly
    existing = {}
    if out_csv.exists():
        for _, r in pd.read_csv(out_csv).iterrows():
            existing[(r["model"], int(r["seed_idx"]))] = r.to_dict()

    for s_idx in seeds_idx:
        seed = SEEDS[s_idx]
        sp = df[f"split_s{s_idx}"].values
        tr_idx = np.where(sp == "train")[0]
        va_idx = np.where(sp == "val")[0]
        te_idx = np.where(sp == "test")[0]

        # Optional controlled negative subsampling on TRAIN ONLY (Val & Test untouched!)
        if train_neg_ratio is not None:
            rng_sub = np.random.RandomState(seed)
            pos_tr = tr_idx[y_all[tr_idx] == 1]
            neg_tr = tr_idx[y_all[tr_idx] == 0]
            n_keep_neg = min(len(neg_tr), int(len(pos_tr) * train_neg_ratio))
            keep_neg = rng_sub.choice(neg_tr, size=n_keep_neg, replace=False)
            tr_use = np.sort(np.concatenate([pos_tr, keep_neg]))
        else:
            tr_use = tr_idx

        # Fit vocab & scaler strictly on Train
        tr_seqs = [seqs_all[i] for i in tr_use]
        va_seqs = [seqs_all[i] for i in va_idx]
        te_seqs = [seqs_all[i] for i in te_idx]
        vocab = build_vocab(tr_seqs, max_len)
        scaler = StandardScaler().fit(S_all[tr_use])
        Str = torch.from_numpy(scaler.transform(S_all[tr_use]).astype(np.float32))
        Sva = torch.from_numpy(scaler.transform(S_all[va_idx]).astype(np.float32))
        Ste = torch.from_numpy(scaler.transform(S_all[te_idx]).astype(np.float32))
        Xtr = encode_seqs(tr_seqs, vocab, max_len)
        Xva = encode_seqs(va_seqs, vocab, max_len)
        Xte = encode_seqs(te_seqs, vocab, max_len)
        ytr_np, yva_np, yte_np = y_all[tr_use], y_all[va_idx], y_all[te_idx]
        ytr_t = torch.tensor(ytr_np, dtype=torch.float32)

        w2v_mat = None
        if any(m.endswith("_W2V") for m in models_to_run):
            t_w2v = time.time()
            w2v_mat = build_w2v_matrix(tr_seqs, vocab, max_len, dim=64, seed=seed)
            print(f"  [s{s_idx}] Word2Vec trained on Train in {time.time() - t_w2v:.1f}s (V={len(vocab)})", flush=True)

        # Semgrep baseline (if column present)
        if "semgrep_flag" in df.columns and "Semgrep" in models_to_run:
            p_val_sg = df["semgrep_flag"].values[va_idx].astype(float)
            p_te_sg = df["semgrep_flag"].values[te_idx].astype(float)
            m = eval_probs(yte_np, p_te_sg, tau=0.5)
            m.update(dataset=tag, model="Semgrep", seed_idx=s_idx, seed=seed,
                     n_params=0, train_s=0.0, infer_s=0.0, best_ep=0, vocab=0)
            existing[("Semgrep", s_idx)] = m
            np.savez_compressed(PREDS / f"{tag}_Semgrep_s{s_idx}.npz",
                                y_test=yte_np, p_test=p_te_sg, y_val=yva_np, p_val=p_val_sg,
                                tau_star=0.5, sample_ids_test=ids_all[te_idx])

        # FindSecBugs baseline (OWASP only)
        if "fsb_flag" in df.columns and "FindSecBugs" in models_to_run:
            p_val_f = df["fsb_flag"].values[va_idx].astype(float)
            p_te_f = df["fsb_flag"].values[te_idx].astype(float)
            m = eval_probs(yte_np, p_te_f, tau=0.5)
            m.update(dataset=tag, model="FindSecBugs", seed_idx=s_idx, seed=seed,
                     n_params=0, train_s=0.0, infer_s=0.0, best_ep=0, vocab=0)
            existing[("FindSecBugs", s_idx)] = m
            np.savez_compressed(PREDS / f"{tag}_FindSecBugs_s{s_idx}.npz",
                                y_test=yte_np, p_test=p_te_f, y_val=yva_np, p_val=p_val_f,
                                tau_star=0.5, sample_ids_test=ids_all[te_idx])

        # Logistic Regression baseline (same locked tau* protocol!)
        if "LogReg" in models_to_run:
            t0 = time.time()
            vec = CountVectorizer(token_pattern=r"\S+", ngram_range=(1, 2), min_df=2, binary=True, max_features=30000)
            d_tr = [" ".join(s[:max_len]) for s in tr_seqs]
            d_va = [" ".join(s[:max_len]) for s in va_seqs]
            d_te = [" ".join(s[:max_len]) for s in te_seqs]
            Mtr = vec.fit_transform(d_tr)
            Mva = vec.transform(d_va)
            Mte = vec.transform(d_te)
            lr = LogisticRegression(C=1.0, max_iter=2000, random_state=seed).fit(Mtr, ytr_np)
            train_s = time.time() - t0
            p_val = lr.predict_proba(Mva)[:, 1]
            tau_star = find_tau_star(yva_np, p_val)
            t1 = time.time()
            p_te = lr.predict_proba(Mte)[:, 1]
            infer_s = time.time() - t1
            m = eval_probs(yte_np, p_te, tau_star)
            m.update(dataset=tag, model="LogReg", seed_idx=s_idx, seed=seed,
                     n_params=int(lr.coef_.size + lr.intercept_.size),
                     train_s=round(train_s, 2), infer_s=round(infer_s, 3),
                     best_ep=1, vocab=int(Mtr.shape[1]))
            existing[("LogReg", s_idx)] = m
            np.savez_compressed(PREDS / f"{tag}_LogReg_s{s_idx}.npz",
                                y_test=yte_np, p_test=p_te, y_val=yva_np, p_val=p_val,
                                tau_star=tau_star, sample_ids_test=ids_all[te_idx])
            print(f"  [{tag} s{s_idx}] LogReg       AUROC={m['AUROC']:.4f} AUPRC={m['AUPRC']:.4f} F1={m['F1']:.4f} Acc={m['Accuracy']:.4f} tau*={tau_star:.3f} ({train_s:.1f}s)", flush=True)

        # Neural models (strictly identical training & tau* locking protocol)
        neural_models = [m for m in models_to_run if m not in ("Semgrep", "FindSecBugs", "LogReg")]
        for mname in neural_models:
            torch.manual_seed(seed)
            np.random.seed(seed)
            random.seed(seed)
            ew = w2v_mat if mname.endswith("_W2V") else None
            model = build_model(mname, len(vocab) + 2, S_all.shape[1], emb_weights=ew)
            n_params = sum(p.numel() for p in model.parameters() if p.requires_grad)
            opt = torch.optim.AdamW(model.parameters(), lr=2e-3, weight_decay=1e-4)
            lossf = nn.BCEWithLogitsLoss()

            best_score, best_state, best_ep, patience_ctr = -1.0, None, 0, 0
            t0 = time.time()
            for ep in range(1, epochs + 1):
                model.train()
                perm = torch.randperm(len(Xtr))
                for b in range(0, len(perm), batch_size):
                    idx = perm[b:b + batch_size]
                    opt.zero_grad()
                    loss = lossf(model(Xtr[idx], Str[idx]), ytr_t[idx])
                    loss.backward()
                    nn.utils.clip_grad_norm_(model.parameters(), 2.0)
                    opt.step()
                p_va_ep = predict_batches(model, Xva, Sva)
                score = float(average_precision_score(yva_np, p_va_ep))
                if score > best_score + 1e-5:
                    best_score = score
                    best_ep = ep
                    best_state = {k: v.cpu().clone() for k, v in model.state_dict().items()}
                    patience_ctr = 0
                else:
                    patience_ctr += 1
                    if patience_ctr >= 4:
                        break
            train_s = time.time() - t0
            model.load_state_dict(best_state)

            # Lock tau* strictly on Validation
            p_val = predict_batches(model, Xva, Sva)
            tau_star = find_tau_star(yva_np, p_val)

            # Evaluate once on untouched Test using frozen tau*
            t1 = time.time()
            p_te = predict_batches(model, Xte, Ste)
            infer_s = time.time() - t1

            m = eval_probs(yte_np, p_te, tau_star)
            m.update(dataset=tag, model=mname, seed_idx=s_idx, seed=seed,
                     n_params=int(n_params), train_s=round(train_s, 2),
                     infer_s=round(infer_s, 3), best_ep=best_ep, vocab=len(vocab))
            existing[(mname, s_idx)] = m

            np.savez_compressed(PREDS / f"{tag}_{mname}_s{s_idx}.npz",
                                y_test=yte_np, p_test=p_te, y_val=yva_np, p_val=p_val,
                                tau_star=tau_star, sample_ids_test=ids_all[te_idx])
            if s_idx == 0:
                torch.save({
                    "model_name": mname,
                    "state_dict": best_state,
                    "vocab": vocab,
                    "max_len": max_len,
                    "n_static": S_all.shape[1],
                    "scaler_mean": scaler.mean_,
                    "scaler_scale": scaler.scale_,
                    "tau_star": tau_star,
                    "token_col": token_col,
                    "masked_static": masked_static,
                }, MODELS / f"{tag}_{mname}_s0.pt")

            print(f"  [{tag} s{s_idx}] {mname:16s} AUROC={m['AUROC']:.4f} AUPRC={m['AUPRC']:.4f} F1={m['F1']:.4f} Acc={m['Accuracy']:.4f} tau*={tau_star:.3f} ep={best_ep} ({train_s:.1f}s)", flush=True)

        # Save after every seed so nothing is lost
        out_df = pd.DataFrame(list(existing.values()))
        out_df.to_csv(out_csv, index=False)

    print(f"Saved results -> {out_csv}", flush=True)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--suite", choices=["owasp", "owasp_masked", "owasp_raw", "megavul", "juliet"], required=True)
    ap.add_argument("--models", default="Semgrep,FindSecBugs,LogReg,StaticMLP,LSTM,BLSTM,GRU,BGRU,TextCNN,VulFusionNet,VulFusionNet_W2V")
    ap.add_argument("--seeds", default="0,1,2,3,4")
    ap.add_argument("--epochs", type=int, default=12)
    ap.add_argument("--threads", type=int, default=12)
    args = ap.parse_args()

    torch.set_num_threads(args.threads)
    models_list = [m.strip() for m in args.models.split(",") if m.strip()]
    seeds_idx = [int(s.strip()) for s in args.seeds.split(",")]

    if args.suite == "owasp":
        run_dataset("owasp", PROC / "owasp_clean.parquet", "std_tokens", models_list,
                    seeds_idx, max_len=560, epochs=args.epochs, batch_size=64)
    elif args.suite == "owasp_masked":
        run_dataset("owasp_masked", PROC / "owasp_clean.parquet", "masked_tokens", models_list,
                    seeds_idx, max_len=560, epochs=args.epochs, batch_size=64, masked_static=True)
    elif args.suite == "owasp_raw":
        run_dataset("owasp_raw", PROC / "owasp_clean.parquet", "raw_tokens", models_list,
                    seeds_idx, max_len=560, epochs=args.epochs, batch_size=64)
    elif args.suite == "megavul":
        run_dataset("megavul", PROC / "megavul_java_clean.parquet", "std_tokens", models_list,
                    seeds_idx, max_len=256, epochs=args.epochs, batch_size=128, train_neg_ratio=4.0)
    elif args.suite == "juliet":
        run_dataset("juliet", PROC / "juliet_java_clean.parquet", "std_tokens", models_list,
                    seeds_idx, max_len=512, epochs=args.epochs, batch_size=64)


if __name__ == "__main__":
    main()
