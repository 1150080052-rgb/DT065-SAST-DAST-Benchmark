"""Tai lap co chon loc bai Liang et al. (2025), Computers & Security 148:104098.

Cai dat lai quy trinh chung cua nhom phuong phap "token sequence" (Muc 3, Fig. 4):
  ma nguon -> bo comment -> chuan hoa ten bien/ham thanh ten ky hieu -> vector hoa
  -> mo hinh hoc sau (LSTM/BLSTM/GRU/BGRU/CNN) -> phan loai nhi phan co/khong lo hong.

Du lieu: OWASP Benchmark Java 1.2 (2.740 testcase). So voi baseline SAST Semgrep va
FindSecBugs tren cung cac fold.

Thi nghiem:
  E1  so sanh 5 kien truc (giong Lin & Cai 2021 duoc bai survey tom tat, Muc 5.2)
  E2  ablation: co / khong chuan hoa ten ky hieu (buoc "standardize" trong Fig. 4)
  E3  tong quat hoa sang loai lo hong chua thay (han che 6.1.3): leave-one-CWE-out

Chay:  .venv\\Scripts\\python.exe scripts\\liang_token_dl.py [--quick]
"""
import argparse, csv, json, re, time, random
from collections import Counter
from pathlib import Path

import numpy as np
import torch
import torch.nn as nn
from sklearn.model_selection import StratifiedKFold, train_test_split

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "BenchmarkJava/src/main/java/org/owasp/benchmark/testcode"
LABELS = ROOT / "BenchmarkJava/expectedresults-1.2.csv"
FEAT = ROOT / "results/feature_table_v3_fsb.csv"
OUT = ROOT / "results/liang_dl"
SEED = 42

JAVA_KW = set("""abstract assert boolean break byte case catch char class const continue default do
double else enum extends final finally float for goto if implements import instanceof int interface
long native new package private protected public return short static strictfp super switch
synchronized this throw throws transient try void volatile while true false null var""".split())

TOKEN_RE = re.compile(r'''
    (?P<str>"(?:\\.|[^"\\])*") |
    (?P<chr>'(?:\\.|[^'\\])*') |
    (?P<lc>//[^\n]*) |
    (?P<bc>/\*.*?\*/) |
    (?P<num>\b\d[\w.]*\b) |
    (?P<id>[A-Za-z_$][\w$]*) |
    (?P<op>==|!=|<=|>=|&&|\|\||\+\+|--|\+=|-=|\*=|/=|->|::|[{}()\[\];,.<>=!+\-*/%&|^?:@~])
''', re.S | re.X)


def tokenize(code):
    toks = []
    for m in TOKEN_RE.finditer(code):
        kind = m.lastgroup
        if kind in ("lc", "bc"):
            continue                      # Fig. 4: bo comment
        t = m.group(kind)
        if kind == "str":
            t = re.sub(r"BenchmarkTest\d+", "BTNAME", t)   # chan ro ri ten testcase
            if len(t) > 40:
                t = '"<LONGSTR>"'
        elif kind == "id" and re.fullmatch(r"BenchmarkTest\d+", t):
            t = "BTNAME"
        toks.append((kind, t))
    # gop ten day du cua goi (java . sql . Connection -> java.sql.Connection): 1 token = 1 API/kieu
    out, i = [], 0
    while i < len(toks):
        if toks[i] == ("id", toks[i][1]) and toks[i][1] in ("java", "javax", "org"):
            j, parts = i, [toks[i][1]]
            while j + 2 < len(toks) and toks[j + 1][1] == "." and toks[j + 2][0] == "id":
                parts.append(toks[j + 2][1]); j += 2
            out.append(("qid", ".".join(parts))); i = j + 1
        else:
            out.append(toks[i]); i += 1
    return out


def body_only(code):
    """Bo header license, package, import, annotation @WebServlet: giu tu doPost tro di."""
    i = code.find("public void doPost")
    return code[i:] if i >= 0 else code


def standardize(toks):
    """Chuan hoa kieu VulDeePecker/SySeVR: bien do nguoi dung dat -> VARn, ham -> FUNn.
    Giu nguyen keyword, ten kieu (chu hoa dau), API goi qua dau cham."""
    var_map, fun_map, out = {}, {}, []
    for i, (kind, t) in enumerate(toks):
        if kind == "id" and t not in JAVA_KW and t != "BTNAME" and t[0].islower():
            prev = toks[i - 1][1] if i else ""
            nxt = toks[i + 1][1] if i + 1 < len(toks) else ""
            if prev == ".":
                out.append(t)                       # API/field: request.getHeader
            elif nxt == "(":
                fun_map.setdefault(t, f"FUN{len(fun_map) + 1}")
                out.append(fun_map[t])
            else:
                if t in ("request", "response", "java", "javax", "org"):
                    out.append(t)                   # ten goi/doi tuong co dinh cua servlet
                else:
                    var_map.setdefault(t, f"VAR{len(var_map) + 1}")
                    out.append(var_map[t])
        else:
            out.append(t)
    return out


def load_data():
    names, y, cat = [], [], []
    for row in csv.reader(open(LABELS, encoding="utf-8")):
        if not row or row[0].startswith("#"):
            continue
        names.append(row[0]); cat.append(row[1]); y.append(1 if row[2] == "true" else 0)
    raw, std = [], []
    for n in names:
        toks = tokenize(body_only((SRC / f"{n}.java").read_text(encoding="utf-8")))
        raw.append([t for _, t in toks]); std.append(standardize(toks))
    feat = {r["TestName"]: r for r in csv.DictReader(open(FEAT, encoding="utf-8-sig"))}
    sg = np.array([int(feat[n]["semgrep_flag"]) for n in names])
    fsb = np.array([int(feat[n]["fsb_flag"]) for n in names])
    return names, np.array(y), np.array(cat), raw, std, sg, fsb


# ----------------------------------------------------------------- mo hinh
class RNNClf(nn.Module):
    def __init__(self, V, cell, bi, emb=64, hid=64):
        super().__init__()
        self.emb = nn.Embedding(V, emb, padding_idx=0)
        R = nn.LSTM if cell == "lstm" else nn.GRU
        self.rnn = R(emb, hid, batch_first=True, bidirectional=bi)
        self.fc = nn.Sequential(nn.Dropout(0.3), nn.Linear(hid * (2 if bi else 1), 1))

    def forward(self, x):
        h, _ = self.rnn(self.emb(x))
        mask = (x != 0).unsqueeze(-1)
        h = h.masked_fill(~mask, -1e4).max(1).values      # global max-pool theo thoi gian
        return self.fc(h).squeeze(-1)


class CNNClf(nn.Module):
    """TextCNN (Russell et al. 2018 dung CNN tren token tu lexer)."""
    def __init__(self, V, emb=64, nf=64, ks=(3, 5, 7)):
        super().__init__()
        self.emb = nn.Embedding(V, emb, padding_idx=0)
        self.convs = nn.ModuleList([nn.Conv1d(emb, nf, k, padding=k // 2) for k in ks])
        self.fc = nn.Sequential(nn.Dropout(0.3), nn.Linear(nf * len(ks), 1))

    def forward(self, x):
        e = self.emb(x).transpose(1, 2)
        h = torch.cat([torch.relu(c(e)).max(2).values for c in self.convs], 1)
        return self.fc(h).squeeze(-1)


ARCHS = {
    "LSTM": lambda V: RNNClf(V, "lstm", False), "BLSTM": lambda V: RNNClf(V, "lstm", True),
    "GRU": lambda V: RNNClf(V, "gru", False), "BGRU": lambda V: RNNClf(V, "gru", True),
    "CNN": lambda V: CNNClf(V),
}


def encode(seqs, vocab, L):
    X = np.zeros((len(seqs), L), dtype=np.int64)
    for i, s in enumerate(seqs):
        ids = [vocab.get(t, 1) for t in s[:L]]
        X[i, :len(ids)] = ids
    return torch.from_numpy(X)


def metrics(y, p):
    tp = int(((p == 1) & (y == 1)).sum()); fp = int(((p == 1) & (y == 0)).sum())
    fn = int(((p == 0) & (y == 1)).sum()); tn = int(((p == 0) & (y == 0)).sum())
    P = tp / (tp + fp) if tp + fp else 0.0; R = tp / (tp + fn) if tp + fn else 0.0
    F = 2 * P * R / (P + R) if P + R else 0.0
    return dict(TP=tp, FP=fp, FN=fn, TN=tn, Precision=P, Recall=R, F1=F,
                FPR=fp / (fp + tn) if fp + tn else 0.0)


def train_eval(arch, seqs, y, tr, te, L, epochs, seed):
    torch.manual_seed(seed); np.random.seed(seed); random.seed(seed)
    tr_i, va_i = train_test_split(tr, test_size=0.1, stratify=y[tr], random_state=seed)
    cnt = Counter(t for i in tr_i for t in seqs[i][:L])
    vocab = {t: k + 2 for k, t in enumerate(t for t, c in cnt.items() if c >= 2)}  # 0 pad, 1 unk
    Xtr, Xva, Xte = (encode([seqs[i] for i in ix], vocab, L) for ix in (tr_i, va_i, te))
    ytr = torch.tensor(y[tr_i], dtype=torch.float32)
    model = ARCHS[arch](len(vocab) + 2)
    opt = torch.optim.Adam(model.parameters(), lr=3e-3)
    lossf = nn.BCEWithLogitsLoss()
    best, best_state = -1, None
    t0 = time.time()
    for ep in range(epochs):
        model.train()
        perm = torch.randperm(len(Xtr))
        for b in range(0, len(perm), 64):
            idx = perm[b:b + 64]
            opt.zero_grad(); loss = lossf(model(Xtr[idx]), ytr[idx]); loss.backward(); opt.step()
        model.eval()
        with torch.no_grad():
            pv = (torch.sigmoid(model(Xva)) >= 0.5).int().numpy()
        f = metrics(y[va_i], pv)["F1"]
        if f > best:                                   # chon epoch theo tap validation
            best = f; best_state = {k: v.clone() for k, v in model.state_dict().items()}
    train_s = time.time() - t0
    model.load_state_dict(best_state); model.eval()
    t1 = time.time()
    with torch.no_grad():
        pt = (torch.sigmoid(model(Xte)) >= 0.5).int().numpy()
    m = metrics(y[te], pt)
    m.update(train_s=train_s, infer_s=time.time() - t1, vocab=len(vocab))
    return m, pt


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--quick", action="store_true")
    ap.add_argument("--only", default="E1,E2,E3")
    ap.add_argument("--repeat", type=int, default=0, help="lan lap CV (0 = lan chinh); doi seed chia fold")
    ap.add_argument("--archs", default="LSTM,BLSTM,GRU,BGRU,CNN")
    ap.add_argument("--threads", type=int, default=8)
    ap.add_argument("--masked", action="store_true", help="lap tren du lieu che chuoi hang (bien the E5)")
    a = ap.parse_args()
    torch.set_num_threads(a.threads)
    OUT.mkdir(parents=True, exist_ok=True)
    names, y, cat, raw, std, sg, fsb = load_data()
    lens = np.array([len(s) for s in std])
    L = int(np.percentile(lens, 95))
    epochs = 2 if a.quick else 8
    stats = dict(n=len(y), pos=int(y.sum()), neg=int((1 - y).sum()), tok_median=int(np.median(lens)),
                 tok_p95=L, tok_max=int(lens.max()))
    # trung lap sau chuan hoa: chuoi giong het nhau
    keys = Counter(" ".join(s) for s in std)
    lab = {}
    for s, yy in zip(std, y):
        lab.setdefault(" ".join(s), set()).add(int(yy))
    stats["dup_groups"] = sum(1 for k, c in keys.items() if c > 1)
    stats["dup_samples"] = sum(c for c in keys.values() if c > 1)
    stats["dup_conflict_groups"] = sum(1 for k, v in lab.items() if len(v) > 1)
    json.dump(stats, open(OUT / "data_stats.json", "w"), indent=2)
    print("data", stats, flush=True)

    skf = StratifiedKFold(5, shuffle=True, random_state=SEED + a.repeat)
    folds = list(skf.split(np.zeros(len(y)), y))
    rows = []
    wr = lambda: _write(rows)

    def _write(rows):
        if a.repeat:
            fn = f"repeat{'_masked' if a.masked else ''}_r{a.repeat}_{a.archs.replace(',', '')}.csv"
        else:
            fn = f"folds_{a.only.replace(',', '')}.csv"
        with open(OUT / fn, "w", newline="", encoding="utf-8") as f:
            w = csv.DictWriter(f, fieldnames=list(rows[0].keys())); w.writeheader(); w.writerows(rows)

    if a.repeat:
        # Lap lai E1 voi cach chia fold khac (repeated CV) de kiem dinh xep hang mo hinh
        for k, (tr, te) in enumerate(folds):
            m = metrics(y[te], sg[te]); m.update(train_s=0, infer_s=0, vocab=0)
            rows.append(dict(exp="BASER", model="Semgrep", input="-", fold=f"{a.repeat}-{k}", **m))
        seqs = [["STR" if t.startswith('"') else t for t in s] for s in std] if a.masked else std
        exp, inp = ("E5R", "che chuoi") if a.masked else ("E1R", "chuan hoa")
        for arch in a.archs.split(","):
            for k, (tr, te) in enumerate(folds):
                if arch == "LR":
                    from sklearn.feature_extraction.text import CountVectorizer
                    from sklearn.linear_model import LogisticRegression
                    docs = [" ".join(s) for s in seqs]
                    vec = CountVectorizer(token_pattern=r"\S+", ngram_range=(1, 2), min_df=2, binary=True)
                    Xtr = vec.fit_transform([docs[i] for i in tr]); Xte = vec.transform([docs[i] for i in te])
                    lr = LogisticRegression(C=1.0, max_iter=3000).fit(Xtr, y[tr])
                    m = metrics(y[te], lr.predict(Xte)); m.update(train_s=0, infer_s=0, vocab=Xtr.shape[1])
                    name = "LogReg bag-of-token"
                else:
                    m, _ = train_eval(arch, seqs, y, tr, te, L, epochs, SEED + 100 * a.repeat + k)
                    name = arch
                rows.append(dict(exp=exp, model=name, input=inp, fold=f"{a.repeat}-{k}", **m)); wr()
                print(exp, a.repeat, name, k, round(m["F1"], 4), round(m["train_s"], 1), flush=True)
        print("done", flush=True)
        return

    # baseline SAST tren cung fold
    for k, (tr, te) in enumerate(folds):
        for nm, flag in (("Semgrep", sg), ("FindSecBugs", fsb)):
            m = metrics(y[te], flag[te]); m.update(train_s=0, infer_s=0, vocab=0)
            rows.append(dict(exp="BASE", model=nm, input="-", fold=k, **m))
    wr()

    if "E1" in a.only:
        for arch in ARCHS:
            for k, (tr, te) in enumerate(folds):
                m, _ = train_eval(arch, std, y, tr, te, L, epochs, SEED + k)
                rows.append(dict(exp="E1", model=arch, input="chuan hoa", fold=k, **m)); wr()
                print("E1", arch, k, round(m["F1"], 4), round(m["train_s"], 1), flush=True)
    if "E2" in a.only:
        for arch in ("GRU", "CNN"):
            for k, (tr, te) in enumerate(folds):
                m, _ = train_eval(arch, raw, y, tr, te, L, epochs, SEED + k)
                rows.append(dict(exp="E2", model=arch, input="tho", fold=k, **m)); wr()
                print("E2", arch, k, round(m["F1"], 4), flush=True)
    if "E3" in a.only:
        arch = "CNN"
        for c in sorted(set(cat)):
            te = np.where(cat == c)[0]; tr = np.where(cat != c)[0]
            m, _ = train_eval(arch, std, y, tr, te, L, epochs, SEED)
            rows.append(dict(exp="E3", model=arch, input=f"chua thay:{c}", fold=c, **m)); wr()
            mi = metrics(y[te], sg[te])
            rows.append(dict(exp="E3", model="Semgrep", input=f"chua thay:{c}", fold=c, **mi,
                             train_s=0, infer_s=0, vocab=0)); wr()
            print("E3", c, round(m["F1"], 4), "semgrep", round(mi["F1"], 4), flush=True)
    if "E4" in a.only:
        # Kiem tra doi chung: (a) mo hinh nong bag-of-token, (b) xao tron nhan (phai ~ ngau nhien)
        from sklearn.feature_extraction.text import CountVectorizer
        from sklearn.linear_model import LogisticRegression
        docs = [" ".join(s) for s in std]
        rng = np.random.RandomState(SEED)
        for k, (tr, te) in enumerate(folds):
            vec = CountVectorizer(token_pattern=r"\S+", ngram_range=(1, 2), min_df=2, binary=True)
            Xtr = vec.fit_transform([docs[i] for i in tr]); Xte = vec.transform([docs[i] for i in te])
            t0 = time.time()
            lr = LogisticRegression(C=1.0, max_iter=3000).fit(Xtr, y[tr])
            m = metrics(y[te], lr.predict(Xte)); m.update(train_s=time.time() - t0, infer_s=0, vocab=Xtr.shape[1])
            rows.append(dict(exp="E4", model="LogReg bag-of-token", input="chuan hoa", fold=k, **m)); wr()
            if k == 0:
                coef = lr.coef_[0]; fn = vec.get_feature_names_out(); o = np.argsort(coef)
                with open(OUT / "e4_top_tokens.txt", "w", encoding="utf-8") as f:
                    f.write("== day ve CO lo hong ==\n" + "\n".join(f"{coef[i]:+.3f}  {fn[i]}" for i in o[::-1][:25]))
                    f.write("\n== day ve AN TOAN ==\n" + "\n".join(f"{coef[i]:+.3f}  {fn[i]}" for i in o[:25]))
            ysh = y.copy(); ysh[tr] = rng.permutation(y[tr])
            m, _ = train_eval("CNN", std, ysh, tr, te, L, epochs, SEED + k)
            m2 = metrics(y[te], _); m2.update(train_s=m["train_s"], infer_s=0, vocab=m["vocab"])
            rows.append(dict(exp="E4", model="CNN nhan xao tron", input="chuan hoa", fold=k, **m2)); wr()
            print("E4", k, "LR", round(rows[-2]["F1"], 4), "shuffled CNN", round(m2["F1"], 4), flush=True)
    if "E5" in a.only:
        # Bien the: che toan bo chuoi hang (string literal -> STR) de loai dau vet cua trinh sinh
        from sklearn.feature_extraction.text import CountVectorizer
        from sklearn.linear_model import LogisticRegression
        masked = [["STR" if t.startswith('"') else t for t in s] for s in std]
        docs = [" ".join(s) for s in masked]
        for k, (tr, te) in enumerate(folds):
            vec = CountVectorizer(token_pattern=r"\S+", ngram_range=(1, 2), min_df=2, binary=True)
            Xtr = vec.fit_transform([docs[i] for i in tr]); Xte = vec.transform([docs[i] for i in te])
            lr = LogisticRegression(C=1.0, max_iter=3000).fit(Xtr, y[tr])
            m = metrics(y[te], lr.predict(Xte)); m.update(train_s=0, infer_s=0, vocab=Xtr.shape[1])
            rows.append(dict(exp="E5", model="LogReg bag-of-token", input="che chuoi", fold=k, **m)); wr()
            for arch in ("CNN", "BGRU"):
                m, _ = train_eval(arch, masked, y, tr, te, L, epochs, SEED + k)
                rows.append(dict(exp="E5", model=arch, input="che chuoi", fold=k, **m)); wr()
                print("E5", k, arch, round(m["F1"], 4), "LR", round(rows[-2 if arch == "CNN" else -3]["F1"], 4), flush=True)
    print("done", flush=True)


if __name__ == "__main__":
    main()
